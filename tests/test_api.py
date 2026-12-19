"""HTTP surface: every page renders and the JSON + remediation endpoints respond."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from iamshield.models import RemediationAction


@pytest.fixture(scope="module")
def client(analysed):
    from main import app

    with TestClient(app) as test_client:
        yield test_client


PAGES = [
    "/",
    "/overview",
    "/identities",
    "/graph",
    "/graph?principal=1",
    "/graph?principal=",
    "/incidents",
    "/alerts",
    "/alerts?kind=escalation_path",
    "/remediation",
    "/evaluation",
]


@pytest.mark.parametrize("path", PAGES)
def test_page_renders(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert "IAM Shield" in response.text
    assert "Traceback" not in response.text


@pytest.mark.parametrize("incident_id", [1, 2, 3])
def test_incident_detail_renders(client, incident_id):
    response = client.get(f"/incidents/{incident_id}")
    assert response.status_code == 200
    assert "Probable cause" in response.text or "Composite risk" in response.text


@pytest.mark.parametrize("identity_id", [1, 2])
def test_identity_detail_renders(client, identity_id):
    response = client.get(f"/identities/{identity_id}")
    assert response.status_code == 200


@pytest.mark.parametrize(
    "path",
    [
        "/api/health",
        "/api/principals",
        "/api/alerts",
        "/api/incidents",
        "/api/graph",
        "/api/evaluation",
        "/api/remediation",
        "/api/runs",
    ],
)
def test_json_endpoints(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("application/json")


def test_incident_api_matches_page_data(client):
    listing = client.get("/api/incidents").json()
    assert listing
    incident_id = listing[0]["id"]
    detail = client.get(f"/api/incidents/{incident_id}").json()
    assert detail["id"] == incident_id
    assert detail["alerts"]


def test_remediation_forms_enforce_approval(client, session):
    action_id = session.query(RemediationAction).filter_by(status="proposed").first().id

    dry = client.post(
        f"/remediation/{action_id}/dry-run",
        data={"actor": "analyst@acme.example", "next_url": "/remediation"},
        follow_redirects=False,
    )
    assert dry.status_code == 303
    assert "msg=" in dry.headers["location"]
    session.expire_all()
    assert session.get(RemediationAction, action_id).status == "proposed"
    from iamshield.remediation import audit_trail

    assert any(row.event == "dry_run" for row in audit_trail(session, action_id))

    blocked = client.post(
        f"/remediation/{action_id}/execute",
        data={"actor": "analyst@acme.example", "next_url": "/remediation"},
        follow_redirects=False,
    )
    assert "err=" in blocked.headers["location"]
    session.expire_all()
    assert session.get(RemediationAction, action_id).status == "proposed"

    approved = client.post(
        f"/remediation/{action_id}/approve",
        data={"actor": "ciso@acme.example", "next_url": "/remediation"},
        follow_redirects=False,
    )
    assert "msg=" in approved.headers["location"]
    session.expire_all()
    assert session.get(RemediationAction, action_id).status == "approved"

    executed = client.post(
        f"/remediation/{action_id}/execute",
        data={"actor": "analyst@acme.example", "next_url": "/remediation"},
        follow_redirects=False,
    )
    assert "msg=" in executed.headers["location"]
    session.expire_all()
    assert session.get(RemediationAction, action_id).status == "executed"


def test_form_post_redirects_back_to_next_url(client, session):
    action_id = session.query(RemediationAction).filter_by(status="proposed").first().id
    response = client.post(
        f"/remediation/{action_id}/dry-run",
        data={"actor": "analyst@acme.example", "next_url": "/remediation"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"].startswith("/remediation")


def test_health_reports_backend_and_run(client):
    health = client.get("/api/health").json()
    assert health["status"] == "ok"
    assert health["backend"]
    assert health["run_id"]


def test_landing_page_is_the_front_door(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "Watch privilege escalate" in response.text
    assert 'href="/overview"' in response.text
    assert "Traceback" not in response.text


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (
            {"baseline_days": 0, "anomaly_threshold": 0.62, "correlation_window_minutes": 25},
            "Baseline window",
        ),
        (
            {"baseline_days": 7, "anomaly_threshold": 0.99, "correlation_window_minutes": 25},
            "Anomaly threshold",
        ),
        (
            {"baseline_days": 7, "anomaly_threshold": 0.62, "correlation_window_minutes": 200},
            "Correlation window",
        ),
    ],
)
def test_run_inputs_reject_out_of_range(client, data, expected):
    from urllib.parse import unquote

    response = client.post("/analysis/run", data=data, follow_redirects=False)
    assert response.status_code == 303
    assert "err=" in response.headers["location"]
    assert expected in unquote(response.headers["location"])


def test_run_inputs_are_recorded_on_the_run(client, session):
    from iamshield.pipeline import latest_run

    response = client.post(
        "/analysis/run",
        data={"baseline_days": 5, "anomaly_threshold": 0.55, "correlation_window_minutes": 45},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert "msg=" in response.headers["location"]
    session.expire_all()
    params = latest_run(session).parameters
    assert params["baseline_days"] == 5
    assert params["anomaly_threshold"] == pytest.approx(0.55)
    assert params["correlation_window_minutes"] == 45


def test_telemetry_intake_stores_a_new_event(client, session):
    from sqlalchemy import func, select

    from iamshield.models import AuditEvent, Principal

    arn = session.scalars(select(Principal).order_by(Principal.id)).first().arn
    before = session.scalar(select(func.count()).select_from(AuditEvent))
    accepted = client.post(
        "/telemetry/events",
        data={"principal_arn": arn, "action": "s3:GetObject", "resource_arn": "", "outcome": "success"},
        follow_redirects=False,
    )
    assert accepted.status_code == 303
    assert "msg=" in accepted.headers["location"]
    session.expire_all()
    assert session.scalar(select(func.count()).select_from(AuditEvent)) == before + 1
    stored = session.scalars(
        select(AuditEvent).order_by(AuditEvent.id.desc()).limit(1)
    ).one()
    assert stored.action == "s3:GetObject"
    assert stored.service == "s3"
    assert stored.success is True

    rejected = client.post(
        "/telemetry/events",
        data={"principal_arn": "arn:aws:iam::000000000000:user/nobody", "action": "s3:GetObject"},
        follow_redirects=False,
    )
    assert "err=" in rejected.headers["location"]
    session.expire_all()
    assert session.scalar(select(func.count()).select_from(AuditEvent)) == before + 1
