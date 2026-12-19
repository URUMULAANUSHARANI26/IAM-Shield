"""Shared fixtures: an isolated SQLite database seeded with the replay fixture."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="iamshield-tests-"))
os.environ["IAM_SHIELD_DB"] = str(_TMP / "test.db")
os.environ.setdefault("IAM_SHIELD_ACTOR", "pytest@acme.example")

import pytest  # noqa: E402
from sqlalchemy import select  # noqa: E402

from iamshield.db import SessionLocal, init_db  # noqa: E402
from iamshield.models import Incident, RemediationAction  # noqa: E402
from iamshield.pipeline import run_analysis  # noqa: E402
from iamshield.seed import seed_database  # noqa: E402


@pytest.fixture(scope="session")
def seeded_db():
    init_db()
    session = SessionLocal()
    seed_database(session, force=True)
    session.commit()
    yield session
    session.close()


@pytest.fixture(scope="session")
def analysed(seeded_db):
    session = SessionLocal()
    run = run_analysis(session)
    session.commit()
    session.refresh(run)
    yield session, run
    session.close()


@pytest.fixture()
def session(analysed):
    return analysed[0]


@pytest.fixture()
def proposals(session):
    return list(session.scalars(select(RemediationAction).order_by(RemediationAction.id)))


@pytest.fixture()
def incidents(session):
    return list(session.scalars(select(Incident).order_by(Incident.id)))
