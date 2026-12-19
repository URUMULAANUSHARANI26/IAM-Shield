from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles

from iamshield.config import settings
from iamshield.db import init_db, session_scope
from iamshield.pipeline import ensure_analysis, latest_run, seed_if_empty
from iamshield.web import BASE_DIR, router


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    with session_scope() as session:
        seed_if_empty(session)
        if latest_run(session) is None:
            ensure_analysis(session)
    yield


app = FastAPI(
    title="IAM Shield",
    description=(
        "Cloud identity and privilege-escalation detection: graph-based permission "
        "analysis, behavioural anomaly detection, risk scoring and approval-gated remediation."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

@app.middleware("http")
async def answer_head_as_get(request: Request, call_next):
    if request.method == "HEAD":
        request.scope["method"] = "GET"
    return await call_next(request)


app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
app.router.routes.extend(router.routes)


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run("main:app", host="0.0.0.0", port=3000, reload=False)
