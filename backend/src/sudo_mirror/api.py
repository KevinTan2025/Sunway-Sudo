"""Read-only public API; writes are restricted to local operational processes."""

import sqlite3

from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse

from .config import Settings
from .database import ready
from .status import build_status


def create_app(settings: Settings | None = None) -> FastAPI:
    configured = settings or Settings.from_env()
    application = FastAPI(title="SUDO mirror", version=configured.version,
                          docs_url=None, redoc_url=None, openapi_url=None)
    application.state.settings = configured

    @application.get("/healthz")
    def healthz() -> dict:
        return {"status": "alive"}

    @application.get("/readyz")
    def readyz() -> JSONResponse:
        available = ready(configured.db_path)
        return JSONResponse({"status": "ready" if available else "not_ready"},
                            status_code=200 if available else 503)

    @application.get("/api/v1/version")
    def version() -> dict:
        return {"version": configured.version, "commit": configured.commit,
                "environment": configured.environment}

    @application.get("/api/v1/status")
    def status() -> dict:
        try:
            return build_status(configured)
        except (sqlite3.Error, RuntimeError, OSError):
            raise HTTPException(status_code=503, detail="Status data is unavailable") from None

    return application


app = create_app()
