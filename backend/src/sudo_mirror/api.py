"""Status API and explicitly enabled, proxy-authenticated alert acknowledgement."""

from ipaddress import ip_address
import re
import sqlite3
import time
from typing import Literal
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from .alerts import AlertNotFound, AlertResolved, AlertStore
from .config import Settings
from .database import check_schema, connect, ready
from .status import build_status
from .timeseries import LiveSeries
from .browse import Browser, BrowseError, listing


class AcknowledgeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")


def _proxy_actor(request: Request, settings: Settings) -> str:
    identity = request.headers.get("x-sudo-authenticated-user", "")
    try:
        local_peer = request.client is not None and ip_address(request.client.host).is_loopback
    except ValueError:
        local_peer = False
    if (
        not settings.trust_proxy_auth
        or not local_peer
        or not settings.public_base_url
        or not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,128}", identity)
        or settings.environment == "production"
        and identity != "kevin"
        or request.headers.get("origin") != settings.public_base_url
        or request.headers.get("x-sudo-request") != "acknowledge-alert"
        or request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/json"
    ):
        raise HTTPException(status_code=403, detail="Alert acknowledgement is not authorized")
    return identity


def create_app(settings: Settings | None = None) -> FastAPI:
    configured = settings or Settings.from_env()
    browser = Browser()

    @asynccontextmanager
    async def lifespan(_):
        try:
            yield
        finally:
            browser.close()

    application = FastAPI(
        title="SUDO mirror",
        version=configured.version,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    application.state.settings = configured
    application.state.browser = browser
    application.state.live_series = LiveSeries(configured.network_interfaces)

    @application.api_route("/api/v1/browse", methods=["GET", "HEAD"])
    def browse_directory(
        path: str = Query(default="/", min_length=1, max_length=1024),
        offset: int = Query(default=0, ge=0, le=10000),
        limit: int = Query(default=200, ge=1, le=200),
    ) -> dict:
        try:
            return listing(browser, configured, path, offset, limit)
        except BrowseError as error:
            raise HTTPException(status_code=error.status, detail=error.message) from None
        except (sqlite3.Error, RuntimeError, OSError, ValueError):
            raise HTTPException(status_code=503, detail="Directory data is unavailable") from None

    @application.api_route("/healthz", methods=["GET", "HEAD"])
    def healthz() -> dict:
        return {"status": "alive"}

    @application.api_route("/readyz", methods=["GET", "HEAD"])
    def readyz() -> JSONResponse:
        available = ready(configured.db_path)
        return JSONResponse(
            {"status": "ready" if available else "not_ready"}, status_code=200 if available else 503
        )

    @application.api_route("/api/v1/version", methods=["GET", "HEAD"])
    def version() -> dict:
        return {
            "version": configured.version,
            "commit": configured.commit,
            "environment": configured.environment,
        }

    @application.api_route("/api/v1/status", methods=["GET", "HEAD"])
    def status() -> dict:
        try:
            return build_status(configured)
        except (sqlite3.Error, RuntimeError, OSError):
            raise HTTPException(status_code=503, detail="Status data is unavailable") from None

    @application.api_route("/api/v1/alerts", methods=["GET", "HEAD"])
    def alerts(
        state: Literal["all", "open", "acknowledged", "resolved"] = "all",
        limit: int = Query(default=100, ge=1, le=500),
    ) -> dict:
        try:
            return AlertStore(configured.db_path).public_list(state=state, limit=limit)
        except (sqlite3.Error, RuntimeError, OSError):
            raise HTTPException(status_code=503, detail="Alert data is unavailable") from None

    @application.api_route("/api/v1/metrics/history", methods=["GET", "HEAD"])
    def metrics_history(
        period: Literal["month", "year", "live", "benchmarks"] = "month",
        year: int | None = Query(default=None, ge=1970, le=2100),
        month: int | None = Query(default=None, ge=1, le=12),
        window: Literal["1h", "6h", "24h", "7d", "30d"] | None = Query(default=None, alias="range"),
    ) -> dict:
        from .rollups import history

        if period == "benchmarks":
            if year is not None or month is not None or window is not None:
                raise HTTPException(status_code=422, detail="Benchmarks take no other selection")
            from .benchmarks import load

            return load(configured.db_path.parent / "benchmarks", time.time())
        if period == "live":
            if year is not None or month is not None:
                raise HTTPException(status_code=422, detail="Live history takes only a range")
            # Prometheus problems are reported in the body so charts can show gaps.
            return application.state.live_series.get(window or "24h")
        if window is not None:
            raise HTTPException(status_code=422, detail="A range applies only to live history")
        try:
            with connect(configured.db_path, readonly=True) as connection:
                connection.execute("BEGIN")
                check_schema(connection)
                return history(
                    connection,
                    period=period,
                    year=year,
                    month=month,
                    max_age=configured.metrics_max_age_seconds,
                )
        except (sqlite3.Error, RuntimeError, OSError, ValueError):
            raise HTTPException(status_code=503, detail="Traffic history is unavailable") from None

    @application.post("/api/v1/alerts/{alert_id}/acknowledge")
    def acknowledge_alert(alert_id: int, body: AcknowledgeBody, request: Request) -> dict:
        actor = _proxy_actor(request, configured)
        try:
            return {"alert": AlertStore(configured.db_path).acknowledge(alert_id, actor=actor)}
        except AlertNotFound:
            raise HTTPException(status_code=404, detail="Alert does not exist") from None
        except AlertResolved:
            raise HTTPException(status_code=409, detail="Alert has already recovered") from None
        except ValueError:
            raise HTTPException(
                status_code=409, detail="Alert cannot be acknowledged in its current state"
            ) from None
        except (sqlite3.Error, RuntimeError, OSError):
            raise HTTPException(status_code=503, detail="Alert data is unavailable") from None

    return application


app = create_app()
