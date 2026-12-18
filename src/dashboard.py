"""Local FastAPI dashboard for viewing scan findings.

Run with mock data (no AWS credentials required):

    python -m src dashboard --mock
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.requests import Request

from src import __version__
from src.scanner import run_scan

PACKAGE_DIR = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(PACKAGE_DIR / "templates"))
STATIC_DIR = PACKAGE_DIR / "static"


def create_app(*, mock: bool = True, region: str = "us-east-1") -> FastAPI:
    app = FastAPI(
        title="AWS Defensive Security Monitor",
        description="Read-only S3 and EC2 security findings dashboard.",
        version=__version__,
    )
    app.state.mock = mock
    app.state.region = region
    app.state.report = None

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    def current_report(refresh: bool = False) -> dict[str, Any]:
        if app.state.report is None or refresh:
            app.state.report = run_scan(region=app.state.region, mock=app.state.mock)
        return app.state.report

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        report = current_report()
        return TEMPLATES.TemplateResponse(
            request,
            "dashboard.html",
            {"report": report, "mock": app.state.mock, "region": app.state.region},
        )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "mode": "mock" if app.state.mock else "live",
            "region": app.state.region,
            "read_only": True,
        }

    @app.get("/api/report")
    def api_report(refresh: bool = Query(default=False)) -> JSONResponse:
        return JSONResponse(current_report(refresh=refresh))

    @app.post("/api/scan")
    def api_scan() -> JSONResponse:
        return JSONResponse(current_report(refresh=True))

    return app


def run_dashboard(
    *,
    mock: bool = True,
    region: str = "us-east-1",
    host: str = "127.0.0.1",
    port: int = 8000,
) -> None:
    import uvicorn

    uvicorn.run(create_app(mock=mock, region=region), host=host, port=port, log_level="info")
