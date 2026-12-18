"""Tests for the local dashboard in mock mode."""

from __future__ import annotations

from fastapi.testclient import TestClient

from src.dashboard import create_app


def test_health_endpoint_reports_mock_mode():
    client = TestClient(create_app(mock=True, region="us-east-1"))
    response = client.get("/api/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["mode"] == "mock"
    assert payload["read_only"] is True


def test_dashboard_home_renders_findings():
    client = TestClient(create_app(mock=True))
    response = client.get("/")

    assert response.status_code == 200
    assert "AWS Defensive Security Monitor" in response.text
    assert "Demo mode" in response.text
    assert "acme-prod-public-assets" in response.text
    assert "CRITICAL" in response.text


def test_api_report_returns_ranked_json():
    client = TestClient(create_app(mock=True))
    response = client.get("/api/report")
    payload = response.json()

    assert response.status_code == 200
    assert payload["mode"] == "mock"
    assert payload["summary"]["total"] == len(payload["findings"])
    assert payload["findings"][0]["severity"] == "CRITICAL"


def test_api_scan_refresh_returns_report():
    client = TestClient(create_app(mock=True))
    first = client.get("/api/report").json()
    refreshed = client.post("/api/scan").json()

    assert refreshed["summary"]["total"] == first["summary"]["total"]
    assert refreshed["account_id"] == first["account_id"]


def test_static_assets_are_served():
    client = TestClient(create_app(mock=True))
    css = client.get("/static/style.css")
    js = client.get("/static/app.js")

    assert css.status_code == 200
    assert "sev-critical" in css.text
    assert js.status_code == 200
    assert "applyFilters" in js.text
