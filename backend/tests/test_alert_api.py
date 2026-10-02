from fastapi.testclient import TestClient
import pytest

from sudo_mirror.alerts import AlertStore
from sudo_mirror.api import create_app
from sudo_mirror.config import Settings

ORIGIN = "https://dev.sudo.kevin.moe"
HEADERS = {"Origin": ORIGIN, "X-SUDO-Authenticated-User": "operator",
           "X-SUDO-Request": "acknowledge-alert", "Content-Type": "application/json"}


@pytest.fixture
def alert_id(db_path):
    return AlertStore(db_path).observe(code="disk_low", subject="mirror-storage", outcome="unhealthy", observed_at=100)


def client_for(db_path, *, trusted=True, peer="127.0.0.1"):
    app = create_app(Settings(db_path, public_base_url=ORIGIN, trust_proxy_auth=trusted))
    return TestClient(app, client=(peer, 51000))


def test_authorized_acknowledgement_persists_without_marking_recovered(db_path, alert_id):
    with client_for(db_path) as client:
        response = client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS)
        assert response.status_code == 200
        assert response.json()["alert"]["state"] == "acknowledged"
        assert response.json()["alert"]["resolved"] is False
        assert "operator" not in response.text
        assert client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS).json() == response.json()
    with client_for(db_path) as restarted_client:
        assert restarted_client.get("/api/v1/alerts?state=acknowledged").json()["counts"]["acknowledged"] == 1
        assert restarted_client.get("/api/v1/status").json()["alerts"][0]["state"] == "acknowledged"


@pytest.mark.parametrize("field,value", [
    ("Origin", "https://attacker.invalid"), ("Origin", "null"), ("Origin", ""),
    ("X-SUDO-Request", ""), ("X-SUDO-Authenticated-User", ""),
    ("Content-Type", "text/plain"),
])
def test_acknowledgement_rejects_incomplete_or_cross_site_protection(db_path, alert_id, field, value):
    headers = {**HEADERS, field: value}
    with client_for(db_path) as client:
        result = client.post(f"/api/v1/alerts/{alert_id}/acknowledge", content="{}", headers=headers)
        assert result.status_code in (403, 422)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"


@pytest.mark.parametrize("trusted,peer", [(False, "127.0.0.1"), (True, "198.51.100.4")])
def test_forged_proxy_identity_is_rejected_without_explicit_loopback_trust(db_path, alert_id, trusted, peer):
    with client_for(db_path, trusted=trusted, peer=peer) as client:
        result = client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS)
        assert result.status_code == 403
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"


def test_acknowledgement_body_cannot_spoof_actor_or_resolve_state(db_path, alert_id):
    with client_for(db_path) as client:
        result = client.post(f"/api/v1/alerts/{alert_id}/acknowledge",
                             json={"actor": "admin", "resolved": True}, headers=HEADERS)
        assert result.status_code == 422


def test_missing_or_recovered_alert_is_not_acknowledged(db_path, alert_id):
    AlertStore(db_path).observe(code="disk_low", subject="mirror-storage", outcome="healthy", observed_at=101)
    with client_for(db_path) as client:
        assert client.post("/api/v1/alerts/999/acknowledge", json={}, headers=HEADERS).status_code == 404
        assert client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS).status_code == 409
        assert client.get("/api/v1/alerts?state=invalid").status_code == 422
        assert client.get("/api/v1/alerts?limit=501").status_code == 422
