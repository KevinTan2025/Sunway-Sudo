from fastapi.testclient import TestClient
import pytest

from sudo_mirror.alerts import AlertStore
from sudo_mirror.api import create_app
from sudo_mirror.config import Settings

ORIGIN = "https://dev.sudo.kevin.moe"
HEADERS = {
    "Origin": ORIGIN,
    "X-SUDO-Authenticated-User": "operator",
    "X-SUDO-Request": "acknowledge-alert",
    "Content-Type": "application/json",
}


@pytest.fixture
def alert_id(db_path):
    return AlertStore(db_path).observe(
        code="disk_low", subject="mirror-storage", outcome="unhealthy", observed_at=100
    )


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
        assert (
            client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS).json()
            == response.json()
        )
    with client_for(db_path) as restarted_client:
        assert (
            restarted_client.get("/api/v1/alerts?state=acknowledged").json()["counts"][
                "acknowledged"
            ]
            == 1
        )
        assert restarted_client.get("/api/v1/status").json()["alerts"][0]["state"] == "acknowledged"


@pytest.mark.parametrize(
    "origin", [None, ORIGIN, "https://sudo.kevin.moe.invalid", "http://sudo.kevin.moe"]
)
def test_production_configuration_requires_its_exact_public_origin(db_path, origin):
    with pytest.raises(ValueError, match="reviewed public HTTPS origin|HTTPS origin"):
        Settings(db_path, environment="production", public_base_url=origin)


def test_production_read_head_and_fixed_operator_identity(db_path, alert_id):
    app = create_app(
        Settings(
            db_path,
            environment="production",
            public_base_url="https://sudo.kevin.moe",
            trust_proxy_auth=True,
        )
    )
    with TestClient(app, client=("127.0.0.1", 51000)) as client:
        for path in ("/api/v1/version", "/api/v1/status", "/api/v1/alerts"):
            assert client.get(path).status_code == 200
            response = client.head(path)
            assert response.status_code == 200 and response.content == b""
        for actor, origin in (
            ("", "https://sudo.kevin.moe"),
            ("operator", "https://sudo.kevin.moe"),
            ("kevin", ORIGIN),
        ):
            headers = {**HEADERS, "Origin": origin, "X-SUDO-Authenticated-User": actor}
            assert (
                client.post(
                    f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=headers
                ).status_code
                == 403
            )
        headers = {
            **HEADERS,
            "Origin": "https://sudo.kevin.moe",
            "X-SUDO-Authenticated-User": "kevin",
        }
        assert (
            client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=headers).json()[
                "alert"
            ]["state"]
            == "acknowledged"
        )


@pytest.mark.parametrize(
    "field,value",
    [
        ("Origin", "https://attacker.invalid"),
        ("Origin", "null"),
        ("Origin", ""),
        ("X-SUDO-Request", ""),
        ("X-SUDO-Authenticated-User", ""),
        ("Content-Type", "text/plain"),
    ],
)
def test_acknowledgement_rejects_incomplete_or_cross_site_protection(
    db_path, alert_id, field, value
):
    headers = {**HEADERS, field: value}
    with client_for(db_path) as client:
        result = client.post(
            f"/api/v1/alerts/{alert_id}/acknowledge", content="{}", headers=headers
        )
        assert result.status_code in (403, 422)
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"


@pytest.mark.parametrize("trusted,peer", [(False, "127.0.0.1"), (True, "198.51.100.4")])
def test_forged_proxy_identity_is_rejected_without_explicit_loopback_trust(
    db_path, alert_id, trusted, peer
):
    with client_for(db_path, trusted=trusted, peer=peer) as client:
        result = client.post(f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS)
        assert result.status_code == 403
    assert AlertStore(db_path).public_list()["alerts"][0]["state"] == "open"


def test_acknowledgement_body_cannot_spoof_actor_or_resolve_state(db_path, alert_id):
    with client_for(db_path) as client:
        result = client.post(
            f"/api/v1/alerts/{alert_id}/acknowledge",
            json={"actor": "admin", "resolved": True},
            headers=HEADERS,
        )
        assert result.status_code == 422


def test_missing_or_recovered_alert_is_not_acknowledged(db_path, alert_id):
    AlertStore(db_path).observe(
        code="disk_low", subject="mirror-storage", outcome="healthy", observed_at=101
    )
    with client_for(db_path) as client:
        assert (
            client.post("/api/v1/alerts/999/acknowledge", json={}, headers=HEADERS).status_code
            == 404
        )
        assert (
            client.post(
                f"/api/v1/alerts/{alert_id}/acknowledge", json={}, headers=HEADERS
            ).status_code
            == 409
        )
        assert client.get("/api/v1/alerts?state=invalid").status_code == 422
        assert client.get("/api/v1/alerts?limit=501").status_code == 422


def test_required_storage_mount_failure_is_publicly_clear_and_does_not_mutate_release(db_path):
    from sudo_mirror.database import connect, transaction
    from sudo_mirror.monitor import Monitor
    import time

    with transaction(db_path) as connection:
        connection.execute(
            "UPDATE releases SET state='UP_TO_DATE',download_url=?,checksum_url=?,signature_url=?",
            (ORIGIN + "/image.iso", ORIGIN + "/SHA256SUMS", ORIGIN + "/SHA256SUMS.gpg"),
        )
    Monitor(db_path).storage_mount("mirror-storage", False, observed_at=time.time())
    app = create_app(Settings(db_path, public_base_url=ORIGIN, iso_storage_required=True))
    with TestClient(app) as client:
        response = client.get("/api/v1/status")
        assert response.status_code == 200
        body = response.json()
        assert {row["state"] for row in body["releases"]} == {"unknown"}
        assert all(row["download_url"] is None for row in body["releases"])
        assert all("storage is unavailable" in row["warning"] for row in body["releases"])
        assert body["alerts"][0]["code"] == "storage_unavailable"
        assert "Restore" in body["alerts"][0]["message"]
        assert str(db_path.parent) not in response.text
    with connect(db_path, readonly=True) as connection:
        assert (
            connection.execute(
                "SELECT COUNT(*) FROM releases WHERE state='UP_TO_DATE' AND download_url IS NOT NULL"
            ).fetchone()[0]
            == 9
        )
