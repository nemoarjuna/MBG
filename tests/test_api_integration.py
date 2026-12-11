"""API integration tests for MBG Hotspot Manager FastAPI backend."""

from fastapi.testclient import TestClient

from backend.auth import is_local_client_ip
from backend.config import Settings
from backend.main import create_app


def _make_client(tmp_path):
    cfg = Settings(
        db_path=tmp_path / "api_test.db",
        ipc_host="127.0.0.1",
        ipc_port=18766,
        jwt_secret="unit-test-jwt-secret-key-32-characters",
        ipc_secret="unit-test-ipc-secret-key-32-characters",
        default_admin_user="admin",
        default_admin_password="secret-password-123",
    )
    app = create_app(settings=cfg, enable_background_loop=False)
    return TestClient(app)


def test_local_ip_guard():
    assert is_local_client_ip("127.0.0.1") is True
    assert is_local_client_ip("192.168.137.15") is True
    assert is_local_client_ip("10.0.0.5") is True
    assert is_local_client_ip("8.8.8.8") is False


def test_auth_and_full_api_workflow(tmp_path):
    with _make_client(tmp_path) as client:
        # Unauthenticated rejected
        assert client.get("/api/devices").status_code == 401

        # Wrong password rejected
        r_bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        assert r_bad.status_code == 401

        # Login succeeds
        r_ok = client.post("/api/auth/login", json={"username": "admin", "password": "secret-password-123"})
        assert r_ok.status_code == 200
        token = r_ok.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Register device manually with MAC validation
        r_dev = client.post(
            "/api/devices/manual",
            headers=headers,
            json={
                "mac": "aa-bb-cc-dd-ee-11",
                "name": "HP Budi",
                "owner": "Budi",
                "notes": "Xiaomi",
                "status": "approved",
                "profile_id": "hemat",
            },
        )
        assert r_dev.status_code == 200
        dev = r_dev.json()["device"]
        assert dev["mac"] == "AA:BB:CC:DD:EE:11"
        assert dev["dl_limit_kbps"] == 1024
        assert dev["ul_limit_kbps"] == 512

        # Invalid MAC rejected cleanly
        r_bad_mac = client.post(
            "/api/devices/manual",
            headers=headers,
            json={"mac": "not-a-mac", "name": "Bad"},
        )
        assert r_bad_mac.status_code == 400

        # Update custom bandwidth limit
        r_lim = client.put(
            "/api/devices/AA:BB:CC:DD:EE:11/limit",
            headers=headers,
            json={"profile_id": "custom", "dl_limit_kbps": 3000, "ul_limit_kbps": 1000},
        )
        assert r_lim.status_code == 200
        assert r_lim.json()["device"]["dl_limit_kbps"] == 3000

        # Add scheduled domain rule + import blocklist
        r_dom = client.post(
            "/api/filter/rules",
            headers=headers,
            json={
                "domain": "tiktok.com",
                "category": "custom",
                "scope": "device",
                "target_mac": "AA:BB:CC:DD:EE:11",
                "schedule_start": "08:00",
                "schedule_end": "17:00",
                "schedule_days": [0, 1, 2, 3, 4],
            },
        )
        assert r_dom.status_code == 200

        r_imp = client.post(
            "/api/filter/import",
            headers=headers,
            json={
                "content": "# comment\n0.0.0.0 judi1.example\nbadsites.example\ninvalid_single_label\n",
                "category": "custom",
            },
        )
        assert r_imp.status_code == 200
        assert r_imp.json()["added"] == 2
        assert r_imp.json()["skipped"] == 1

        # Toggle MAC mode to allowlist, then test kill switch and reset-all-rules
        r_set = client.put(
            "/api/system/settings",
            headers=headers,
            json={"mac_mode": "allowlist", "block_quic": True, "block_dot_doh": True},
        )
        assert r_set.status_code == 200
        assert r_set.json()["settings"]["mac_mode"] == "allowlist"

        r_kill = client.post("/api/system/kill-switch", headers=headers, json={"enabled": False})
        assert r_kill.status_code == 200
        assert r_kill.json()["engine_enabled"] is False

        r_reset = client.post("/api/system/reset-rules", headers=headers)
        assert r_reset.status_code == 200

        r_status = client.get("/api/system/status", headers=headers)
        assert r_status.status_code == 200
        assert r_status.json()["settings"]["mac_mode"] == "open"

        # Audit log recorded all actions
        r_audit = client.get("/api/logs/audit", headers=headers)
        assert r_audit.status_code == 200
        actions = [a["action"] for a in r_audit.json()["logs"]]
        assert "login_success" in actions
        assert "device_manual_save" in actions
        assert "reset_all_rules" in actions
