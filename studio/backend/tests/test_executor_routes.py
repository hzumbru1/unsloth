# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Executor pairing routes: one-time codes, outbound grants, revocation and owner gating."""

from __future__ import annotations

import base64
import json
import time

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth import policy
from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import grants_db
from core.executor.hub_verify import HubIdentity

INSTALL_ID = "0123456789abcdef" * 4
NODE_ID = "a" * 64
HUB_ID = "b" * 64
NODE_PUBLIC_KEY = base64.b64encode(b"\x01" * 32).decode("ascii")
HUB_PUBLIC_KEY = base64.b64encode(b"\x02" * 32).decode("ascii")


def _now_ms() -> int:
    return int(time.time() * 1000)


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root with a launcher-created install id and a fresh executor db."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    grants_db.reset_schema_state_for_tests()
    return tmp_path


def _client(subject: str | None, *, via_api_key: bool = False):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    app.dependency_overrides[authenticated_via_api_key] = lambda: via_api_key
    return TestClient(app)


def _node_body(code: str) -> dict:
    return {
        "code": code,
        "install_id": NODE_ID,
        "public_key": NODE_PUBLIC_KEY,
        "display_name": "desktop",
    }


def test_pair_rejects_a_used_code(tmp_studio_root):
    code = grants_db.issue_pairing_code(_now_ms())

    with _client(None) as client:
        first = client.post("/api/executor/pair", json = _node_body(code))
        second = client.post("/api/executor/pair", json = _node_body(code))

    assert first.status_code == 200
    assert second.status_code == 400
    assert "invalid or expired" in second.json()["detail"]
    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["node_install_id"] == NODE_ID


def test_pair_rejects_an_expired_code(tmp_studio_root):
    code = grants_db.issue_pairing_code(_now_ms() - 700_000)

    with _client(None) as client:
        response = client.post("/api/executor/pair", json = _node_body(code))

    assert response.status_code == 400
    assert grants_db.list_paired_nodes() == []


def test_pair_is_unauthenticated_but_needs_a_valid_code(tmp_studio_root):
    from routes import executor as executor_routes

    code = grants_db.issue_pairing_code(_now_ms())
    expected = executor_routes.node_identity()

    with _client(None) as client:
        response = client.post("/api/executor/pair", json = _node_body(code))

    assert response.status_code == 200
    assert response.json() == {
        "hubInstallId": INSTALL_ID,
        "hubPublicKey": expected.public_key_b64,
    }
    assert "PRIVATE KEY" not in response.text
    assert "BEGIN" not in response.text

    nodes = grants_db.list_paired_nodes()
    assert nodes[0]["public_key"] == NODE_PUBLIC_KEY
    assert nodes[0]["display_name"] == "desktop"
    assert nodes[0]["revoked_at"] is None


def test_pair_rejects_a_bad_code(tmp_studio_root):
    with _client(None) as client:
        response = client.post("/api/executor/pair", json = _node_body("not-a-real-code"))

    assert response.status_code == 400
    assert grants_db.list_paired_nodes() == []


@pytest.mark.parametrize(
    "install_id,public_key",
    [
        ("A" * 64, NODE_PUBLIC_KEY),
        ("a" * 63, NODE_PUBLIC_KEY),
        (NODE_ID, "not-base64"),
        (NODE_ID, base64.b64encode(b"\x01" * 31).decode("ascii")),
    ],
)
def test_pair_rejects_a_malformed_node_identity(
    tmp_studio_root, install_id, public_key
):
    code = grants_db.issue_pairing_code(_now_ms())
    body = {
        "code": code,
        "install_id": install_id,
        "public_key": public_key,
        "display_name": "desktop",
    }

    with _client(None) as client:
        response = client.post("/api/executor/pair", json = body)

    assert response.status_code == 422
    # The code is untouched, so a malformed identity cannot burn someone's code.
    assert grants_db.redeem_pairing_code(code, _now_ms()) is True


def test_grants_post_refuses_an_unverified_hub(tmp_studio_root, monkeypatch):
    from routes import executor as executor_routes

    def unverified(_base_url):
        raise ValueError("The selected URL is not a healthy Unsloth Studio hub.")

    def unexpected_pair(*args, **kwargs):
        pytest.fail("a grant must not be attempted against an unverified hub")

    monkeypatch.setattr(executor_routes, "verify_hub", unverified)
    monkeypatch.setattr(executor_routes, "_pair_with_hub", unexpected_pair)

    with _client("owner") as client:
        response = client.post(
            "/api/executor/grants",
            json = {"baseUrl": "https://not-a-hub.example", "code": "irrelevant"},
        )

    assert response.status_code == 502
    assert "healthy Unsloth Studio hub" in response.json()["detail"]
    assert grants_db.list_paired_hubs() == []


def test_grants_post_records_the_hub_and_returns_no_private_key(
    tmp_studio_root, monkeypatch
):
    from routes import executor as executor_routes

    sent = {}

    def verified(_base_url):
        return HubIdentity(install_id = HUB_ID, public_key_b64 = "")

    def paired(base_url, code, identity):
        sent["base_url"] = base_url
        sent["code"] = code
        sent["install_id"] = identity.install_id
        sent["public_key"] = identity.public_key_b64
        return HubIdentity(install_id = HUB_ID, public_key_b64 = HUB_PUBLIC_KEY)

    monkeypatch.setattr(executor_routes, "verify_hub", verified)
    monkeypatch.setattr(executor_routes, "_pair_with_hub", paired)

    with _client("owner") as client:
        response = client.post(
            "/api/executor/grants",
            json = {"baseUrl": "https://hub.example/", "code": "one-time-code"},
        )

    assert response.status_code == 200
    body = response.json()
    assert body["hub_install_id"] == HUB_ID
    assert body["public_key"] == HUB_PUBLIC_KEY
    assert body["base_url"] == "https://hub.example"
    assert "PRIVATE KEY" not in response.text
    assert "BEGIN" not in response.text

    assert sent == {
        "base_url": "https://hub.example",
        "code": "one-time-code",
        "install_id": INSTALL_ID,
        "public_key": executor_routes.node_identity().public_key_b64,
    }

    hubs = grants_db.list_paired_hubs()
    assert len(hubs) == 1
    assert hubs[0]["hub_install_id"] == HUB_ID
    assert hubs[0]["public_key"] == HUB_PUBLIC_KEY
    assert hubs[0]["base_url"] == "https://hub.example"
    assert hubs[0]["revoked_at"] is None


def test_grants_post_reports_a_refused_code_as_400(tmp_studio_root, monkeypatch):
    from fastapi import HTTPException
    from routes import executor as executor_routes

    monkeypatch.setattr(
        executor_routes,
        "verify_hub",
        lambda _base_url: HubIdentity(install_id = HUB_ID, public_key_b64 = ""),
    )
    monkeypatch.setattr(
        executor_routes,
        "_pair_with_hub",
        lambda *args: (_ for _ in ()).throw(
            HTTPException(status_code = 400, detail = "The hub refused the pairing code.")
        ),
    )

    with _client("owner") as client:
        response = client.post(
            "/api/executor/grants",
            json = {"baseUrl": "https://hub.example", "code": "stale"},
        )

    assert response.status_code == 400
    assert grants_db.list_paired_hubs() == []


def test_revoked_node_is_listed_as_revoked(tmp_studio_root):
    grants_db.record_paired_node(NODE_ID, NODE_PUBLIC_KEY, "desktop", _now_ms())

    with _client("owner") as client:
        revoked = client.delete(f"/api/executor/nodes/{NODE_ID}")
        again = client.delete(f"/api/executor/nodes/{NODE_ID}")
        nodes = client.get("/api/executor/nodes")

    assert revoked.status_code == 200
    assert revoked.json() == {"revoked": True}
    assert again.json() == {"revoked": False}
    listed = nodes.json()
    assert len(listed) == 1
    assert listed[0]["node_install_id"] == NODE_ID
    assert listed[0]["revoked_at"] is not None


def test_grants_can_be_listed_and_revoked(tmp_studio_root):
    grants_db.record_paired_hub(HUB_ID, HUB_PUBLIC_KEY, "https://hub.example", _now_ms())

    with _client("owner") as client:
        listed = client.get("/api/executor/grants")
        revoked = client.delete(f"/api/executor/grants/{HUB_ID}")
        again = client.delete(f"/api/executor/grants/{HUB_ID}")

    assert [row["hub_install_id"] for row in listed.json()] == [HUB_ID]
    assert revoked.json() == {"revoked": True}
    assert again.json() == {"revoked": False}
    assert grants_db.list_paired_hubs()[0]["revoked_at"] is not None


def test_non_owner_cannot_issue_a_code(tmp_studio_root, monkeypatch):
    monkeypatch.setattr(policy, "full_access_permitted", lambda: False)

    with _client("managed") as client:
        issued = client.post("/api/executor/pairing-codes")
        nodes = client.get("/api/executor/nodes")
        grants = client.get("/api/executor/grants")

    assert issued.status_code == 403
    assert nodes.status_code == 403
    assert grants.status_code == 403


def test_pairing_code_route_issues_a_ten_minute_code(tmp_studio_root):
    before = _now_ms()

    with _client("owner") as client:
        response = client.post("/api/executor/pairing-codes")

    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["code"], str) and body["code"]
    assert body["expiresAt"] >= before + 600_000
    assert body["expiresAt"] <= _now_ms() + 600_000

    # The raw code is the credential; only its digest is stored.
    assert grants_db.redeem_pairing_code(body["code"], _now_ms()) is True


def test_consequential_routes_refuse_an_api_key_session(tmp_studio_root):
    grants_db.record_paired_hub(HUB_ID, HUB_PUBLIC_KEY, "https://hub.example", _now_ms())
    grants_db.record_paired_node(NODE_ID, NODE_PUBLIC_KEY, "desktop", _now_ms())

    with _client("owner", via_api_key = True) as client:
        grant = client.post(
            "/api/executor/grants",
            json = {"baseUrl": "https://hub.example", "code": "irrelevant"},
        )
        revoke = client.delete(f"/api/executor/grants/{HUB_ID}")
        role = client.put("/api/executor/role", json = {"role": "node"})
        code = client.post("/api/executor/pairing-codes")
        nodes = client.get("/api/executor/nodes")
        revoke_node = client.delete(f"/api/executor/nodes/{NODE_ID}")

    for response in (grant, revoke, role, code, nodes, revoke_node):
        assert response.status_code == 403, response.text

    assert grants_db.list_paired_hubs()[0]["revoked_at"] is None
    assert grants_db.list_paired_nodes()[0]["revoked_at"] is None


def test_pair_returns_409_when_a_different_key_rebinds_a_node(tmp_studio_root):
    second_key = base64.b64encode(b"\x03" * 32).decode("ascii")

    with _client(None) as client:
        first = client.post(
            "/api/executor/pair",
            json = _node_body(grants_db.issue_pairing_code(_now_ms())),
        )
        body = _node_body(grants_db.issue_pairing_code(_now_ms()))
        body["public_key"] = second_key
        conflict = client.post("/api/executor/pair", json = body)

    assert first.status_code == 200
    assert conflict.status_code == 409
    assert "different public key" in conflict.json()["detail"]
    nodes = grants_db.list_paired_nodes()
    assert len(nodes) == 1
    assert nodes[0]["public_key"] == NODE_PUBLIC_KEY


def test_pair_does_not_leak_the_identity_path(tmp_studio_root, monkeypatch):
    from routes import executor as executor_routes

    def broken_identity():
        raise RuntimeError("studio install id at C:\\secret\\studio_install_id is missing")

    monkeypatch.setattr(executor_routes, "node_identity", broken_identity)
    code = grants_db.issue_pairing_code(_now_ms())

    with _client(None) as client:
        response = client.post("/api/executor/pair", json = _node_body(code))

    assert response.status_code == 500
    assert response.json() == {"detail": "This install's node identity is unavailable."}
    assert "secret" not in response.text


def test_outbound_pair_post_refuses_redirects_and_sends_no_private_key(
    tmp_studio_root, monkeypatch
):
    from routes import executor as executor_routes

    calls = {}

    def fake_post(url, **kwargs):
        calls["url"] = url
        calls["kwargs"] = kwargs
        return httpx.Response(
            200, json = {"hubInstallId": HUB_ID, "hubPublicKey": HUB_PUBLIC_KEY}
        )

    monkeypatch.setattr(executor_routes.httpx, "post", fake_post)
    identity = executor_routes.node_identity()

    paired = executor_routes._pair_with_hub("https://hub.example", "one-time", identity)

    assert paired.install_id == HUB_ID
    assert calls["url"] == "https://hub.example/api/executor/pair"
    assert calls["kwargs"]["follow_redirects"] is False
    body = json.dumps(calls["kwargs"]["json"])
    assert "PRIVATE KEY" not in body
    assert "BEGIN" not in body
    assert calls["kwargs"]["json"]["public_key"] == identity.public_key_b64


def test_grants_post_rejects_a_hub_identity_change(tmp_studio_root, monkeypatch):
    from routes import executor as executor_routes

    monkeypatch.setattr(
        executor_routes,
        "verify_hub",
        lambda _base_url: HubIdentity(install_id = HUB_ID, public_key_b64 = ""),
    )
    monkeypatch.setattr(
        executor_routes,
        "_pair_with_hub",
        lambda *args: HubIdentity(
            install_id = "d" * 64, public_key_b64 = HUB_PUBLIC_KEY
        ),
    )

    with _client("owner") as client:
        response = client.post(
            "/api/executor/grants",
            json = {"baseUrl": "https://hub.example", "code": "one-time"},
        )

    assert response.status_code == 502
    assert "identity changed" in response.json()["detail"]
    assert grants_db.list_paired_hubs() == []


def test_grants_post_maps_an_invalid_url_to_400(tmp_studio_root, monkeypatch):
    from routes import executor as executor_routes

    def unexpected(*args, **kwargs):
        pytest.fail("an invalid URL must not reach the hub")

    monkeypatch.setattr(executor_routes, "verify_hub", unexpected)
    monkeypatch.setattr(executor_routes, "_pair_with_hub", unexpected)

    with _client("owner") as client:
        response = client.post(
            "/api/executor/grants",
            json = {"baseUrl": "http://hub.example", "code": "irrelevant"},
        )

    assert response.status_code == 400
    assert "https://" in response.json()["detail"]
    assert grants_db.list_paired_hubs() == []


def _keypair():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    private_key = Ed25519PrivateKey.generate()
    public_raw = private_key.public_key().public_bytes(
        encoding = serialization.Encoding.Raw,
        format = serialization.PublicFormat.Raw,
    )
    return private_key, base64.b64encode(public_raw).decode("ascii")


def _signed_status(private_key, install_id, now_ms, *, enabled=True):
    from core.executor.targets import status_payload_bytes

    capabilities = {"os": "linux", "shell": "bash", "tools": []}
    payload = status_payload_bytes(install_id, now_ms, capabilities, "1", enabled)
    return {
        "capabilities": capabilities,
        "version": "1",
        "executor_enabled": enabled,
        "timestamp_ms": now_ms,
        "signature": base64.b64encode(private_key.sign(payload)).decode("ascii"),
    }


def test_pair_records_advertised_capabilities(tmp_studio_root):
    code = grants_db.issue_pairing_code(_now_ms())

    with _client(None) as client:
        response = client.post(
            "/api/executor/pair",
            json = {
                **_node_body(code),
                "capabilities": {"os": "linux", "shell": "bash", "tools": []},
                "version": "1",
                "executor_enabled": True,
            },
        )

    assert response.status_code == 200
    nodes = grants_db.list_paired_nodes()
    assert nodes[0]["capabilities"] == {"os": "linux", "shell": "bash", "tools": []}
    assert nodes[0]["version"] == "1"
    assert nodes[0]["executor_enabled"] is True
    assert nodes[0]["last_seen"] is not None


def test_enabled_switch_defaults_off_and_toggles(tmp_studio_root):
    with _client("owner") as client:
        assert client.get("/api/executor/enabled").json() == {"enabled": False}
        assert client.put("/api/executor/enabled", json = {"enabled": True}).json() == {
            "enabled": True
        }
        assert client.get("/api/executor/enabled").json() == {"enabled": True}


def test_non_owner_cannot_toggle_enabled(tmp_studio_root, monkeypatch):
    monkeypatch.setattr(policy, "full_access_permitted", lambda: False)

    with _client("managed") as client:
        response = client.put("/api/executor/enabled", json = {"enabled": True})

    assert response.status_code == 403


def test_signed_status_refreshes_a_node(tmp_studio_root):
    private_key, public_key = _keypair()
    code = grants_db.issue_pairing_code(_now_ms())
    now = _now_ms()

    with _client(None) as client:
        paired = client.post(
            "/api/executor/pair",
            json = {
                "code": code,
                "install_id": NODE_ID,
                "public_key": public_key,
                "display_name": "desktop",
            },
        )
        assert paired.status_code == 200
        updated = client.post(
            f"/api/executor/nodes/{NODE_ID}/status",
            json = _signed_status(private_key, NODE_ID, now, enabled = True),
        )

    assert updated.status_code == 200
    node = updated.json()
    assert node["executor_enabled"] is True
    assert node["capabilities"] == {"os": "linux", "shell": "bash", "tools": []}
    assert node["last_seen"] >= now


def test_status_refuses_a_bad_signature(tmp_studio_root):
    private_key, public_key = _keypair()
    code = grants_db.issue_pairing_code(_now_ms())

    with _client(None) as client:
        client.post(
            "/api/executor/pair",
            json = {
                "code": code,
                "install_id": NODE_ID,
                "public_key": public_key,
                "display_name": "desktop",
            },
        )
        body = _signed_status(private_key, NODE_ID, _now_ms())
        body["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
        response = client.post(f"/api/executor/nodes/{NODE_ID}/status", json = body)

    assert response.status_code == 400
    assert "signature" in response.json()["detail"]


def test_status_refuses_a_stale_timestamp(tmp_studio_root):
    private_key, public_key = _keypair()
    code = grants_db.issue_pairing_code(_now_ms())

    with _client(None) as client:
        client.post(
            "/api/executor/pair",
            json = {
                "code": code,
                "install_id": NODE_ID,
                "public_key": public_key,
                "display_name": "desktop",
            },
        )
        response = client.post(
            f"/api/executor/nodes/{NODE_ID}/status",
            json = _signed_status(private_key, NODE_ID, _now_ms() - 3_600_000),
        )

    assert response.status_code == 400
    assert "timestamp" in response.json()["detail"]


def test_targets_endpoint_reports_reasons(tmp_studio_root):
    grants_db.record_paired_node(NODE_ID, NODE_PUBLIC_KEY, "desktop", _now_ms())

    with _client("owner") as client:
        disabled = client.get(f"/api/executor/targets/{NODE_ID}")
        unknown = client.get(f"/api/executor/targets/{'c' * 64}")

    assert disabled.status_code == 200
    assert disabled.json()["reachable"] is False
    assert disabled.json()["reason"] == "disabled"
    assert unknown.status_code == 200
    assert unknown.json()["reason"] == "unknown"
