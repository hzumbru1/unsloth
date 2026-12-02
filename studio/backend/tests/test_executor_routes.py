# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Executor pairing routes: one-time codes, outbound grants, revocation and owner gating."""

from __future__ import annotations

import base64
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth import policy
from auth.authentication import get_current_subject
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


def _client(subject: str | None):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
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
