# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Node identity keypair: stable, verifiable, private on disk, and safe over the API."""

from __future__ import annotations

import base64
import os
import stat

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import get_current_subject
from core.executor import identity as executor_identity
from utils import install_role

INSTALL_ID = "0123456789abcdef" * 4


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """Isolate an install root and give it the launcher-created install id."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    share = tmp_path / "share"
    share.mkdir()
    (share / "studio_install_id").write_text(INSTALL_ID + "\n", encoding = "utf-8")
    return tmp_path


def _client(subject: str | None):
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
    return TestClient(app)


def test_identity_is_created_once_and_stable(tmp_studio_root):
    first = executor_identity.node_identity()
    path = executor_identity.key_path()

    assert path == tmp_studio_root / "share" / "executor" / "node_key.pem"
    assert first.install_id == INSTALL_ID
    assert first.public_key_b64
    assert len(base64.b64decode(first.public_key_b64, validate = True)) == 32

    original = path.read_bytes()
    second = executor_identity.node_identity()

    # A second call reuses the file instead of generating a new keypair.
    assert second.install_id == first.install_id
    assert second.public_key_b64 == first.public_key_b64
    assert path.read_bytes() == original
    assert sorted(entry.name for entry in path.parent.iterdir()) == ["node_key.pem"]


def test_identity_public_key_verifies_its_signature(tmp_studio_root):
    identity = executor_identity.node_identity()
    raw = base64.b64decode(identity.public_key_b64, validate = True)
    public_key = Ed25519PublicKey.from_public_bytes(raw)

    message = b"pairing handshake"
    signature = identity.sign(message)

    assert len(signature) == 64
    public_key.verify(signature, message)


def test_identity_file_is_private(tmp_studio_root):
    if os.name == "nt":
        pytest.skip("POSIX mode bits are not meaningful on Windows")

    executor_identity.node_identity()
    path = executor_identity.key_path()

    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert not stat.S_IMODE(path.stat().st_mode) & 0o077


def test_identity_route_never_returns_the_private_key(tmp_studio_root):
    install_role.set_install_role("node")
    expected = executor_identity.node_identity()

    with _client("owner") as client:
        response = client.get("/api/executor/identity")

    assert response.status_code == 200
    assert response.json() == {
        "install_id": INSTALL_ID,
        "public_key": expected.public_key_b64,
        "role": "node",
    }
    assert "PRIVATE KEY" not in response.text
    assert "BEGIN" not in response.text


def test_identity_route_requires_a_session(tmp_studio_root):
    with _client(None) as client:
        assert client.get("/api/executor/identity").status_code in (401, 403)

    assert not executor_identity.key_path().exists()


@pytest.mark.parametrize(
    "install_id",
    ["", "   ", "A" * 64, "0" * 63, "0" * 65, "g" * 64, "0" * 32],
)
def test_malformed_install_id_raises(tmp_studio_root, install_id):
    path = tmp_studio_root / "share" / "studio_install_id"
    path.write_text(install_id, encoding = "utf-8")

    with pytest.raises(RuntimeError, match = "install id"):
        executor_identity.node_identity()

    # No identity is generated when the install cannot be named, and the
    # malformed file is left exactly as found.
    assert not executor_identity.key_path().exists()
    assert path.read_text(encoding = "utf-8") == install_id


def test_missing_install_id_is_created_once(tmp_studio_root):
    path = tmp_studio_root / "share" / "studio_install_id"
    path.unlink()

    first = executor_identity.node_identity()

    # A backend-only install has no launcher to create the id, so the first
    # identity call creates it: 64 lowercase hex, stable from then on.
    assert first.install_id != INSTALL_ID
    assert len(first.install_id) == 64
    assert path.read_text(encoding = "utf-8").strip() == first.install_id
    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    second = executor_identity.node_identity()
    assert second.install_id == first.install_id
    assert second.public_key_b64 == first.public_key_b64


def test_ensure_install_id_creates_then_reports(tmp_studio_root):
    path = tmp_studio_root / "share" / "studio_install_id"
    path.unlink()

    created = executor_identity.ensure_install_id()

    assert len(created) == 64
    assert path.read_text(encoding = "utf-8").strip() == created
    # Once present, ensure is a plain read and agrees with node_identity().
    assert executor_identity.ensure_install_id() == created
    assert executor_identity.node_identity().install_id == created


def test_ensure_install_id_reports_empty_for_malformed(tmp_studio_root):
    path = tmp_studio_root / "share" / "studio_install_id"
    path.write_text("not-an-install-id", encoding = "utf-8")

    assert executor_identity.ensure_install_id() == ""
    assert path.read_text(encoding = "utf-8") == "not-an-install-id"
