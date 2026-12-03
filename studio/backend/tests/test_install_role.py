# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Install-wide executor role: main by default, atomically stored, session-gated API."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import get_current_subject
from utils import install_role


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """Isolate an install root; the autouse fixture sets one too, this one is the test's own."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path))
    return tmp_path


def _client(subject: str | None, *, via_api_key: bool = False):
    from auth.authentication import authenticated_via_api_key
    from routes import executor as executor_routes

    app = FastAPI()
    app.include_router(executor_routes.router, prefix = "/api/executor")
    if subject is not None:
        app.dependency_overrides[get_current_subject] = lambda: subject
        # Installation-wide authority needs an interactive session, not an API key.
        app.dependency_overrides[authenticated_via_api_key] = lambda: via_api_key
    return TestClient(app)


def test_role_defaults_to_main_when_absent(tmp_studio_root):
    assert install_role.get_install_role() == "main"
    assert not install_role.role_path().exists()


def test_role_round_trips_and_is_private(tmp_studio_root, monkeypatch):
    replaced = []
    real_replace = os.replace

    def recording_replace(source, destination):
        replaced.append((Path(source), Path(destination)))
        return real_replace(source, destination)

    monkeypatch.setattr(install_role.os, "replace", recording_replace)

    assert install_role.set_install_role("node") == "node"
    path = install_role.role_path()
    assert path == tmp_studio_root / "share" / "executor" / "role.json"
    assert json.loads(path.read_text(encoding = "utf-8")) == {"role": "node"}
    assert install_role.get_install_role() == "node"

    # A second write replaces the existing file rather than appending or leaving residue.
    assert install_role.set_install_role("main") == "main"
    assert install_role.get_install_role() == "main"

    # New content lands through os.replace from a sibling temp file, never in place.
    assert len(replaced) == 2
    for source, destination in replaced:
        assert destination == path
        assert source.parent == path.parent
        assert source != path
        assert not source.exists()
    assert sorted(entry.name for entry in path.parent.iterdir()) == ["role.json"]

    if os.name != "nt":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_role_rejects_unknown_values(tmp_studio_root):
    with pytest.raises(ValueError):
        install_role.set_install_role("worker")

    assert install_role.get_install_role() == "main"
    assert not install_role.role_path().exists()


def test_role_route_round_trips(tmp_studio_root):
    with _client("owner") as client:
        assert client.get("/api/executor/role").json() == {"role": "main"}
        response = client.put("/api/executor/role", json = {"role": "node"})
        assert response.status_code == 200
        assert response.json() == {"role": "node"}
        assert client.get("/api/executor/role").json() == {"role": "node"}


def test_role_route_requires_a_session(tmp_studio_root):
    with _client(None) as client:
        assert client.get("/api/executor/role").status_code in (401, 403)
        assert client.put("/api/executor/role", json = {"role": "node"}).status_code in (
            401,
            403,
        )
    assert not install_role.role_path().exists()


def test_role_change_requires_a_ui_session(tmp_studio_root):
    with _client("owner", via_api_key = True) as client:
        response = client.put("/api/executor/role", json = {"role": "node"})
        assert response.status_code == 403
    assert not install_role.role_path().exists()


def test_role_change_requires_the_owner(tmp_studio_root, monkeypatch):
    from routes import executor as executor_routes

    monkeypatch.setattr(executor_routes.policy, "full_access_permitted", lambda: False)
    with _client("member") as client:
        response = client.put("/api/executor/role", json = {"role": "node"})
        assert response.status_code == 403
    assert not install_role.role_path().exists()
