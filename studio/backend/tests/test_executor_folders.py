# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""The node's working-folders setting: owner-only GET/PUT endpoints
backed by folders.json, validated the way the runtime resolves folders,
all-or-nothing, and audited. Until this surface existed, set_node_folders
had no production caller and a node owner could only edit the file by
hand.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from auth.authentication import authenticated_via_api_key, get_current_subject
from core.executor import audit, grants_db
from core.executor.terminal import (
    get_node_folders,
    node_folders_configured,
    resolve_working_folder,
    validate_node_folders,
)

INSTALL_ID = "0123456789abcdef" * 4


@pytest.fixture
def tmp_studio_root(tmp_path, monkeypatch):
    """A fresh install root with a launcher-created install id; no folders stored."""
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
    app.dependency_overrides[authenticated_via_api_key] = lambda: False
    return TestClient(app)


def test_get_folders_reports_the_home_default_when_unconfigured(tmp_studio_root):
    client = _client("owner")
    response = client.get("/api/executor/folders")
    assert response.status_code == 200
    body = response.json()
    home = str(Path.home())
    assert body == {
        "allowed_roots": [home],
        "default_folder": home,
        "configured": False,
    }
    assert node_folders_configured() is False


def test_put_folders_round_trip_and_audit(tmp_studio_root, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    project = work / "project"
    project.mkdir()
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {
            "allowed_roots": [str(work)],
            "default_folder": str(project),
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body == {
        "allowed_roots": [str(work.resolve())],
        "default_folder": str(project.resolve()),
        "configured": True,
    }
    assert get_node_folders() == {
        "allowed_roots": [str(work.resolve())],
        "default_folder": str(project.resolve()),
    }
    # The stored list is the list the runtime enforces.
    assert resolve_working_folder(None) == project.resolve()
    with pytest.raises(Exception):
        resolve_working_folder(str(tmp_path / "elsewhere"))
    entries = audit.list_events()
    assert any(entry["event"] == "folders_changed" for entry in entries)


def test_put_folders_resolves_symlinks_before_storing(tmp_studio_root, tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory = True)
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {"allowed_roots": [str(link)], "default_folder": str(link)},
    )
    assert response.status_code == 200
    assert response.json()["allowed_roots"] == [str(real.resolve())]
    assert response.json()["default_folder"] == str(real.resolve())


def test_put_folders_accepts_a_creatable_folder(tmp_studio_root, tmp_path):
    # A folder that does not exist yet but whose parent does is stored;
    # the runtime resolves a not-yet-created working folder through its
    # parent the same way.
    future = tmp_path / "future"
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {"allowed_roots": [str(future)], "default_folder": str(future)},
    )
    assert response.status_code == 200
    assert response.json()["allowed_roots"] == [str(future.resolve())]


def test_put_folders_refuses_a_file_and_stores_nothing(tmp_studio_root, tmp_path):
    a_file = tmp_path / "notes.txt"
    a_file.write_text("not a folder", encoding = "utf-8")
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {"allowed_roots": [str(a_file)], "default_folder": str(a_file)},
    )
    assert response.status_code == 400
    assert "not a folder" in response.json()["detail"]
    assert node_folders_configured() is False
    assert get_node_folders()["allowed_roots"] == [str(Path.home())]


def test_put_folders_refuses_a_default_outside_the_roots(tmp_studio_root, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {
            "allowed_roots": [str(work)],
            "default_folder": str(outside),
        },
    )
    assert response.status_code == 400
    assert "outside the allowed folders" in response.json()["detail"]
    assert node_folders_configured() is False


def test_put_folders_refuses_an_empty_root_list(tmp_studio_root, tmp_path):
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {"allowed_roots": [], "default_folder": str(tmp_path)},
    )
    assert response.status_code == 400
    assert node_folders_configured() is False


def test_put_folders_is_all_or_nothing(tmp_studio_root, tmp_path):
    # One valid root and one invalid root: the valid one is not stored.
    good = tmp_path / "good"
    good.mkdir()
    a_file = tmp_path / "bad.txt"
    a_file.write_text("nope", encoding = "utf-8")
    client = _client("owner")
    response = client.put(
        "/api/executor/folders",
        json = {
            "allowed_roots": [str(good), str(a_file)],
            "default_folder": str(good),
        },
    )
    assert response.status_code == 400
    assert node_folders_configured() is False


def test_folders_endpoints_require_owner(tmp_studio_root):
    client = _client(None)
    assert client.get("/api/executor/folders").status_code in (401, 403)
    assert client.put(
        "/api/executor/folders",
        json = {"allowed_roots": ["/tmp"], "default_folder": "/tmp"},
    ).status_code in (401, 403)


def test_validate_node_folders_dedupes_resolved_roots(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    roots, default = validate_node_folders([str(work), str(work)], str(work))
    assert roots == [str(work.resolve())]
    assert default == str(work.resolve())


def test_validate_node_folders_rejects_blank_entries(tmp_path):
    with pytest.raises(ValueError):
        validate_node_folders(["  "], str(tmp_path))
    with pytest.raises(ValueError):
        validate_node_folders([str(tmp_path)], "")
