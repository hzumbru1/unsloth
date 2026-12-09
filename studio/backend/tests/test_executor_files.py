# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""File transfer helpers: chunking, hashing, path discipline, resume."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from core.executor.files import (
    TRANSFER_CHUNK_SIZE,
    TransferPathError,
    chunk_bounds,
    chunk_count,
    chunk_hashes,
    discard_partial,
    manifest_path,
    partial_path,
    read_transfer_manifest,
    resolve_transfer_destination,
    resolve_transfer_path,
    sha256_hex,
    verified_prefix_bytes,
    verify_file_hash,
    write_transfer_manifest,
)
from core.executor.terminal import set_node_folders
from core.executor.tiers import (
    DEFAULT_MAX_TRANSFER_BYTES,
    MAX_TRANSFER_BYTES_LIMIT,
    normalize_max_transfer_bytes,
    validate_max_transfer_bytes,
)

DATA = bytes(range(256)) * 40  # 10,240 bytes: two chunks at a small chunk size
SMALL_CHUNK = 4096


def test_sha256_and_chunk_hashes():
    assert sha256_hex(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    hashes = chunk_hashes(DATA, SMALL_CHUNK)
    assert len(hashes) == 3
    assert hashes[0] == sha256_hex(DATA[:SMALL_CHUNK])
    assert hashes[2] == sha256_hex(DATA[2 * SMALL_CHUNK :])
    assert chunk_hashes(b"") == []


def test_chunk_counts_and_bounds():
    assert chunk_count(0) == 0
    assert chunk_count(1) == 1
    assert chunk_count(TRANSFER_CHUNK_SIZE) == 1
    assert chunk_count(TRANSFER_CHUNK_SIZE + 1) == 2
    assert chunk_bounds(0, 10, 4) == (0, 4)
    assert chunk_bounds(2, 10, 4) == (8, 10)


def test_transfer_cap_validation():
    assert validate_max_transfer_bytes(1) == 1
    assert validate_max_transfer_bytes(MAX_TRANSFER_BYTES_LIMIT) == MAX_TRANSFER_BYTES_LIMIT
    assert normalize_max_transfer_bytes(None) == DEFAULT_MAX_TRANSFER_BYTES
    assert normalize_max_transfer_bytes(0) == DEFAULT_MAX_TRANSFER_BYTES
    assert normalize_max_transfer_bytes(MAX_TRANSFER_BYTES_LIMIT + 1) == DEFAULT_MAX_TRANSFER_BYTES
    with pytest.raises(ValueError):
        validate_max_transfer_bytes(0)
    with pytest.raises(ValueError):
        validate_max_transfer_bytes(MAX_TRANSFER_BYTES_LIMIT + 1)
    with pytest.raises(ValueError):
        validate_max_transfer_bytes("100")


# ---------------------------------------------------------------------------
# Path resolution
# ---------------------------------------------------------------------------


@pytest.fixture
def workdir(tmp_path, monkeypatch):
    """A working folder inside the node's allowed roots."""
    monkeypatch.setenv("UNSLOTH_STUDIO_HOME", str(tmp_path / "home"))
    home = tmp_path / "home"
    home.mkdir()
    work = tmp_path / "work"
    work.mkdir()
    set_node_folders([str(tmp_path)], str(work))
    return work


def test_transfer_path_resolves_inside_the_folder(workdir):
    assert resolve_transfer_path("report.pdf", workdir) == workdir / "report.pdf"
    assert (
        resolve_transfer_path("sub/dir/report.pdf", workdir)
        == workdir / "sub" / "dir" / "report.pdf"
    )
    # A .. that stays inside is fine.
    assert (
        resolve_transfer_path("sub/../report.pdf", workdir) == workdir / "report.pdf"
    )


def test_transfer_path_refuses_escapes(workdir):
    for bad in ("", "   ", "../escape.txt", "sub/../../escape.txt", "/etc/passwd"):
        with pytest.raises(TransferPathError):
            resolve_transfer_path(bad, workdir)
    with pytest.raises(TransferPathError):
        resolve_transfer_path(".", workdir)


def test_transfer_path_refuses_a_symlink_escape(workdir, tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"secret")
    link = workdir / "link.txt"
    link.symlink_to(outside)
    with pytest.raises(TransferPathError):
        resolve_transfer_path("link.txt", workdir)
    # A symlink in a parent directory is caught too.
    sub = workdir / "sub"
    sub.mkdir()
    (sub / "real.txt").write_bytes(b"ok")
    outside_dir = tmp_path / "outside-dir"
    outside_dir.mkdir()
    link_dir = workdir / "linked"
    link_dir.symlink_to(outside_dir, target_is_directory = True)
    with pytest.raises(TransferPathError):
        resolve_transfer_path("linked/evil.txt", workdir)


def test_resolve_transfer_destination_checks_the_folder_too(workdir):
    assert (
        resolve_transfer_destination("report.pdf", None) == workdir / "report.pdf"
    )
    with pytest.raises(TransferPathError):
        resolve_transfer_destination("../escape.txt", None)


# ---------------------------------------------------------------------------
# Partial files and resume
# ---------------------------------------------------------------------------


def _manifest_for(data: bytes, chunk_size: int = SMALL_CHUNK) -> dict:
    return {
        "total_size": len(data),
        "total_sha256": sha256_hex(data),
        "chunk_size": chunk_size,
        "hashes": chunk_hashes(data, chunk_size),
    }


def _seed_partial(destination: Path, data: bytes, *, good_bytes: int) -> None:
    """A partial file holding the first *good_bytes* of *data*, with a manifest."""
    manifest = _manifest_for(data)
    partial = partial_path(destination)
    partial.parent.mkdir(parents = True, exist_ok = True)
    partial.write_bytes(data[:good_bytes])
    write_transfer_manifest(
        destination,
        total_size = manifest["total_size"],
        total_sha256 = manifest["total_sha256"],
        chunk_size = manifest["chunk_size"],
        hashes = manifest["hashes"],
    )


def test_verified_prefix_counts_whole_good_chunks(tmp_path):
    dest = tmp_path / "file.bin"
    _seed_partial(dest, DATA, good_bytes = SMALL_CHUNK * 2 + 100)
    manifest = _manifest_for(DATA)
    # Only whole chunks count: the third chunk is short, so the prefix is two chunks.
    assert (
        verified_prefix_bytes(
            dest,
            total_size = manifest["total_size"],
            total_sha256 = manifest["total_sha256"],
            chunk_size = manifest["chunk_size"],
            hashes = manifest["hashes"],
        )
        == SMALL_CHUNK * 2
    )


def test_verified_prefix_stops_at_the_first_bad_chunk(tmp_path):
    dest = tmp_path / "file.bin"
    _seed_partial(dest, DATA, good_bytes = len(DATA))
    partial = partial_path(dest)
    # Corrupt one byte in the second chunk; the prefix ends after the first.
    raw = bytearray(partial.read_bytes())
    raw[SMALL_CHUNK] ^= 0xFF
    partial.write_bytes(bytes(raw))
    manifest = _manifest_for(DATA)
    assert (
        verified_prefix_bytes(
            dest,
            total_size = manifest["total_size"],
            total_sha256 = manifest["total_sha256"],
            chunk_size = manifest["chunk_size"],
            hashes = manifest["hashes"],
        )
        == SMALL_CHUNK
    )


def test_verified_prefix_discards_a_partial_for_another_file(tmp_path):
    dest = tmp_path / "file.bin"
    _seed_partial(dest, DATA, good_bytes = len(DATA))
    other = b"different contents entirely"
    manifest = _manifest_for(other)
    assert (
        verified_prefix_bytes(
            dest,
            total_size = manifest["total_size"],
            total_sha256 = manifest["total_sha256"],
            chunk_size = manifest["chunk_size"],
            hashes = manifest["hashes"],
        )
        == 0
    )
    # The partial and its manifest are gone: the transfer restarts clean.
    assert not partial_path(dest).exists()
    assert not manifest_path(dest).exists()


def test_verified_prefix_without_a_manifest_is_zero(tmp_path):
    dest = tmp_path / "file.bin"
    partial_path(dest).write_bytes(DATA)
    manifest = _manifest_for(DATA)
    assert (
        verified_prefix_bytes(
            dest,
            total_size = manifest["total_size"],
            total_sha256 = manifest["total_sha256"],
            chunk_size = manifest["chunk_size"],
            hashes = manifest["hashes"],
        )
        == 0
    )
    assert not partial_path(dest).exists()


def test_manifest_round_trip_and_validation(tmp_path):
    dest = tmp_path / "file.bin"
    manifest = _manifest_for(DATA)
    written = write_transfer_manifest(
        dest,
        total_size = manifest["total_size"],
        total_sha256 = manifest["total_sha256"],
        chunk_size = manifest["chunk_size"],
        hashes = manifest["hashes"],
    )
    assert read_transfer_manifest(dest) == written
    # A manifest whose chunk list does not match the size is unreadable.
    manifest_path(dest).write_text(
        '{"total_size": 10, "total_sha256": "x", "chunk_size": 4096, '
        '"chunk_hashes": ["a", "b", "c"]}',
        encoding = "utf-8",
    )
    assert read_transfer_manifest(dest) is None
    discard_partial(dest)
    assert not partial_path(dest).exists()
    assert not manifest_path(dest).exists()


def test_verify_file_hash(tmp_path):
    path = tmp_path / "file.bin"
    path.write_bytes(DATA)
    assert verify_file_hash(path, expected_sha256 = sha256_hex(DATA)) is True
    assert verify_file_hash(path, expected_sha256 = sha256_hex(b"other")) is False
    assert verify_file_hash(tmp_path / "missing", expected_sha256 = sha256_hex(DATA)) is False


def test_partial_files_live_next_to_the_destination(tmp_path):
    dest = tmp_path / "sub" / "file.bin"
    assert partial_path(dest) == Path(str(dest) + ".partial")
    assert manifest_path(dest) == Path(str(dest) + ".partial.json")
    assert os.fspath(partial_path(dest)).startswith(os.fspath(tmp_path))
