# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Install-wide Ed25519 node identity at ``<studio_root>/share/executor/node_key.pem``.

The keypair is generated on first use and then never rotated automatically: a
paired hub recognises this node by its public key, so losing or replacing the
key would silently break every existing grant. The private key stays on this
machine and is never serialised into an API response.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from utils.paths.storage_roots import studio_root

_INSTALL_ID_RE = re.compile(r"^[0-9a-f]{64}$")


def install_id_path() -> Path:
    """The launcher-created install id this identity belongs to."""
    return studio_root() / "share" / "studio_install_id"


def key_path() -> Path:
    """Install-level private key; the executor directory holds all executor state."""
    return studio_root() / "share" / "executor" / "node_key.pem"


def _read_install_id() -> str:
    path = install_id_path()
    try:
        token = path.read_text(encoding = "utf-8").strip()
    except FileNotFoundError:
        # The desktop launcher normally creates this file, but a backend-only
        # install (a headless hub or node) has no launcher: create the id here
        # instead of making pairing impossible on such installs.
        return _create_install_id()
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"studio install id at {path} is missing or unreadable; "
            "expected 64 lowercase hex characters"
        ) from exc
    if not _INSTALL_ID_RE.fullmatch(token):
        raise RuntimeError(
            f"studio install id at {path} is malformed; "
            "expected 64 lowercase hex characters"
        )
    return token


def _create_install_id() -> str:
    """Create the install id atomically and exclusively; a concurrent creator wins once.

    Only a *missing* id is created. A malformed existing file stays a hard
    error in ``_read_install_id``: overwriting it could rename an install
    that existing pairings already know by another id.
    """
    path = install_id_path()
    path.parent.mkdir(parents = True, exist_ok = True)
    token = secrets.token_hex(32)
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        # Another creator (the launcher, or a racing backend start) won; use theirs.
        try:
            existing = path.read_text(encoding = "utf-8").strip()
        except (OSError, ValueError) as exc:
            raise RuntimeError(
                f"studio install id at {path} is missing or unreadable; "
                "expected 64 lowercase hex characters"
            ) from exc
        if not _INSTALL_ID_RE.fullmatch(existing):
            raise RuntimeError(
                f"studio install id at {path} is malformed; "
                "expected 64 lowercase hex characters"
            )
        return existing
    try:
        with os.fdopen(descriptor, "w", encoding = "utf-8") as handle:
            handle.write(token + "\n")
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return token


def ensure_install_id() -> str:
    """This install's id, creating it first when no launcher has.

    Returns ``""`` when the id file is malformed, mirroring the health
    endpoint's semantics: a malformed id names nothing, and creating over it
    could rename an install existing pairings already know.
    """
    try:
        return _read_install_id()
    except RuntimeError:
        return ""


def _private_dir() -> Path:
    directory = key_path().parent
    directory.mkdir(parents = True, exist_ok = True)
    try:
        os.chmod(directory, 0o700)
    except OSError:
        pass
    return directory


def _read_private_key() -> Ed25519PrivateKey | None:
    """The stored key, or ``None`` when this install has never created one."""
    path = key_path()
    try:
        pem = path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RuntimeError(f"node key at {path} is unreadable") from exc

    try:
        key = serialization.load_pem_private_key(pem, password = None)
    except (TypeError, ValueError) as exc:
        raise RuntimeError(f"node key at {path} is not a valid PEM private key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise RuntimeError(f"node key at {path} is not an Ed25519 private key")

    # Best effort: repair permissions that drifted after the file was created.
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return key


def _create_private_key() -> Ed25519PrivateKey:
    """Create the key atomically and exclusively; a concurrent creator wins once."""
    _private_dir()
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(
        encoding = serialization.Encoding.PEM,
        format = serialization.PrivateFormat.PKCS8,
        encryption_algorithm = serialization.NoEncryption(),
    )

    path = key_path()
    try:
        descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError:
        existing = _read_private_key()
        if existing is None:
            raise
        return existing

    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(pem)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except BaseException:
        # Do not leave a partial key behind for the next start to reject.
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return key


@dataclass(frozen = True)
class NodeIdentity:
    """This install's stable identity: public material plus a signing operation."""

    install_id: str
    public_key_b64: str
    _private_key: Ed25519PrivateKey = field(repr = False, compare = False)

    def sign(self, data: bytes) -> bytes:
        """Sign *data* with the install's private key; the signature is raw Ed25519."""
        return self._private_key.sign(data)


def node_identity() -> NodeIdentity:
    """Load or create this install's identity.

    The private key is created only when absent, so repeated calls (and repeated
    starts) return the same public key. The install id is normally created by
    the desktop launcher; a backend-only install creates it on first use (see
    ``_create_install_id``). A malformed install id is a hard error: pairing
    would otherwise bind to an identity nobody can name.
    """
    install_id = _read_install_id()
    private_key = _read_private_key()
    if private_key is None:
        private_key = _create_private_key()

    public_raw = private_key.public_key().public_bytes(
        encoding = serialization.Encoding.Raw,
        format = serialization.PublicFormat.Raw,
    )
    return NodeIdentity(
        install_id = install_id,
        public_key_b64 = base64.b64encode(public_raw).decode("ascii"),
        _private_key = private_key,
    )
