# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Verify a hub's public health identity before a pairing code is sent to it.

The node redeems its one-time code over the same origin it verified here, so this
check is the only thing that stops the code going to an arbitrary HTTP service.
It mirrors ``verifyStudioHub`` on the frontend: a healthy Studio backend answers
``/api/health`` with ``service == "Unsloth UI Backend"`` and this install's
``studio_root_id``. Redirects are refused rather than followed, so a verified
name cannot be redirected somewhere else after the check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit

import httpx

_SERVICE = "Unsloth UI Backend"
_HEALTH_PATH = "/api/health"
_ROOT_ID_RE = re.compile(r"^[0-9a-f]{64}$")
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# The health response proves which install answers, but it deliberately does not
# publish the key. The actual hub public key arrives in the pairing exchange.
_HUB_KEY_UNKNOWN = ""


class InvalidHubUrl(ValueError):
    """The supplied hub URL is not a usable origin, so no request is made."""


@dataclass(frozen = True)
class HubIdentity:
    """What a verified hub proves about itself before keys are exchanged."""

    install_id: str
    public_key_b64: str = _HUB_KEY_UNKNOWN


def normalize_base_url(base_url: str) -> str:
    """Trim a user-supplied origin; reject anything that is not a bare https origin.

    Plain ``http://`` is admitted only for loopback, so a pairing code cannot be
    sent in clear text to a remote host. Credentials, a path, a query and a
    fragment are all refused: only the origin is meaningful here.
    """
    base = (base_url or "").strip().rstrip("/")
    if not base:
        raise InvalidHubUrl("Hub URL is empty.")
    try:
        parts = urlsplit(base)
        port = parts.port
    except ValueError as exc:
        raise InvalidHubUrl("Hub URL is invalid.") from exc
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise InvalidHubUrl("Hub URL must be an http(s) origin.")
    if parts.username is not None or parts.password is not None:
        raise InvalidHubUrl("Hub URL must not include credentials.")
    if parts.path:
        raise InvalidHubUrl("Hub URL must be an origin without a path.")
    if parts.query or parts.fragment:
        raise InvalidHubUrl("Hub URL must not carry a query or fragment.")
    hostname = (parts.hostname or "").lower()
    if not hostname:
        raise InvalidHubUrl("Hub URL must name a host.")
    if port is not None and not 0 < port < 65536:
        raise InvalidHubUrl("Hub URL has an invalid port.")
    if parts.scheme == "http" and hostname not in _LOOPBACK_HOSTS:
        raise InvalidHubUrl("Hub URL must use https:// unless it is a loopback address.")
    return base


def verify_hub(base_url: str, timeout_s: float = 8.0) -> HubIdentity:
    """GET ``<base>/api/health`` and prove it is a healthy Unsloth Studio hub.

    Raises ``ValueError`` with a user-facing reason for every failure: an
    unreachable origin, a redirect, a non-200 answer, a different service, or a
    missing/malformed ``studio_root_id``. Never follows redirects.
    """
    base = normalize_base_url(base_url)
    try:
        response = httpx.get(
            f"{base}{_HEALTH_PATH}",
            follow_redirects = False,
            timeout = timeout_s,
            trust_env = False,
        )
    except httpx.TimeoutException as exc:
        raise ValueError("The Studio hub did not respond in time.") from exc
    except httpx.HTTPError as exc:
        raise ValueError(f"Could not reach the Studio hub: {exc}") from exc
    except (UnicodeError, ValueError, httpx.InvalidURL) as exc:
        raise InvalidHubUrl("The Studio hub URL is invalid.") from exc

    # A 3xx is a refusal, not something to follow: the code must go to the origin
    # that answered the health check.
    if response.status_code != 200:
        raise ValueError("The selected URL is not a healthy Unsloth Studio hub.")

    try:
        payload = response.json()
    except ValueError as exc:
        raise ValueError(
            "The selected URL did not return a Studio health document."
        ) from exc

    if not isinstance(payload, dict):
        raise ValueError("The selected URL did not return a Studio health document.")

    if payload.get("status") != "healthy" or payload.get("service") != _SERVICE:
        raise ValueError("The selected URL is not a healthy Unsloth Studio hub.")

    root_id = payload.get("studio_root_id")
    if not isinstance(root_id, str) or not _ROOT_ID_RE.fullmatch(root_id):
        raise ValueError("The selected URL did not report a valid studio_root_id.")

    return HubIdentity(install_id = root_id)
