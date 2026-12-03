# SPDX-License-Identifier: AGPL-3.0-only
# Copyright 2026-present the Unsloth AI Inc. team. All rights reserved. See /studio/LICENSE.AGPL-3.0

"""Hub health verification: the one check standing between a code and an arbitrary URL."""

from __future__ import annotations

import httpx
import pytest

from core.executor import hub_verify

ROOT_ID = "a" * 64
HEALTH = {
    "status": "healthy",
    "service": "Unsloth UI Backend",
    "studio_root_id": ROOT_ID,
}


def _stub_get(monkeypatch, result):
    """Replace the outbound GET and record how verify_hub called it."""
    calls = {}

    def fake_get(url, **kwargs):
        calls["url"] = url
        calls["kwargs"] = kwargs
        if isinstance(result, BaseException):
            raise result
        return result

    monkeypatch.setattr(hub_verify.httpx, "get", fake_get)
    return calls


def test_health_identity_is_returned(monkeypatch):
    calls = _stub_get(monkeypatch, httpx.Response(200, json = HEALTH))

    identity = hub_verify.verify_hub("https://hub.example/", timeout_s = 3.0)

    assert identity.install_id == ROOT_ID
    assert identity.public_key_b64 == ""
    assert calls["url"] == "https://hub.example/api/health"
    assert calls["kwargs"]["follow_redirects"] is False
    assert calls["kwargs"]["timeout"] == 3.0


def test_wrong_service_is_refused(monkeypatch):
    _stub_get(
        monkeypatch,
        httpx.Response(200, json = {**HEALTH, "service": "Some Other App"}),
    )

    with pytest.raises(ValueError, match = "healthy Unsloth Studio hub"):
        hub_verify.verify_hub("https://hub.example")


def test_missing_root_id_is_refused(monkeypatch):
    payload = {key: value for key, value in HEALTH.items() if key != "studio_root_id"}
    _stub_get(monkeypatch, httpx.Response(200, json = payload))

    with pytest.raises(ValueError, match = "studio_root_id"):
        hub_verify.verify_hub("https://hub.example")


@pytest.mark.parametrize("root_id", ["A" * 64, "a" * 63, "a" * 65, "g" * 64, "", None])
def test_malformed_root_id_is_refused(monkeypatch, root_id):
    _stub_get(monkeypatch, httpx.Response(200, json = {**HEALTH, "studio_root_id": root_id}))

    with pytest.raises(ValueError, match = "studio_root_id"):
        hub_verify.verify_hub("https://hub.example")


def test_redirect_is_refused_not_followed(monkeypatch):
    calls = _stub_get(
        monkeypatch,
        httpx.Response(302, headers = {"location": "https://elsewhere.example/api/health"}),
    )

    with pytest.raises(ValueError, match = "not a healthy Unsloth Studio hub"):
        hub_verify.verify_hub("https://hub.example")

    assert calls["kwargs"]["follow_redirects"] is False


def test_timeout_is_reported(monkeypatch):
    _stub_get(monkeypatch, httpx.ReadTimeout("too slow"))

    with pytest.raises(ValueError, match = "did not respond in time"):
        hub_verify.verify_hub("https://hub.example", timeout_s = 0.01)


def test_unreachable_hub_is_reported(monkeypatch):
    _stub_get(monkeypatch, httpx.ConnectError("no route"))

    with pytest.raises(ValueError, match = "Could not reach"):
        hub_verify.verify_hub("https://hub.example")


@pytest.mark.parametrize("url", ["", "   ", "ftp://hub.example", "hub.example", "https://"])
def test_invalid_base_url_is_refused_before_any_request(monkeypatch, url):
    def unexpected(*args, **kwargs):
        pytest.fail("verify_hub made a request for an invalid URL")

    monkeypatch.setattr(hub_verify.httpx, "get", unexpected)

    with pytest.raises(ValueError):
        hub_verify.verify_hub(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://user:password@hub.example",
        "https://user@hub.example",
        "https://@hub.example",
    ],
)
def test_url_credentials_are_refused(url):
    with pytest.raises(ValueError, match = "credentials"):
        hub_verify.normalize_base_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "https://hub.example/base",
        "https://hub.example/api/health",
        "https://hub.example//nested",
    ],
)
def test_url_paths_are_refused(url):
    with pytest.raises(ValueError, match = "without a path"):
        hub_verify.normalize_base_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://hub.example",
        "http://hub.example:8000",
        "http://192.168.1.10:8000",
        "http://[2001:db8::1]:8000",
    ],
)
def test_non_loopback_http_is_refused(url):
    with pytest.raises(ValueError, match = "https://"):
        hub_verify.normalize_base_url(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000",
        "http://localhost:8000",
        "http://[::1]:8000",
    ],
)
def test_loopback_http_is_allowed(url):
    assert hub_verify.normalize_base_url(url) == url


@pytest.mark.parametrize(
    "url",
    [
        "https://hub.example?x=1",
        "https://hub.example#frag",
        "https://hub.example:99999",
        "http://[not-ipv6",
    ],
)
def test_query_fragment_and_malformed_urls_are_refused(url):
    with pytest.raises(ValueError):
        hub_verify.normalize_base_url(url)


def test_invalid_url_from_the_http_client_is_reported_as_a_value_error(monkeypatch):
    calls = _stub_get(monkeypatch, httpx.InvalidURL("bad url"))

    with pytest.raises(ValueError, match = "invalid"):
        hub_verify.verify_hub("https://hub.example")

    assert calls["kwargs"]["follow_redirects"] is False
