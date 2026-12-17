import socket
import sys
import types
import pytest
from fastapi import HTTPException

# Keep isolated policy tests runnable in minimal environments without yt-dlp.
try:
    import yt_dlp  # noqa: F401
except ModuleNotFoundError:
    stub = types.ModuleType("yt_dlp")
    stub.version = types.SimpleNamespace(__version__="test-stub")
    stub.utils = types.SimpleNamespace(match_filter_func=lambda _expr: (lambda *_a, **_k: None))
    stub.YoutubeDL = object
    sys.modules["yt_dlp"] = stub

import app


def public_dns(monkeypatch):
    monkeypatch.setattr(
        app.socket,
        "getaddrinfo",
        lambda host, port, type=socket.SOCK_STREAM: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        ],
    )


@pytest.mark.parametrize("url", [
    "https://www.youtube.com/watch?v=abc",
    "https://vt.tiktok.com/ZSGry5dHS/",
    "https://x.com/user/status/123",
    "https://pin.it/abc",
    "https://cdn.discordapp.com/emojis/123.png",
])
def test_allowed_platforms(monkeypatch, url):
    public_dns(monkeypatch)
    assert app.validate_submitted_url(url) == url


@pytest.mark.parametrize("url", [
    "https://example.com/video.mp4",
    "https://evil-youtube.com/",
    "https://user:pass@youtube.com/",
    "https://youtube.com:8080/",
    "http://127.0.0.1/",
])
def test_rejects_unapproved_or_unsafe_urls(monkeypatch, url):
    public_dns(monkeypatch)
    with pytest.raises(HTTPException):
        app.validate_submitted_url(url)


def test_rejects_non_global_dns(monkeypatch):
    monkeypatch.setattr(
        app.socket,
        "getaddrinfo",
        lambda host, port, type=socket.SOCK_STREAM: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", port))
        ],
    )
    with pytest.raises(HTTPException):
        app.validate_submitted_url("https://youtube.com/watch?v=abc")


def test_redirect_handler_blocks_private_target(monkeypatch):
    public_dns(monkeypatch)
    handler = app.SafeRedirectHandler()
    request = app.urllib.request.Request("https://youtube.com/watch?v=abc")
    with pytest.raises(HTTPException):
        handler.redirect_request(request, None, 302, "Found", {}, "http://127.0.0.1/admin")


def test_health_and_security_headers():
    from fastapi.testclient import TestClient
    with TestClient(app.app) as client:
        response = client.get("/api/health")
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
