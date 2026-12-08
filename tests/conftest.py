"""Pytest configuration and fixtures for SecureLab Records attack tests."""

import os
import re
import threading
from urllib.parse import urlparse

import pytest
import requests
from werkzeug.serving import make_server

from init_db import init_all

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

# Collected results for the final markdown summary table
_RESULTS: list[tuple[str, str, str, str]] = []
_SESSION_CACHE: dict[tuple[str, str], requests.Session] = {}


def pytest_addoption(parser):
    parser.addoption(
        "--level",
        action="store",
        default="high",
        choices=["low", "high"],
        help="Security level to test against: low or high",
    )
    parser.addoption(
        "--base-url",
        action="store",
        default="",
        help="Optional localhost base URL (e.g. http://127.0.0.1:5000). Must be localhost.",
    )


def _validate_localhost(url: str) -> None:
    parsed = urlparse(url)
    if parsed.hostname not in LOCAL_HOSTS:
        raise pytest.UsageError(
            f"Refusing non-localhost target '{url}'. Attack tests may only run against localhost."
        )


@pytest.fixture(scope="session")
def level(request) -> str:
    return request.config.getoption("--level")


@pytest.fixture(scope="session")
def base_url(request, level: str):
    """Ensure DBs are freshly seeded and start a local Flask server for the test session."""
    custom_url = request.config.getoption("--base-url").strip()
    if custom_url:
        _validate_localhost(custom_url)
        yield custom_url.rstrip("/")
        return

    # Reset both DBs and upload folders so tests are deterministic
    init_all(reset=True)

    # Enable ALLOW_LOW_SECURITY only when testing low mode
    os.environ["ALLOW_LOW_SECURITY"] = "true" if level == "low" else "false"

    from app import create_app

    app = create_app()
    server = make_server("127.0.0.1", 0, app)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    url = f"http://127.0.0.1:{port}"
    _validate_localhost(url)
    yield url

    server.shutdown()
    init_all(reset=True)


def get_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    return match.group(1) if match else ""


def new_session(base_url: str, level: str) -> requests.Session:
    """Create a requests.Session switched to the requested security level."""
    s = requests.Session()
    if level == "low":
        s.get(f"{base_url}/set-level/low", allow_redirects=True)
    else:
        s.get(f"{base_url}/set-level/high", allow_redirects=True)
    return s


def login_as(base_url: str, level: str, username: str, password: str) -> requests.Session:
    """Return a cached authenticated requests.Session for the given user and level."""
    cache_key = (level, username)
    if cache_key in _SESSION_CACHE:
        return _SESSION_CACHE[cache_key]

    s = new_session(base_url, level)
    page = s.get(f"{base_url}/login")
    data = {"username": username, "password": password}
    if level == "high":
        data["csrf_token"] = get_csrf_token(page.text)
    resp = s.post(f"{base_url}/login", data=data, allow_redirects=True)
    assert f"Logged in as {username}" in resp.text, f"Login failed for {username} in {level} mode"
    _SESSION_CACHE[cache_key] = s
    return s


def record_result(name: str, low_expected: str, high_expected: str, passed: bool) -> None:
    _RESULTS.append((name, low_expected, high_expected, "PASS" if passed else "FAIL"))


def pytest_sessionfinish(session, exitstatus):
    """Print a markdown summary table of all attack test outcomes."""
    if not _RESULTS:
        return
    tested_level = session.config.getoption("--level").upper()
    print(f"\n\n### Attack Test Results ({tested_level} MODE)\n")
    print("| Test | LOW expected | HIGH expected | Outcome |")
    print("|---|---|---|---|")
    for name, low_exp, high_exp, status in _RESULTS:
        print(f"| {name} | {low_exp} | {high_exp} | {status} |")
