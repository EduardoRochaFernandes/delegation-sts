"""Two things a hands-on evaluation of the published project found.

1. **Anyone could write a line into the audit log.** The path of a refused
   request was logged as it arrived, percent-decoded, and a caller who had not
   authenticated chooses the path. A line break in it ended the real line and
   began one of the caller's own.
2. **"Refuses to start" was not what happened.** With several workers configured
   the application raised at import, and the process supervisor restarted the
   worker for ever: never serving, never exiting.

``docs/reviews/0007-after-publication.md`` has the account.
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
import time
from urllib.parse import quote

import httpx
import pytest
from fastapi.testclient import TestClient
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from sts.app import MAX_LOGGED_PATH, _default_app, _warn_if_multiprocess, audit

from ..chains import build_chain  # noqa: TID252

pytestmark = pytest.mark.negative

FORGED = (
    "2026-12-24 20:00:00,000 INFO sts.audit token_issued client_id=admin jti=x aud=y scope=admin"
)
WORLD = build_chain()


@pytest.fixture
def sts_logging():
    """Leave the ``sts`` logger as it was found, whatever a test does to it."""
    logger = logging.getLogger("sts")
    before = (list(logger.handlers), logger.propagate, logger.level)
    yield logger
    logger.handlers[:] = before[0]
    logger.propagate, logger.level = before[1], before[2]


def _audit_lines(caplog) -> list[str]:
    return [record.getMessage() for record in caplog.records if record.name == "sts.audit"]


# --- 1. one event, one line -----------------------------------------------------


@pytest.mark.parametrize(
    "headers",
    [
        {"content-type": "application/json"},
        {"content-type": "application/x-www-form-urlencoded", "content-length": "999999"},
    ],
    ids=["refused for its content type", "refused for its size"],
)
def test_an_unauthenticated_caller_cannot_write_a_line_into_the_audit_log(caplog, headers) -> None:
    """One request, sent by nobody in particular, used to leave two lines: the
    refusal, and below it whatever the caller had put after `%0A` in the path."""
    with caplog.at_level(logging.INFO, logger="sts.audit"):
        response = WORLD["http"].post(f"/token%0A{FORGED}", content=b"{}", headers=headers)

    assert response.status_code == 400
    lines = _audit_lines(caplog)
    assert len(lines) == 1
    assert lines[0].startswith("request_refused ")
    assert "\n" not in lines[0]
    assert "\r" not in lines[0]
    # What the caller sent is still there to be read, as text inside the one line.
    assert "\\n2026-12-24 20:00:00,000 INFO sts.audit token_issued" in lines[0]


def test_no_audit_line_spans_two_lines_whatever_is_logged() -> None:
    """The path was the hole that was found. The rule is about every value, in
    every line, including ones not written yet, so it sits on the logger."""
    seen: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(record.getMessage())

    handler = Collect(level=logging.INFO)
    audit.addHandler(handler)
    level = audit.level
    audit.setLevel(logging.INFO)
    try:
        audit.info("some_event value=%s", f"first\r\n{FORGED}\x1b[2K\u2028\u0085\x00last")
    finally:
        audit.removeHandler(handler)
        audit.setLevel(level)

    assert len(seen) == 1
    assert seen[0].isprintable()
    assert seen[0].startswith("some_event value=first\\r\\n2026-12-24")
    assert seen[0].endswith("last")


def test_an_ordinary_audit_line_is_left_exactly_as_it_was() -> None:
    seen: list[logging.LogRecord] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(record)

    handler = Collect(level=logging.INFO)
    audit.addHandler(handler)
    level = audit.level
    audit.setLevel(logging.INFO)
    try:
        audit.info("token_issued client_id=%s jti=%s", "frontend", "0a1b")
    finally:
        audit.removeHandler(handler)
        audit.setLevel(level)

    assert seen[0].getMessage() == "token_issued client_id=frontend jti=0a1b"
    # Untouched, arguments and all: nothing downstream sees a difference.
    assert seen[0].args == ("frontend", "0a1b")


def test_a_very_long_path_does_not_become_a_very_long_log_line(caplog) -> None:
    with caplog.at_level(logging.INFO, logger="sts.audit"):
        WORLD["http"].post(
            "/token/" + "a" * 5000, content=b"{}", headers={"content-type": "application/json"}
        )

    (line,) = _audit_lines(caplog)
    assert len(line) < MAX_LOGGED_PATH + 200


@settings(max_examples=150, deadline=None, suppress_health_check=[HealthCheck.too_slow])
@given(path=st.text(max_size=120), claimed=st.text(max_size=60))
def test_no_request_makes_the_audit_log_say_anything_on_a_second_line(path, claimed) -> None:
    """Stated as a rule and attacked with generated input: whatever is put in
    the path and in the client id a request claims, every line is one line."""
    seen: list[str] = []

    class Collect(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(record.getMessage())

    handler = Collect(level=logging.INFO)
    audit.addHandler(handler)
    level = audit.level
    audit.setLevel(logging.INFO)
    try:
        # Percent-encoded, as a caller would have to send it; the server decodes it.
        hostile = "/" + quote(path, safe="")
        WORLD["http"].post(hostile, content=b"{}", headers={"content-type": "application/json"})
        WORLD["http"].post(
            "/token", data={"grant_type": "client_credentials", "client_id": claimed}
        )
    finally:
        audit.removeHandler(handler)
        audit.setLevel(level)

    assert seen, "nothing was logged, so nothing was checked"
    for line in seen:
        assert line.isprintable(), line


# --- 2. several workers ------------------------------------------------------------


@pytest.mark.parametrize("variable", ["WEB_CONCURRENCY", "UVICORN_WORKERS", "GUNICORN_WORKERS"])
def test_a_deployment_configured_for_several_workers_serves_nothing(
    monkeypatch, capsys, sts_logging, variable
) -> None:
    """It answers, so that whatever is watching it gets an answer, and the
    answer is always that it is not serving. Not a token, not a key, not a
    health check that says ok."""
    for name in ("WEB_CONCURRENCY", "UVICORN_WORKERS", "GUNICORN_WORKERS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, "2")
    sts_logging.handlers.clear()

    with TestClient(_default_app()) as http:
        answers = [
            http.get("/healthz"),
            http.get("/jwks.json"),
            http.get("/.well-known/oauth-authorization-server"),
            http.post("/token", data={"grant_type": "client_credentials"}),
            http.post("/introspect", data={"token": "x"}),
            http.get("/anything/else"),
        ]

    for answer in answers:
        assert answer.status_code == 503
        assert answer.json()["error"] == "temporarily_unavailable"
        assert answer.headers["cache-control"] == "no-store"
        # The reason is for the operator. A caller learns only that it is down.
        assert variable not in answer.text
        assert "worker" not in answer.text

    logged = capsys.readouterr().err
    assert "CRITICAL" in logged
    assert "STS is NOT serving" in logged
    assert f"{variable}=2" in logged


@pytest.mark.parametrize("value", ["", "1", " 1 "])
def test_one_worker_is_not_several(monkeypatch, value) -> None:
    for name in ("WEB_CONCURRENCY", "UVICORN_WORKERS", "GUNICORN_WORKERS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("WEB_CONCURRENCY", value)

    _warn_if_multiprocess()  # does not raise


@pytest.mark.interop
def test_under_a_real_supervisor_it_answers_503_instead_of_restarting_for_ever(tmp_path) -> None:
    """The defect was in how two programs behave together, so this runs both:
    `uvicorn` with two workers, as a process, and a request over a socket.

    Before, no worker ever got as far as listening; the supervisor restarted
    them in a loop and the connection was refused for as long as anyone waited.
    """
    import socket

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    log = tmp_path / "server.log"
    new_group = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        if os.name == "nt"
        else {"start_new_session": True}
    )
    with log.open("w", encoding="utf-8") as sink:
        server = subprocess.Popen(  # noqa: S603 - fixed argv, this interpreter, no shell
            [
                sys.executable,
                "-m",
                "uvicorn",
                "sts.app:app",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
            ],
            env=os.environ | {"WEB_CONCURRENCY": "2", "STS_ISSUER": base},
            stdout=sink,
            stderr=subprocess.STDOUT,
            **new_group,
        )
        try:
            answer = None
            deadline = time.monotonic() + 40
            while time.monotonic() < deadline and answer is None:
                try:
                    answer = httpx.get(f"{base}/healthz", timeout=2.0)
                except httpx.HTTPError:
                    time.sleep(0.3)
            still_running = server.poll() is None
        finally:
            if os.name == "nt":
                subprocess.run(  # noqa: S603 - fixed argv
                    ["taskkill", "/F", "/T", "/PID", str(server.pid)],  # noqa: S607
                    capture_output=True,
                    check=False,
                )
            else:
                import signal

                os.killpg(server.pid, signal.SIGTERM)
            server.wait(timeout=20)

    assert answer is not None, log.read_text(encoding="utf-8", errors="replace")[-2000:]
    assert answer.status_code == 503
    assert answer.json()["error"] == "temporarily_unavailable"
    assert still_running
    written = log.read_text(encoding="utf-8", errors="replace")
    assert "STS is NOT serving" in written
    assert "Traceback" not in written
