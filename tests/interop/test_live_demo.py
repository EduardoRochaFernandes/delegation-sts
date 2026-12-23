"""The demo over real HTTP: a real server process, a real verifier process.

Everything else in the suite drives the application in-process. This is the one
place that proves the pieces work the way an operator would run them: `uvicorn`
configured purely from environment variables, a registry file on disk, the
evidence endpoint over a socket, and the verifier invoked as a command.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.interop


def test_the_live_demo_runs_end_to_end_and_detects_tampering(capsys) -> None:
    """Exit status 0 means the genuine bundle verified AND the tampered one did not."""
    from demo.live import main

    assert main([]) == 0

    out = capsys.readouterr().out
    assert "PASS" in out
    assert "FAIL" in out
