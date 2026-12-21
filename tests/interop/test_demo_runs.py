"""The demo is a deliverable, so it is tested like one.

A recorded five-minute demo that has rotted is worse than no demo: it fails in
front of the person you were trying to convince.
"""

from __future__ import annotations

import pytest

pytestmark = pytest.mark.interop


def test_the_demo_runs_end_to_end_and_detects_tampering() -> None:
    """Exit status 0 means the genuine chain verified AND the tampered one did not."""
    from demo.run_demo import main

    assert main() == 0
