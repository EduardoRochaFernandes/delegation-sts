"""The mutation list still describes the code.

A mutation is a line of source and what to put in its place. When the source is
rewritten the line is no longer there and the mutation does nothing, which the
tool reports, an hour later. This says so in a second.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tools.mutate import MUTATIONS, TEST_PATHS

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize("target", MUTATIONS)
def test_every_mutation_applies_to_exactly_one_place(target) -> None:
    source = {m.path: (ROOT / m.path).read_text(encoding="utf-8") for m in MUTATIONS[target]}

    assert [m.name for m in MUTATIONS[target] if source[m.path].count(m.old) != 1] == []


def test_every_target_has_its_tests_and_no_name_twice() -> None:
    assert MUTATIONS.keys() == TEST_PATHS.keys()
    for target, mutations in MUTATIONS.items():
        names = [m.name for m in mutations]
        assert len(names) == len(set(names)), target
        assert [p for p in TEST_PATHS[target] if not (ROOT / p).exists()] == [], target
