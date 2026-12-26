#!/usr/bin/env sh
# Step gate, for Linux and macOS. The same steps as check.ps1.
#   ./check.sh
# Run it before and after every change; nothing advances on red.
set -u
py="${PYTHON:-.venv/bin/python}"
failed=""

step() {
    name="$1"; shift
    printf '\n=== %s ===\n' "$name"
    "$@" || failed="$failed $name"
}

step "format"   "$py" -m ruff format --check .
step "lint"     "$py" -m ruff check .
step "types"    "$py" -m mypy
step "unit"     "$py" -m pytest tests/unit
step "negative" "$py" -m pytest tests/negative
step "interop+differential" "$py" -m pytest tests/interop tests/differential
step "full"     "$py" -m pytest

if [ -n "$failed" ]; then
    printf '\nFAILED:%s\n' "$failed"
    exit 1
fi
printf '\nALL GREEN\n'
