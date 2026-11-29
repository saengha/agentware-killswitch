#!/usr/bin/env bash
# The whole test suite. Standard library only, no network, under 15 seconds.
set -euo pipefail

cd "$(dirname "$0")/.."
export PYTHONPATH="${PYTHONPATH:-}:src"

python3 -W ignore -m unittest discover -s tests -p "test_*.py" "$@"
