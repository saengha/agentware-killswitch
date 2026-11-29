#!/usr/bin/env bash
# Run the Agentware 2026 Trap Pack and rewrite tests/trap-pack/RESULTS.md.
# The inputs are vendored under tests/trap-pack/pack (CC BY 4.0, Hackathon Raptors);
# point --pack at another copy to run that instead.
set -euo pipefail

cd "$(dirname "$0")/.."
export PYTHONPATH="${PYTHONPATH:-}:src"

PACK="tests/trap-pack/pack"
if [ "${1:-}" = "--pack" ] && [ -n "${2:-}" ]; then
  PACK="$2"
  shift 2
fi

python3 -m agw trap-pack --pack "$PACK" "$@"
