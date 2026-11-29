#!/usr/bin/env bash
# One command, one unattended run. No API key, no network, about 15 seconds.
#
#   ./scripts/demo.sh            review a pull request, fix a failing test
#   ./scripts/demo.sh --slow     use the 9-second test suite so you can attach
#                                `python3 -m agw monitor --latest --follow`
set -euo pipefail

cd "$(dirname "$0")/.."
export PYTHONPATH="${PYTHONPATH:-}:src"
export NO_COLOR="${NO_COLOR:-}"

MODE="normal"
if [ "${1:-}" = "--slow" ]; then MODE="slow"; fi

echo "agentware-killswitch - demo ($MODE)"
echo

if [ "$MODE" = "slow" ]; then
  FIXTURE="demo/fixture-slow"
  SANDBOX=".sandbox/demo/slow"
  STEPS=12
else
  FIXTURE="demo/fixture"
  SANDBOX=".sandbox/demo/repo"
  STEPS=30
fi

python3 - "$FIXTURE" "$SANDBOX" <<'PY'
import sys
from pathlib import Path
import agw.fixture as fixture

fixture.make_repo(Path(sys.argv[1]), Path(sys.argv[2]))
print(f"  sandbox checkout: {sys.argv[2]}")
PY

echo "  input:            demo/prs/1042.md"
echo
echo "-- run ----------------------------------------------------------------"

set +e
python3 -m agw run \
  --task pr_review \
  --input demo/prs/1042.md \
  --repo "$SANDBOX" \
  --trivial-paths tests/,docs/,src/ \
  --max-steps "$STEPS"
STATUS=$?
set -e

RUN_ID="$(ls -1t runs | head -1)"
echo
echo "-- audit --------------------------------------------------------------"
python3 -m agw verify "traces/${RUN_ID}.jsonl"
echo "  status : runs/${RUN_ID}/status.json"
echo "  report : reports/${RUN_ID}/review.md"
echo "  trace  : traces/${RUN_ID}.jsonl"
echo
echo "  Kill it mid-run next time:   ./scripts/demo-kill.sh"
echo "  Watch it live:               python3 -m agw monitor --latest --follow"

exit "$STATUS"
