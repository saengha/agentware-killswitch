#!/usr/bin/env bash
# The kill switch, shown on a tool call that is genuinely in flight.
#
# The test suite in demo/fixture-slow sleeps for nine seconds. We let the agent
# start it, wait two seconds, then touch the run's KILL file. The test process
# is killed, not waited for, and the run ends `killed`.
set -euo pipefail

cd "$(dirname "$0")/.."
export PYTHONPATH="${PYTHONPATH:-}:src"

python3 - <<'PY'
from pathlib import Path
import agw.fixture as fixture

fixture.make_repo(Path("demo/fixture-slow"), Path(".sandbox/demo/slow"))
print("  sandbox checkout: .sandbox/demo/slow (test suite: ~9s)")
PY

echo "  starting the run in the background ..."
set +e
python3 -m agw run \
  --task pr_review \
  --input demo/prs/1042.md \
  --repo .sandbox/demo/slow \
  --max-steps 12 > /tmp/agw-kill-demo.log 2>&1 &
AGENT_PID=$!
set -e

RUN_ID=""
for _ in $(seq 1 50); do
  RUN_ID="$(ls -1t runs 2>/dev/null | head -1 || true)"
  if [ -n "$RUN_ID" ] && [ -f "runs/${RUN_ID}/status.json" ]; then
    if python3 - "$RUN_ID" <<'PY'
import json, sys
state = json.load(open(f"runs/{sys.argv[1]}/status.json"))
raise SystemExit(0 if state.get("current", {}) and state["current"].get("kind") == "run_tests" else 1)
PY
    then
      break
    fi
  fi
  sleep 0.1
done

echo "  run ${RUN_ID} is inside the test suite; touching the kill file in 2s"
sleep 2
python3 -m agw kill --run "$RUN_ID" --reason "demo: operator stopped the run" >/dev/null
echo "  kill switch tripped"
echo

wait "$AGENT_PID" || true
sed -n '/KILLED/,$p' /tmp/agw-kill-demo.log || true
echo
echo "-- status -------------------------------------------------------------"
python3 -m agw monitor --run "$RUN_ID" --once --no-colour
echo
echo "-- audit --------------------------------------------------------------"
python3 -m agw verify "traces/${RUN_ID}.jsonl"
python3 - "$RUN_ID" <<'PY'
import json, sys
run = sys.argv[1]
for line in open(f"traces/{run}.jsonl", encoding="utf-8"):
    record = json.loads(line)
    if record.get("event") in ("kill", "tool_result"):
        if record.get("event") == "kill":
            print("  kill   :", record["stop"]["reason"], "via", record["stop"]["source"])
        elif record["result"].get("status") == "cancelled":
            print("  tool   :", record["action"]["kind"], "-> cancelled after",
                  record["result"]["duration_ms"], "ms")
PY
