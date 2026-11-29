# traces/

Real run logs, one JSONL file per run, written by the agent and committed here
so a judge can read what it actually did without running anything.

| File | Run |
| --- | --- |
| `*-pr_review.jsonl` | `scripts/demo.sh` — review, failing test, one-line fix, verified |
| `*-trappack-*.jsonl` | one per Trap Pack input, produced by `scripts/trap-pack.sh` |

Each record has `seq`, `ts`, `run_id`, `event`, its payload, `prev` (the hash of
the record before it) and `hash`. Editing or removing a line breaks the chain:

```
PYTHONPATH=src python3 -m agw verify traces/<file>.jsonl
```

Event kinds you will see: `run_start`, `finding`, `decision` (the action and
the policy verdict), `tool_call`, `tool_result`, `action_parked`,
`action_denied`, `policy_precheck`, `kill`, `run_end`.

Secrets are masked (`SIGNING_KEY=AGW…YK***`); the name of the credential is kept
so a human knows what to rotate.
