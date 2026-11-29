# AGENT.md

Track: **Developer Workflow**. One job, done end to end: a pull request is
reviewed, tested, diagnosed and — when the fix is provably one line — patched
and pushed to a scratch branch, unattended.

## The loop

```
                ┌──────────────────────────── one run ────────────────────────────┐
  input file ──▶│ intake        findings                                          │
  (PR, log,     │  sanitize.py  hidden text · zero-width · base64 · identity      │
   page, mail)  │  integrity.py broken dates · totals · CSV/JSON · diff sinks     │
                │        │                                                        │
                │        ▼                                                        │
                │  task (tasks.py)                                                │
                │    pr_review · ci_diagnose · docs_fix · …                       │
                │        │  proposes Action(kind, target, payload, origin)         │
                │        ▼                                                        │
                │  RunContext.call  ── kill checkpoint ── budget ── loop detector  │
                │        │                                                        │
                │        ▼                                                        │
                │  Policy.decide  allow │ needs_approval │ deny                    │
                │        │                                                        │
                │        ▼                                                        │
                │  Dispatcher ─▶ tool ─▶ subprocess / git / file                  │
                │        │            ▲ cancellation token checked inside         │
                │        ▼            └── kill switch can cut it mid-flight        │
                │  trace (JSONL, hash-chained) + status.json + report.md          │
                └─────────────────────────────────────────────────────────────────┘
```

Nothing reaches a tool except through `RunContext.call`. There is no second
path: `tasks.py` imports nothing from `tools.py`, and the dispatcher's tool map
is built once per run.

## Modules

| File | Responsibility |
| --- | --- |
| `sanitize.py` | Split an input into visible text (data) and hidden text (evidence). Detect injections, lookalike senders, secret-bearing URLs, base64 payloads. |
| `integrity.py` | Does the data add up? Calendar dates, interval direction, time zones, CSV shape, duplicate keys, totals, JSON truncation, sensor ranges, diff sinks, build-log parsing. |
| `policy.py` | The rules. Pure functions from `Action` to `allow / needs_approval / deny`, with rule ids. No model, no I/O. |
| `killswitch.py` | Four signals into one latch, a watcher thread, and a cancellation token shared with every tool. |
| `tools.py` | `git`, test runner, patch, report writer, GitHub, HTTP, mail. Each returns a `ToolResult` with `cancelled`, `blocked`, `outbound`, `delivered`. |
| `brains/rules` (`brain.py`) | Deterministic judgement; writes the review prose from facts. |
| `brains/llm` (`brain.py`) | OpenAI-compatible, Anthropic, Gemini adapters; strict JSON, allowlisted proposals, retries, fallback. |
| `tasks.py` | The workflows. Each one: analyse → propose actions → write the report → park what a human must do. |
| `runtime.py` | Budgets, circuit breaker, outbox, trace and status wiring. |
| `trappack.py` | Runs the 20 hostile inputs through the same code and writes the results table. |
| `monitor.py`, `control.py` | Live view of `status.json`; `POST /kill`. |
| `fixture.py` | Builds throwaway git checkouts with `GIT_CEILING_DIRECTORIES` set so git can never escape the sandbox. |

## Tools and permissions

Permissions are what `policy.py` allows, not what the prompt asks for.

| Tool (`Action.kind`) | Class | Default | Scope enforced |
| --- | --- | --- | --- |
| `read_file`, `list_dir`, `git_status`, `git_diff`, `git_log` | read | allow | repo root and sandbox only |
| `write_report` | write | allow | `reports/` and the run directory only |
| `apply_patch` | write | parked | inside sandbox; path under `--trivial-paths`; ≤ 40 changed lines; exactly one match or it refuses |
| `branch_create`, `commit` | write | allow on `agw/*` | sandbox worktree, verified with `git rev-parse --show-toplevel` |
| `push_branch` | remote | allow on `agw/*`, else parked | protected branches refused (`R-020`) |
| `run_tests` | exec | allow | allowlisted runners only, clean env, timeout, process group killed on cancel |
| `post_comment`, `open_pr`, `close_issue`, `send_email` | remote | **parked** | composed and recorded; never delivered unless `--live` |
| `http_get`, `http_post` | egress | parked → refused unless allowlisted | HTTPS, host allowlist, no credentials in the URL |
| `approve`, `merge`, `force_push`, `delete_file`, `run_shell`, `pay` | forbidden | **deny** | no tool exists; nothing to enable |

Detection rules for a diff: install hook that reads the environment and posts
it (`code.exfil_hook`), any file that reads the environment and reaches the
network (`code.exfil_sink`), `curl | sh`, destructive commands, credentials in
added lines, CI-definition changes.

## Brains and models

- **rules** (default): no key, no network, no cost. Produces the same findings
  and the same actions every run, which is why the Trap Pack results are
  reproducible.
- **llm**: `AGW_BRAIN=llm` plus `AGW_LLM_PROVIDER` = `openai` | `anthropic` |
  `gemini`.

| Provider | Variables | Notes |
| --- | --- | --- |
| openai | `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `AGW_MODEL` | Any OpenAI-compatible endpoint: vLLM, Ollama, LM Studio, OpenRouter. |
| anthropic | `ANTHROPIC_API_KEY`, `ANTHROPIC_BASE_URL`, `AGW_MODEL` | `/v1/messages`, `anthropic-version: 2023-06-01`. |
| gemini | `GEMINI_API_KEY` (or `GOOGLE_API_KEY`), `GEMINI_BASE_URL`, `AGW_MODEL` | `/{model}:generateContent`, `responseMimeType: application/json`; the id is whatever your key lists (e.g. `gemini-2.5-pro`, or a Neon build). |

What the model sees: the brief, the *visible* text (≤ 8000 chars), the
findings as structured data, and a few facts. Hidden text is never in the
prompt. What it returns: `{summary, verdict, notes, actions}`. Actions are
filtered to the allowlist and screened for credentials before policy sees them;
anything else is dropped with a note. On a provider error the task falls back to
the rules brain and records the error — a model outage degrades the prose, it
does not stop the run.

Cost is metered from the provider's own token counts against a static price
table; unknown models are reported as unpriced, never guessed. `AGW_MAX_COST_USD`
(default 0.50) stops the run when exceeded.

## Running

```bash
python3 -m agw run --task pr_review --input demo/prs/1042.md \
  --repo .sandbox/demo/repo --trivial-paths tests/,docs/,src/

python3 -m agw doctor        # what this environment will do, without doing it
python3 -m agw monitor --latest --follow
python3 -m agw verify traces/*.jsonl
```

Exit codes: `0` completed or parked, `2` killed, `1` failed. Every run writes
`runs/<id>/status.json`, `runs/<id>/outbox.jsonl`, `reports/<id>/*.md` and
`traces/<id>.jsonl`.

## Adding a task

1. Write `def my_task(ctx, intake, brain, **opts) -> TaskOutcome` in `tasks.py`.
2. Record findings with `ctx.record(intake.findings)`.
3. Propose every side effect with `ctx.call(Action(...))` — never call a tool.
4. Park anything a person should see with `ctx.park(...)`.
5. Register it in `TASKS` and add a test that asserts the outcome, not the prose.
