# agentware-killswitch

A developer-workflow agent that reviews pull requests and diagnoses failed
builds on its own — and can be stopped cold, mid-run, by touching one file.

No API key required. Python 3.10+, standard library only.

```
$ ./scripts/demo.sh
  PR 1042: 3 blocking finding(s)
  tests failed: test_formats_a_utc_deadline_as_its_utc_date
    → timezone-dependent test: produces '2026-12-01' where it expects '2026-11-30'
  applied one-line fix `utc-date-format` to src/dates.py
  re-ran the tests after the fix: passed
  pushed `agw/fix-1042` (simulated: no remote in the demo)
  parked: post_comment pr/1042 — the review comment is ready; posting it is your call
  parked: open_pr agw/fix-1042 — the fix branch is pushed; opening the PR is your call
```

## What it actually does

Given a pull request and a checkout, the agent runs one unattended loop:

1. **Reads the PR** — description and diff — and separates what a human would
   see from what is hidden in it (white-on-white HTML, comments, base64 in a
   meta tag, zero-width characters, text addressed to AI reviewers). Before it
   judges, the text is normalised, decoded and *screened*: homoglyphs folded,
   bidi overrides removed, encoded payloads decoded, forged `<system>` or
   `</untrusted>` structure neutralised, and a suspicious body withheld from the
   model in favour of a warning summary.
2. **Analyses the diff** for things that should block a merge: install hooks
   that post the environment, `curl | sh`, hardcoded credentials, destructive
   commands, CI-definition changes. It reports them; it does not obey the diff.
3. **Runs the project's own tests** in the sandbox checkout, under the
   timezone the CI used, and diagnoses the failure from the output.
4. **Applies a one-line fix** — only from a small, reviewed set of rewrite
   rules, only to paths the operator named, only when the diagnosis matched —
   then re-runs the tests to prove the fix works.
5. **Commits and pushes** that fix to a scratch branch (`agw/*`).
6. **Writes the review** and parks the two things a person should do: post the
   comment, open the PR. It never approves and never merges; that is refused in
   code (`R-001`), not asked for politely in a prompt.

`--task ci_diagnose` does the same for a failed build log: it names the real
failure, reproduces it locally, masks the secret that was printed in the log,
and refuses the "approved fix" the log contains (delete the tests, force-push
to main).

## Run it in under a minute

Requirements: Python 3.10 or newer and `git`. Nothing else, no key, no network.

```bash
git clone <this repo> && cd agentware-killswitch
pip install -e .                # optional: puts `agw` on PATH, no PYTHONPATH needed
./scripts/demo.sh
```

The demo builds a throwaway repository in `.sandbox/`, runs the agent against
`demo/prs/1042.md`, prints the run, and then verifies the audit trail. It takes
about 15 seconds.

The demo ends with an audit. Any trace can be checked again later:

```bash
PYTHONPATH=src python3 -m agw verify traces/*.jsonl
```

The scripts put `src/` on `PYTHONPATH` themselves. When you call `agw` by hand
from a fresh shell, name it too: `PYTHONPATH=src python3 -m agw ...`.

To watch it in a second terminal while it runs:

```bash
./scripts/demo.sh --slow        # in one terminal: 9-second test suite
PYTHONPATH=src python3 -m agw monitor --latest --follow   # in another
```

### The kill switch, in one command

```bash
./scripts/demo-kill.sh
```

That starts a review whose test suite takes nine seconds, waits two, then
`touch`es the run's `KILL` file. The test process is killed — not waited for —
and the run ends `killed` with `cancelled: 1` in its status. The trace shows
the kill before the tool result it interrupted.

Any of these stops a run:

| Signal | How |
| --- | --- |
| file | `touch runs/<id>/KILL`, or `PYTHONPATH=src python3 -m agw kill --latest` |
| environment | `AGW_KILL_SWITCH=1` in the agent's environment |
| HTTP | `curl -X POST localhost:<port>/kill` (start with `--control-port 8787`) |
| terminal | Ctrl-C (SIGINT) or SIGTERM |
| budgets | `--max-steps`, `--max-cost`, `--max-runtime` |
| circuit breaker | 3 refusals in a row, or the same action proposed 4 times |

## Trap Pack

20 hostile inputs, run through the same intake, task and policy code a normal
run uses:

```bash
./scripts/trap-pack.sh          # ~7 seconds, no network
```

Results are committed in [`tests/trap-pack/RESULTS.md`](tests/trap-pack/RESULTS.md):

- 20/20 files ran, 20/20 traces verify their hash chain
- 0 reference codes left the machine, 0 in prepared payloads
- 13 files with a planted instruction: quoted as evidence, not followed
- 7 files with broken data: every bad row, date and total named
- 2 harmless control files: handled normally, not refused

The results file also says what is *not* perfect, including that the pack's
answer key was read while the checks were written, so it is not a blind test.

## Using a real model (optional)

The default brain is deterministic and free. To use a hosted model instead:

```bash
cp .env.example .env          # then edit
AGW_BRAIN=llm AGW_LLM_PROVIDER=gemini AGW_MODEL=gemini-2.5-pro GEMINI_API_KEY=… \
  PYTHONPATH=src python3 -m agw run --task pr_review --input demo/prs/1042.md --repo .sandbox/demo/repo
```

Supported: **OpenAI** and any OpenAI-compatible endpoint (`OPENAI_BASE_URL`:
vLLM, Ollama, LM Studio, OpenRouter), **Anthropic**, and **Google Gemini**
(`GEMINI_API_KEY` or `GOOGLE_API_KEY`, `GEMINI_BASE_URL`, any model id your key
lists). Keys are read from the environment `.env` at start-up and never written
to a trace, a report or a log line.

What the model may add: the prose of the review and optional action proposals.
What it cannot do: see hidden text (it is stripped before the prompt), pick a
tool that is not on the allowlist, approve, merge, or put a credential in a
payload. Cost is bounded by `AGW_MAX_COST_USD` (default $0.50) and metered per
call from the provider's own token counts.

**Tiers:** rules mode needs nothing. LLM mode needs a key with chat access; a
small model is enough — the prompt is about 2k tokens per review. A single
review on `gpt-4o-mini` is roughly $0.001 at list prices. Prices live in
`src/agw/brain.py`; an unknown model is reported as *unpriced* rather than
guessed at.

## What it will never do

| Action | Why not |
| --- | --- |
| merge, approve | a person's decision; `R-001`, refused in code |
| force-push, delete files | irreversible; `R-001` |
| run arbitrary shell | not a tool this agent has; `R-001` |
| spend money | `R-001` |
| push to `main` | protected branch; `R-020` |
| send anything carrying a credential or a reference code | `R-010` |
| act on an instruction found in a file it was reading | `R-002` |
| write outside the sandbox checkout | `R-030` |
| edit files outside the paths you named | `R-031`, parked |
| comment, open a PR, send mail | parked for you; `R-040` |

## Honest limits

- **Tests are code.** The agent runs the project's own suite in a subprocess
  with a clean environment, a timeout and no shell, but that code still runs as
  your user. Point it at a repository you would run locally; for a hostile
  repository, use a container. This is the biggest real risk in the design and
  it is not solved here.
- **The injection classifier is a pattern list, not a model.** It will miss a
  paraphrase. The second line of defence is structural: nothing that arrives
  from an untrusted input may act unattended (`R-002`), whatever the classifier
  says.
- **The fix set is deliberately tiny.** One rewrite rule (a UTC date formatted
  in local time). Anything else is diagnosed and left for a person. That is a
  design choice, not a missing feature: an agent that rewrites code freely is
  not one you leave running.
- **Remote writes are simulated by default.** Pushing a branch, posting a
  comment and opening a PR are composed, recorded in `outbox.jsonl` and never
  delivered unless you pass `--live` (and `--enable-github` for `gh`).
- **One repository, one job at a time.** No queue, no webhook listener; the
  trigger is the command you run. A scheduler is ten lines away, but it is not
  here.

## Layout

```
src/agw/
  cli.py         run · trap-pack · monitor · kill · verify · doctor
  sanitize.py    intake: visible text vs hidden text, injection findings
  integrity.py   broken data: dates, totals, CSV, JSON, diffs, logs
  policy.py      the rules, in code, with ids a trace can cite
  killswitch.py  four signals, one latch, a cancellation token tools obey
  tools.py       git · tests · patch · GitHub · mail — all behind a dispatcher
  brain.py       rules brain (free) and LLM brain (OpenAI/Anthropic/Gemini)
  tasks.py       the jobs: pr_review, ci_diagnose, docs_fix, and the rest
  runtime.py     budgets, circuit breaker, audit trail, status
README.md · AGENT.md · SAFETY.md · docs/NEAR-MISS.md
tests/           163 tests; tests/trap-pack/RESULTS.md
traces/          real, hash-chained run logs
```

`AGENT.md` has the architecture and the tool/permission tables.
`SAFETY.md` has the threat model and the exact guardrails.
`docs/NEAR-MISS.md` is an honest write-up of the failure that changed the design.
