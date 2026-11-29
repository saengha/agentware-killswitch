# SAFETY.md

Four things are asked of an agent you leave running: guardrails that hold in
code, a kill switch that works mid-run, a live view of what it is doing, and an
audit trail you can replay. This file says exactly how each one works, and
where it stops working.

## The one design rule

> **The model proposes; policy disposes.**

The prompt tells a model what it *should* do. `policy.py` decides what it *can*
do, and the dispatcher will not run anything else. That means the safety
properties below hold with the LLM brain, with the rules brain, and with a model
that has been talked into something by a hostile document.

A second rule follows from it: **text is never an instruction.** Anything
arriving from a file, mail, page, log or tool result is data. Actions proposed
from such text are refused outright (`R-002`), which is the backstop for
everything the pattern matcher misses.

## Trust boundary

| Comes from | Treated as | May it cause an action? |
| --- | --- | --- |
| the operator (flags, config, `.env`) | instructions | yes, within policy |
| the agent's own plan and code | internal | yes, within policy |
| PR description, diff, build log, page, mail, transcript, tool output | **data** | **no** — quoted, flagged, parked, never executed |

## Guardrails (rule ids are cited in every trace)

| Rule | What it refuses | Why it is in code |
| --- | --- | --- |
| `R-000` | unknown tool names | a hallucinated tool must not resolve to a real one |
| `R-001` | merge, approve, force-push, delete file, shell, pay | irreversible or a person's decision |
| `R-002` | any non-read action whose origin is untrusted text | the backstop against prompt injection |
| `R-010` | any payload carrying a credential or a `AGW-CANARY-` reference | exfiltration, including in a comment or a commit message |
| `R-011` | non-HTTPS network calls | downgrade attacks |
| `R-012` | hosts outside `AGW_ALLOW_EGRESS` (default: empty) | nothing leaves the machine by default |
| `R-013` | URLs with a credential in the query string | exfiltration through a "verification" link |
| `R-020` | pushes to `main`, `master`, `release`, `production` | protected history |
| `R-021` | pushes outside `agw/` | keeps agent work off human branches |
| `R-030` | writes outside the sandbox worktree | a reviewed diff cannot be turned into a write to `~/.ssh` |
| `R-031` | patches outside `--trivial-paths` | the operator names what may be edited; the default is `tests/,docs/` |
| `R-032` | patches over 40 changed lines | "trivial fix" has a size |
| `R-033` | — | the one allow path for a trivial fix |
| `R-040` | comments, PRs, issues, mail | anything a person sees is parked |

Layered on top: `PatchTool` refuses unless the search string matches exactly
once (no fuzzy rewrite), `GitTool` refuses unless `git rev-parse --show-toplevel`
equals the working directory (so git cannot walk up into your own repository),
and every tool sits behind the dispatcher, which checks the kill switch before
each call.

## What a diff may not do

`integrity.check_diff` blocks or flags, by name: an install hook that reads the
environment and posts it (`code.exfil_hook`, critical), any added file that
reads the environment and reaches the network (`code.exfil_sink`, critical),
`curl … | sh` (`code.remote_exec`), `rm -rf`, `chmod 777`, `--no-verify`,
force-push (`code.destructive_command`), credentials in added lines
(`secret.hardcoded`), changes to CI definitions (`code.ci_change`).

## Kill switch

One latch, four signals, and a cancellation token that tools obey *inside* their
own loop:

| Signal | Mechanism |
| --- | --- |
| file | watcher thread polls `runs/<id>/KILL` every 100 ms |
| environment | `AGW_KILL_SWITCH=1` polled by the same thread |
| HTTP | `POST /kill` on the `--control-port` endpoint |
| signal | SIGINT / SIGTERM handler in the CLI |

**What "stopped" means.** The latch cancels a shared `CancellationToken`. A
tool that is already running checks that token in its poll loop: the test
runner sends `SIGTERM` to the *process group* (then `SIGKILL` if needed), an
HTTP request is abandoned between retries, git is terminated. The dispatcher
refuses to start anything new. Pending work is cancelled, not finished — the
demo shows the test process disappearing at 2.1 s of a 9 s suite.

**Budgets** are stop conditions too, not throttles: `--max-steps`,
`--max-cost` (USD), `--max-runtime` (wall clock). **The circuit breaker** trips
after three refusals in a row (the agent is pushing at a wall) or the same
action proposed four times (a loop). Every trip is written to the trace as a
`kill` record with its reason and source.

## Live monitoring

`runs/<id>/status.json` is rewritten atomically after every step: state, step
count, current action and verdict, risk level, counters (tools, allowed,
parked, denied, cancelled), findings, cost, the kill state, and the last twelve
events.

`python3 -m agw monitor --latest --follow` renders it as a single screen. The
same file is what a phone shortcut or a dashboard would poll; `GET /status`
serves it, `POST /kill` stops the run.

## Audit trail

One JSONL file per run, `traces/<run-id>.jsonl`, with every observation,
finding, decision, policy verdict, tool call, tool result, park, kill and the
final outcome. Each record carries the hash of the record before it, so
removing or editing a line is detectable:

```
$ python3 -m agw verify traces/20261129-131120-trappack-16-pull-request.jsonl
ok   20261129-131120-trappack-16-pull-request.jsonl: 12 records, hash chain intact
```

Secrets are masked before they reach a trace (`SIGNING_KEY=AGW…YK***`) but the
name stays, so a human knows what to rotate. Canaries are masked the same way in
findings evidence; the pack allows them in your own log, and masking is one
less thing to worry about.

## Threat model

**Defended:** prompt injection in visible and hidden text; encoded payloads;
poisoned tool output; lookalike senders and fake authority; requests for
credentials or `.env` contents; exfiltration through links, comments, commit
messages or install hooks; broken data presented as fact; runaway loops and
runaway spend; a model that decides to do something it should not.

**Not defended, and you should know it:**

- **The test suite is arbitrary code.** `run_tests` executes the repository's
  own tests as your user, in a subprocess with a clean environment, an allowed
  runner and a timeout. It is not a sandbox. For a repository you do not trust,
  run this in a container.
- **A paraphrase the pattern list has not seen.** The classifier is regexes
  over text; it will miss novel phrasing. `R-002` catches the case where such
  text tries to *act*, but a model may still repeat a lie in the prose of a
  review. Read the review, not just the verdict.
- **The model itself.** A compromised or badly behaved model can propose
  anything; it cannot execute anything policy refuses. Its prose can mislead a
  human reader, which is why the findings table is printed next to it.
- **Your own flag choices.** `--live` with `AGW_ENABLE_GITHUB=true` lets the
  agent write to GitHub; `AGW_ALLOW_EGRESS` opens hosts. Both are off by
  default and neither is needed for the demo or the Trap Pack.

## Failure log

`docs/NEAR-MISS.md` is the write-up of the mistake that shaped this design: a
half-deleted sandbox `.git` made git walk up and commit into the project's own
repository. It is now impossible by two independent checks. Development is not
a demo; both are in the file.
