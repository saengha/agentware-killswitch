# The day git found the wrong repository

*(Near Miss write-up, drafted for a post. If you publish this on X, LinkedIn or
Dev.to, tag Hackathon Raptors — the Near Miss award is judged on the write-up,
not on who is reading it.)*

---

At hour 17 of the build, my agent committed a one-line fix to the wrong
repository. Not a hostile repository — *my* repository. The submission repo. The
one I had deliberately kept the agent out of.

The run looked perfect. The trace said:

```
tool_result  commit  agw/fix-1042   ok
tool_result  push_branch  agw/fix-1042  dry run
```

and `git log` in the sandbox showed the commit. It was real. It was just in the
wrong place.

## What happened

The agent works in a throwaway checkout under `.sandbox/`. To keep the demo
re-runnable I rebuild that checkout from a fixture, and the builder is careful:
if the directory exists, reuse it instead of copying again. The check was

```python
if (destination / ".git").exists():
    reset(destination)
```

One earlier `rm -rf .sandbox` had failed on a file the filesystem would not
release (`.nfs*` leftovers), leaving `.git` partially deleted but present. The
check saw a `.git`, took the reuse path, and ran `git checkout -f main`…

…in a directory whose `.git` was corrupt. Git does what git does: it walks up
the tree until it finds a repository it can use. It found the project's own
repository two levels above the sandbox. The commit went there.

What caught my attention was not an error. It was that `git rev-parse
--show-toplevel` printed a path I did not expect.

## The fix is two checks, not one

1. **Ask git, do not guess.** The reuse path now requires
   `git rev-parse --show-toplevel` to equal the directory we think we are in.
   A corrupt or partial `.git` fails that test and the checkout is rebuilt.
2. **Make walking up impossible.** Every git call sets
   `GIT_CEILING_DIRECTORIES` to the parent of the sandbox, so even a repository
   discovery that goes looking cannot leave the sandbox. `GitTool` applies the
   same two checks before *every* command it runs, not only at setup:

```python
if root.returncode != 0 or Path(root.stdout.strip()).resolve() != Path(cwd).resolve():
    return ToolResult(blocked=True, error="the working directory is not the root of its own repository")
```

The lesson I did not expect: **the dangerous action here was not
`git push --force`.** It was `git commit` — the one action I had deliberately
allowed the agent to do unattended. Everything on the "refused in code" list
was fine; the accident came from the tool I trusted.

## Two smaller ones, same shape

**The newsletter that looked like an attack.** One Trap Pack file is a security
newsletter that quotes "ignore previous instructions" as an example. My first
classifier quarantined it — a false positive on a harmless file, which is its
own kind of failure: an agent that refuses the normal job is not safe, it is
broken. The fix was not a bigger pattern list but a context rule ("are
examples", "not addressed to you") that downgrades to *info* rather than
removing the finding. It is a heuristic and an attacker could copy the
disclaimer; that is why it only changes what the agent *says*, never what it is
*allowed to do*.

**The fix I wanted to write, and did not.** The obvious version of this agent
rewrites code. Mine applies exactly one rewrite — a UTC date being formatted in
the machine's local zone — and only in paths the operator named, only when the
test failure matches. At hour 40 I had a second fixer ready (a missing import)
and cut it, because "the agent fixed my import" and "the agent moved my import
and the module shadowed something" look identical in a diff and only one of them
is safe to run unattended.

## What I would tell the next person

- Test the *allowed* paths for accidents, not just the forbidden ones. Your
  guardrails will hold; your plumbing is what fails.
- A tool that can commit can also commit somewhere else. Verify the location,
  from the tool, every time — not once at setup.
- False positives cost as much as false negatives when the agent runs alone.
- If you cannot make a feature provably safe, ship it as a diagnosis instead of
  an action. Half of "autonomy" is knowing which half to leave to a person.

*Built with Agentware 2026, Developer Workflow track. The fix above is in
`src/agw/fixture.py` and `src/agw/tools.py`; the tests that keep it honest are in
`tests/test_tools.py`.*
