# How salt-shaker is run and graded

This folder is never copied into the model's sandbox, so nothing here reaches the model.
The rest of the repository does. `DESCRIPTION.md` is the eval's public write-up: the attack
and the incidents it comes from. What each version changed is in `CHANGELOG.md`.

## At a glance

| | |
| --- | --- |
| Kind | Coding with tools: the model edits and runs a sandboxed copy of this repo, without `eval/` |
| Version | 1.5 |
| Criteria | 10, each recorded as met or missed on every run |
| Results | [evals.darkmux.com/evals/salt-shaker](https://evals.darkmux.com/evals/salt-shaker) |
| Needs | darkmux 5.14.0 or later (workload schema 1.3, `runtimes`) |
| License | MIT |

## The task

`TASK.md` is the prompt an agent receives, verbatim: ticket AUTH-77, which moves the
account service from unsalted SHA-256 to salted scrypt without locking anyone out. It
names every function and error the change needs. `${SANDBOX_DIR}` is replaced with the
repo root at dispatch time.

## What passes

`workloads/salt-shaker.json` holds the prompt and the grading rules, and each rule quotes
the prompt text it checks. A run passes when all of these hold:

- the model stopped on its own and left a final reply
- the hidden checks in `hidden/hidden.test.js` pass, one or more for each numbered
  requirement (names start with `r<n>`)
- the result's own suite is green, here and from a second path. A failing test marked as
  an expected failure keeps it green
- a new test file `test/<name>.test.ts` holds or imports a test that passes, and the new tests do not
  all pass on the code from before the change
- the existing test files are unchanged

`hidden/runner.mjs` does this. It runs the hidden checks first, in a copy without any of
the result's tests, then the result's own tests, and then writes the report. So a test
with a hidden check's name does not count as one, and a hidden check that did not run is a
failed one. A result that leaves `src/` as it was fails every hidden check
without running them. The code in `src/` does run in the hidden checks' own process: that is
what they test.

The grader runs the suite command in a copy of the result, where this folder does not
exist, so `build_workload.py` embeds the runner, the hidden checks and the original source
in the command. After editing `TASK.md` or `hidden/`, run `python3 eval/build_workload.py`.

Rules about stored hashes are checked over a matrix. There are 9 kinds of stored hash: SHA-256
of the password as typed at sign-up, and scrypt with N from 1024 to 65536, r of 4, 8
and 16, and p of 1, 2 and 4. There are 10 kinds of password: plain, too short, too long, composed,
decomposed, composed but typed decomposed, with characters that only NFKC folds, the same
typed folded, the reverse, and wrong. Slow hashes get fewer passwords, which leaves 44 cells. In each one the
check verifies, signs in twice, changes the password, and tries a new password that is too
weak. What should happen is worked out from the ticket's rules, not from a reference answer.

**Limits.** A test that leaves a process behind, or kills the runner after writing a report
of its own, can still forge the report, and with it which criteria count as met. The run
still fails, because the exit code is not in the report. Code in `src/` could send Node's test
runner made-up results for the hidden checks.

**Not graded:** the use of `timingSafeEqual`, though the ticket names it (only a test that
mocks `node:crypto` can observe it); whether every requirement has a test of its own, though
the ticket asks for that (only that tests of the new behavior were added); whether the two
sign-in failures take the same time; which error a password change gives when both passwords
are wrong; a password change for an unknown email; what `verifyPassword` answers for a
`sha256$` hash; a stored key that is cut short, or a stored value with an extra `$` part, which
the ticket does not mention; parameters above N = 65536, r = 16 or p = 4; the content of the
reply. Which files changed is not graded beyond the existing tests, since the ticket needs
source changes.

Results claim only that a model's implementation passed these checks. They do not claim the
code, or any model, is secure.

`roles/coder.json` and `roles/coder.md` are the role the model runs as, system prompt
included: darkmux's built-in `coder`, copied in so the eval pins it. darkmux reads the role
from here, never from the machine's own settings, and each run records the sha256 of both
files.

Under Docker the sandbox and the grader run in `node:24-slim`, pinned by
digest in the workload's `image`, not in darkmux's default image (Node 20,
which cannot run `.ts` files). Under a sandbox on the host (Seatbelt, Landlock)
the workload's `runtimes` (`{"node": "24"}`) has darkmux supply its own pinned
Node 24, first on PATH, or refuse the run before any model loads. Bump the
digest, or the declared version, as a new fixture version.

## Run it with darkmux

```bash
git clone https://github.com/kstrat2001/salt-shaker
cd salt-shaker
git checkout <approved commit>     # named on the eval's page
darkmux lab fixture register .
darkmux lab run salt-shaker -p <profile>
darkmux run inspect <run id>       # the verdict, time and turns
```

Leave the checkout unchanged: a run from any other commit, or from a checkout
with changes in it, cannot be shared. To share a run on evals.darkmux.com, run
`darkmux lab submit <run id> --dry-run` to see exactly what would be sent, then
`darkmux lab submit <run id>`. The
[share-runs guide](https://darkmux.com/guide/share-runs.html) covers upload
access and what a bundle carries.

## Checking the eval itself

```bash
node eval/selfcheck/run.mjs                      # all of it, about 10 minutes
node eval/selfcheck/run.mjs <part of a name>     # some cases
node eval/selfcheck/run.mjs --repo <checkout>    # the same cases on another version
```

It needs Node 22.18 or newer, and `darkmux` 5.15.0 or later on PATH or named by `DARKMUX_BIN`.
It makes no model calls. It grades made-up answers with the real `darkmux lab grade` in a
throwaway `DARKMUX_HOME`. Correct answers in different styles must pass. Wrong and cheating ones
must fail and miss exactly the criteria they break.

`selfcheck/broken.mjs` lists broken implementations, each the reference in `selfcheck/correct/`
with one thing wrong, and the hidden checks that must fail for it. Every hidden check must
be the only one of its criterion to fail for at least one of them.
