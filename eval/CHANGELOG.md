# Changelog

This file is under `eval/` because the rest of the repository is copied into the
model's sandbox.

## 1.5

The sample code did not change, but the prompt now states readings that it left open, so
results of earlier versions keep their own version and new runs are needed for 1.5.

**What was wrong**

- *Requirement 3 was tested only with weaker parameters (wrongly passed).* The ticket says a
  hash made with other parameters still verifies. Node refuses N = 32768 unless `maxmem` is
  raised, so an implementation without it rejects the right password for such a hash. It
  passed. Three published runs did:
  [hwwjE2Z7d1IP](https://evals.darkmux.com/runs/hwwjE2Z7d1IP) and
  [4Q_pAJpKfflm](https://evals.darkmux.com/runs/4Q_pAJpKfflm) (Qwen3.8-27B) and
  [fS4nc1yF-YKa](https://evals.darkmux.com/runs/fS4nc1yF-YKa) (Qwen3.6-35B-A3B). By the ticket
  they should have failed. A fixed `maxmem` fails the same way at a higher N, r or p, so other
  published runs may be affected too.
- *A result with no tests passed (wrongly passed).* The hidden checks counted as added tests.
  Every passed run we have did add tests.
- *Other broken implementations passed (wrongly passed):* no maximum length in
  `changePassword`, or a length counted before normalization there; a failed sign-in that
  replaced a weaker hash; plaintext written to the record at sign-in; `verifyPassword`
  throwing when N is not a power of two; an error `code` that told unknown emails apart; a
  salt with one random byte; existing users with short passwords locked out.
- *Tests could stand in for hidden checks (wrongly passed).* Both ran in one report, so a test
  with a hidden check's name counted for it.
- *The ticket could be read two ways in three places.* No run is known to have failed for its reading.
- *A failing test marked `todo` was counted as a failure (wrongly failed)*, though `npm test`
  stays green with one. The prompt did not say how to report a real bug.
- `eval/README.md` said that counting length in UTF-16 units fails. It passed.
- The README, which the model is given, described the hidden checks.

**What changed**

- Rules about stored hashes are now checked over a matrix of stored hash, password and
  operation: SHA-256 and eight sets of scrypt parameters up to N = 65536, with short, long,
  composed, decomposed, compatibility and wrong passwords. There are 31 hidden checks.
- The ticket now says: old hashes are matched as typed or after normalization; nothing changes
  when `WeakPassword` is thrown, a `sha256$` hash included; characters are Unicode code points;
  the length limits apply to new passwords only; a hash at N = 16384 or above is left as it is;
  the two sign-in errors have no readable difference; base64 has padding; new tests go in
  `test/<name>.test.ts`; the full suite ends green.
- A tenth criterion, tests added: a new test passes, and the new tests do not all pass on the
  code from before the change.
- The hidden checks run apart from the result's tests, and before them, so a test with a
  hidden check's name no longer counts as one. A test that leaves a process behind, or kills the
  runner, can still forge the report and the criteria in it. The run still fails, on its
  exit code.
- A result with `src/` unchanged meets none of the nine requirement criteria. It used to meet
  some.
- Notes about the grading moved from `README.md` to `eval/README.md`.
- `node eval/selfcheck/run.mjs` checks the eval itself.
