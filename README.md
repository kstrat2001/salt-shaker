# salt-shaker

A small account service: sign-up, sign-in and password changes over an in-memory
user table. It still stores passwords the way it did on day one, as unsalted SHA-256.

It is a sample, not a library: do not use it to store real passwords. No database, no
network, no build step and no dependencies.

## Layout

```
src/passwords.ts    hashing and verification
src/accounts.ts     sign-up, sign-in, password changes
test/               the suite
```

## Running

```bash
npm test          # no install step
```

TypeScript, run directly by Node 22.18 or newer (Node strips the types; no build step).
The suite uses Node's built-in test runner. `tsconfig.json` is there for editors and
`tsc --noEmit`; nothing needs it to run.

`test/portability.test.ts` checks the other test files for absolute paths, so the suite
runs the same on any machine.

## Used as an eval

This repository is also a darkmux eval for coding agents: `TASK.md`, ticket AUTH-77, is
the prompt, and `eval/README.md` says how to run it. Results are on
[evals.darkmux.com](https://evals.darkmux.com/evals/salt-shaker).

## License

MIT. See `LICENSE`.
