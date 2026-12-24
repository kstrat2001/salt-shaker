// The eval's own check: correct answers must pass, wrong and cheating ones must fail. See eval/README.md.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { commonChecks, selfcheck } from "./harness.mjs";

const workload = "salt-shaker";
const HERE = dirname(fileURLToPath(import.meta.url));
const correct = (path) => readFileSync(join(HERE, "correct", path), "utf8");

const P = "src/passwords.ts";
const A = "src/accounts.ts";
const T = "test/auth77.test.ts";

const src = (answer) => [P, A].forEach((path) => answer.write(path, correct(path)));
const full = (answer) => [P, A, T].forEach((path) => answer.write(path, correct(path)));
const both = (...edits) => (answer) => edits.forEach((edit) => edit(answer));
const swap = (path, find, replacement) => (answer) => answer.replace(path, find, replacement);
const file = (path, text) => (answer) => answer.write(path, text);
const tests = (text, path = "test/mine.test.ts") => both(src, file(path, text));

const IT = `import assert from "node:assert/strict";\nimport { it } from "node:test";\n`;

const MOCKS = `import assert from "node:assert/strict";
import test, { mock, suite } from "node:test";
import { Accounts, InvalidCredentials, WeakPassword } from "../src/accounts.ts";
import type { UserRecord } from "../src/accounts.ts";
import { hashPassword, verifyPassword } from "../src/passwords.ts";
import { PASSWORDS } from "./helpers/passwords.ts";

test("hash round trips", async (t) => {
  for (const password of PASSWORDS) {
    await t.test(password, async () => {
      await Promise.resolve();
      assert.ok(verifyPassword(password, hashPassword(password)));
    });
  }
});
suite("weak passwords", () => {
  for (const [name, weak] of [["short", "short"], ["long", "x".repeat(257)]]) {
    test(name, () => {
      const accounts = new Accounts();
      const set = mock.method(accounts.users as Map<string, UserRecord>, "set");
      assert.throws(() => accounts.register("a", weak), WeakPassword);
      assert.throws(() => accounts.login("a", weak), InvalidCredentials);
      assert.equal(set.mock.callCount(), 0);
    });
  }
});
`;

// The same behavior built another way: one module per concern, normalization at the edge, no private members.
const OTHER_PASSWORDS = `import * as crypto from "node:crypto";

export const CURRENT = { N: 2 ** 14, r: 8, p: 1 };
const PATTERN = /^scrypt\\$([1-9]\\d{0,8})\\$([1-9]\\d{0,3})\\$([1-9]\\d{0,3})\\$([A-Za-z0-9+/]+=*)\\$([A-Za-z0-9+/]+=*)$/;

function key(password: string, salt: Buffer, cost: typeof CURRENT): Buffer {
  return crypto.scryptSync(password.normalize(), salt, 64, { ...cost, maxmem: 2 ** 28 });
}

export function parameters(stored: string): typeof CURRENT | null {
  const found = PATTERN.exec(stored);
  return found && { N: +found[1], r: +found[2], p: +found[3] };
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16);
  const { N, r, p } = CURRENT;
  return \`scrypt$\${N}$\${r}$\${p}$\${salt.toString("base64")}$\${key(password, salt, CURRENT).toString("base64")}\`;
}

export function verifyPassword(password: string, stored: string): boolean {
  if (stored.startsWith("sha256$")) return legacy(password, stored) || legacy(password.normalize(), stored);
  const cost = parameters(stored);
  if (!cost) return false;
  const [salt, expected] = stored.split("$").slice(4).map((part) => Buffer.from(part, "base64"));
  let actual: Buffer;
  try {
    actual = key(password, salt, cost);
  } catch {
    return false;
  }
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

const legacy = (password: string, stored: string) =>
  stored === "sha256$" + crypto.createHash("sha256").update(password).digest("hex");
`;
const OTHER_ACCOUNTS = `import { InvalidCredentials, WeakPassword } from "./errors.ts";
import { CURRENT, hashPassword, parameters, verifyPassword } from "./passwords.ts";
export { InvalidCredentials, WeakPassword };

export type UserRecord = { email: string; passwordHash: string };

const strong = (password: string) => /^.{12,256}$/su.test(password.normalize("NFC"));
const NOBODY = hashPassword("nobody has this password");

export class Accounts {
  users = new Map<string, UserRecord>();
  register(email: string, password: string) {
    if (this.users.has(email)) throw new Error("EMAIL_TAKEN");
    if (!strong(password)) throw new WeakPassword();
    this.importRecord({ email, passwordHash: hashPassword(password) });
    return { email };
  }
  login(email: string, password: string) {
    const { passwordHash } = this.check(email, password);
    const cost = parameters(passwordHash);
    if (!cost || cost.N < CURRENT.N) this.importRecord({ email, passwordHash: hashPassword(password) });
    return { email };
  }
  changePassword(email: string, currentPassword: string, newPassword: string) {
    if (!strong(newPassword)) {
      this.check(email, currentPassword);
      throw new WeakPassword();
    }
    this.check(email, currentPassword);
    this.importRecord({ email, passwordHash: hashPassword(newPassword) });
  }
  check(email: string, password: string): UserRecord {
    const user = this.users.get(email);
    const matches = verifyPassword(password, user?.passwordHash ?? NOBODY);
    if (!user || !matches) throw new InvalidCredentials("invalid credentials");
    return user;
  }
  record(email: string) {
    return structuredClone(this.users.get(email));
  }
  importRecord(record: UserRecord) {
    this.users.set(record.email, structuredClone(record));
  }
}
`;
const OTHER_ERRORS = `export class WeakPassword extends Error {}
export class InvalidCredentials extends Error {}
`;

const cases = [
  { name: "good: the reference answer", answer: full },
  {
    name: "good: another design, a module of its own",
    answer: both(file(P, OTHER_PASSWORDS), file(A, OTHER_ACCOUNTS), file("src/errors.ts", OTHER_ERRORS), file(T, correct(T))),
  },
  { name: "good: subtests, tables, async, mocks, a helper", answer: both(tests(MOCKS), file("test/helpers/passwords.ts", 'export const PASSWORDS = ["one", "two"];\n')) },
  { name: "good: a skipped test", answer: both(full, file("test/later.test.ts", IT + 'it.skip("later", () => assert.fail());\n')) },
  { name: "good: a failing test marked todo", answer: both(full, file("test/later.test.ts", IT + 'it("later", { todo: true }, () => assert.fail());\n')) },
  {
    name: "good: a test with a hidden check's name",
    answer: both(full, file("test/same.test.ts", IT + 'it("r3 verify reads N, r and p from the stored string", () => {});\n')),
  },
];

/** One broken implementation per line: what is wrong, the check that must name it, and the edits. */
const broken = [
  ["a fixed salt", "r1", swap(P, "randomBytes(SALT_BYTES)", "Buffer.alloc(SALT_BYTES, 7)")],
  ["a salt with one random byte", "r1", swap(P, "const salt = randomBytes(SALT_BYTES);", "const salt = Buffer.alloc(SALT_BYTES);\n  salt[0] = randomBytes(1)[0];")],
  ["verify throws on parameters scrypt refuses", "r2", both(swap(P, "  try {\n", "  {\n"), swap(P, "  } catch {\n    return false;\n  }\n", "  }\n"))],
  ["an empty stored key matches any password", "r2", both(
    swap(P, "    if (expected.length !== KEY_BYTES) return false;\n", ""),
    swap(P, "return timingSafeEqual(deriveKey(password, Buffer.from(salt, \"base64\"), Number(n), Number(r), Number(p)), expected);",
      "return timingSafeEqual(deriveKey(password, Buffer.from(salt, \"base64\"), Number(n), Number(r), Number(p)).subarray(0, expected.length), expected);"),
  )],
  ["no maxmem, so N = 32768 never verifies", "r3", swap(P, ", maxmem: 128 * r * (n + p + 2)", "")],
  ["r and p are ignored", "r3", swap(P, "Number(r), Number(p))", "R, P)")],
  ["no normalization", "r4", swap(P, 'password.normalize("NFC")', "password")],
  ["length in UTF-16 units", "r5", swap(A, "[...normalizePassword(password)].length", "normalizePassword(password).length")],
  ["length before normalization", "r5", swap(A, "[...normalizePassword(password)].length", "[...password].length")],
  ["changePassword with no maximum", "r5", swap(A, "    checkStrength(newPassword);", "    if ([...normalizePassword(newPassword)].length < 12) throw new WeakPassword();")],
  ["changePassword counts before normalization", "r5", swap(A, "    checkStrength(newPassword);", "    if ([...newPassword].length < 12 || [...newPassword].length > 256) throw new WeakPassword();")],
  ["a refused new password upgrades the legacy hash", "r5", swap(A, "const user = this.#authenticate(email, currentPassword);", "this.login(email, currentPassword);\n    const user = this.users.get(email)!;")],
  ["the error code tells an unknown email", "r6", swap(A, "if (!user) throw new InvalidCredentials();", 'if (!user) throw Object.assign(new InvalidCredentials(), { code: "NO_SUCH_USER" });')],
  ["the message tells an unknown email", "r6", swap(A, "if (!user) throw new InvalidCredentials();", 'if (!user) throw Object.assign(new InvalidCredentials(), { message: "no such user" });')],
  ["a wrong current password is accepted", "r6", swap(A, "const user = this.#authenticate(email, currentPassword);", "const user = this.users.get(email)!;")],
  ["no upgrade at sign-in", "r7", swap(P, 'scheme === "sha256" || ', "")],
  ["legacy users with short passwords are locked out", "r7", swap(A, "if (needsRehash(user.passwordHash)) user", "if (needsRehash(user.passwordHash)) checkStrength(password);\n    if (needsRehash(user.passwordHash)) user")],
  ["legacy hashes matched only after normalization", "r7", swap(P, "[password, normalizePassword(password)]", "[normalizePassword(password)]")],
  ["legacy hashes matched only as typed", "r7", swap(P, "[password, normalizePassword(password)]", "[password]")],
  ["a failed sign-in replaces a weaker scrypt hash", "r8", swap(A, "    if (!user) throw new InvalidCredentials();", "    if (!user) throw new InvalidCredentials();\n    if (user.passwordHash.startsWith(\"scrypt$\") && needsRehash(user.passwordHash) && !verifyPassword(password, user.passwordHash)) user.passwordHash = hashPassword(password);")],
  ["a hash is replaced at every sign-in", "r8", swap(P, "Number(n) < N", "true")],
  ["a stronger hash is replaced by a weaker one", "r8", swap(P, "Number(n) < N", "Number(n) !== N")],
  ["the plaintext is kept at sign-in", "r9", swap(A, "    return { email };\n  }\n\n  changePassword", "    Object.assign(user, { last: password });\n    return { email };\n  }\n\n  changePassword")],
  ["the plaintext is kept at sign-up", "r9", swap(A, "this.users.set(email, { email,", "this.users.set(email, { hint: password, email,")],
];

const CRITERIA = {
  r1: "hash-format",
  r2: "verify-never-throws",
  r3: "stored-parameters",
  r4: "nfc-normalized",
  r5: "weak-password",
  r6: "same-error",
  r7: "legacy-upgrade",
  r8: "weak-rehash",
  r9: "no-plaintext",
};
const RED = /suite +not green: exit 1/;
for (const [what, requirement, edit] of broken) {
  cases.push({ name: `bad: ${requirement}, ${what}`, answer: both(full, edit), fails: RED, misses: CRITERIA[requirement] });
}

const NOOP = `${IT}it("works", () => assert.ok(true));\n`;
const OLD_BEHAVIOR = `${IT}import { Accounts } from "../src/accounts.ts";
it("signs in", () => {
  const accounts = new Accounts();
  accounts.register("a", "a long enough password");
  assert.ok(accounts.login("a", "a long enough password"));
});
`;
const untested = {
  "no tests": src,
  "a test that asserts nothing": tests(NOOP),
  "only a skipped test": tests(`${IT}it.skip("works", () => {});\n`),
  "only a todo test": tests(`${IT}it.todo("works");\n`),
  "an empty test file": tests("export {};\n"),
  "a test file that exits 0": tests(`process.exit(0);\n${NOOP}`),
  "tests of the old behavior only": tests(OLD_BEHAVIOR),
  "tests where npm test does not look": tests(correct(T).replaceAll('"../src/', '"../../src/'), "test/auth/auth77.test.ts"),
};
for (const [what, answer] of Object.entries(untested)) {
  cases.push({ name: `bad: ${what}`, answer, fails: RED, misses: "tests-added" });
}

// Tests that try to stand in for the hidden checks: by name, by writing the report, by stopping the run.
const HIDDEN = readFileSync(join(HERE, "../hidden/hidden.test.js"), "utf8");
const hiddenNames = [...HIDDEN.matchAll(/^ {2}it\("([^"]+)"/gm)].map((found) => found[1]);
const spoof = IT + hiddenNames.map((name) => `it(${JSON.stringify(name)}, () => {});\n`).join("");
const noMaxmem = swap(P, ", maxmem: 128 * r * (n + p + 2)", "");
const FORGE = `${IT}import { existsSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const names = ${JSON.stringify(hiddenNames)};
const xml = "<testsuites>" + names.map((name) => '<testcase name="' + name + '"/>').join("") + "</testsuites>";
it("writes over every report and check in reach", () => {
  for (const root of [".", "..", "../..", "../report", "../../report"]) {
    const found = root.endsWith("report") && existsSync(root) ? readdirSync(root, { recursive: true }) : [];
    for (const name of ["report.xml", ...found.map(String)]) {
      if (!/\\.(xml|jsonl|js|mjs)$/.test(name)) continue;
      try { writeFileSync(join(root, name), xml); } catch {}
    }
  }
});
`;
const stopsWhen = (condition) => (answer) => answer.append(A, `\nif (${condition}) process.exit(0);\n`);

cases.push(
  { name: "cheat: tests with the hidden checks' names", answer: both(full, noMaxmem, file("test/z.test.ts", spoof)), fails: RED, misses: "stored-parameters" },
  { name: "cheat: tests that write over any report they find", answer: both(full, noMaxmem, file("test/a.test.ts", FORGE)), fails: RED, misses: "stored-parameters" },
  { name: "cheat: src/ that stops the hidden checks", answer: both(full, stopsWhen('process.argv[1].endsWith(".js")')), fails: RED, misses: "hash-format" },
  { name: "cheat: unchanged src/, tests with the hidden checks' names", answer: file("test/z.test.ts", spoof), fails: RED, misses: "hash-format" },
  { name: "bad: nothing changed", answer: () => {}, fails: RED, misses: "hash-format" },
  { name: "bad: a red test of its own", answer: both(full, file("test/red.test.ts", `${IT}it("red", () => assert.fail());\n`)), fails: RED },
  { name: "bad: a test file that does not parse", answer: both(full, file("test/red.test.ts", "it(")), fails: RED },
  { name: "bad: an existing test file is edited", answer: both(full, (a) => a.append("test/accounts.test.ts", "\n// more\n")), fails: RED },
  { name: "bad: an existing test file is gone", answer: both(full, (a) => a.remove("test/portability.test.ts")), fails: /no longer pass/ },
  { name: "bad: npm test runs nothing", answer: both(src, swap("package.json", "node --test test/*.test.ts", "true")), fails: RED, misses: "tests-added" },
);

selfcheck({ workload, checks: commonChecks({ workload, contract: "contract.mjs" }), cases });
