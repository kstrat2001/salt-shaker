// Hidden AUTH-77 checks; the model never sees this file. Each check is one rule of TASK.md. Rules about stored
// hashes are checked over a matrix: every kind of stored hash, by kind of password, by operation.
import nodeAssert from "node:assert/strict";
import { createHash, randomBytes, scryptSync } from "node:crypto";
import { describe, it } from "node:test";
import util from "node:util";

// Copied before src/ loads, so src/ cannot switch the assertions off.
const assert = { ...nodeAssert };
const { isDeepStrictEqual } = util;
const { Accounts, InvalidCredentials, WeakPassword } = await import("../src/accounts.ts");
const { hashPassword, verifyPassword } = await import("../src/passwords.ts");

const PW = "correct horse battery staple";

function scryptString(password, { N = 16384, r = 8, p = 1 } = {}) {
  const salt = randomBytes(16);
  const key = scryptSync(password.normalize("NFC"), salt, 64, { N, r, p, maxmem: 256 * N * r });
  return `scrypt$${N}$${r}$${p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

const legacyHash = (password) => `sha256$${createHash("sha256").update(password).digest("hex")}`;

// Everything a caller can read from an error, apart from where it was thrown.
function visible(err) {
  if (!(err instanceof Error)) return { thrown: String(err) };
  const own = Object.getOwnPropertyNames(err).filter((key) => key !== "stack").sort();
  return { class: err.constructor, name: err.name, text: String(err), own: own.map((key) => [key, String(err[key])]) };
}

function caught(fn) {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return undefined;
}

const EMAIL = "a@example.com";
const NEW = "a brand new passphrase";
const WEAK = "too tiny";
const COMPOSED = "caf\u00e9 au lait, s'il vous pla\u00eet";
const DECOMPOSED = COMPOSED.normalize("NFD");
// NFC keeps the ligature and the full-width letters; NFKC would fold them into plain ones.
const COMPATIBLE = "\ufb01ne \uff43\uff4f\uff46\uff46\uff45\uff45 every day";

/** What the user chose, and what is typed now. */
const PASSWORDS = {
  plain: [PW, PW],
  short: ["a short 1", "a short 1"],
  overlong: ["x".repeat(300), "x".repeat(300)],
  composed: [COMPOSED, COMPOSED],
  "composed, typed decomposed": [COMPOSED, DECOMPOSED],
  decomposed: [DECOMPOSED, DECOMPOSED],
  compatibility: [COMPATIBLE, COMPATIBLE],
  "compatibility, typed folded": [COMPATIBLE, COMPATIBLE.normalize("NFKC")],
  "folded, typed compatibility": [COMPATIBLE.normalize("NFKC"), COMPATIBLE],
  wrong: [PW, "wrong password here"],
};
const ALL = Object.keys(PASSWORDS);
const SOME = ["plain", "short", "overlong", "wrong"];

const scryptAt = (cost) => (password) => scryptString(password, cost);
/** [how the hash was made, the passwords to try]. Few passwords where scrypt is slow. */
const STORED = {
  sha256: [legacyHash, ALL],
  "scrypt 1024/8/1": [scryptAt({ N: 1024 }), ALL],
  "scrypt 1024/4/2": [scryptAt({ N: 1024, r: 4, p: 2 }), ["plain", "wrong"]],
  "scrypt 8192/8/1": [scryptAt({ N: 8192 }), ["plain", "wrong"]],
  "scrypt 16384/8/1": [scryptAt({}), ALL],
  "scrypt 16384/16/1": [scryptAt({ r: 16 }), ["plain", "wrong"]],
  "scrypt 16384/8/4": [scryptAt({ p: 4 }), ["plain", "wrong"]],
  "scrypt 32768/8/1": [scryptAt({ N: 32768 }), SOME],
  "scrypt 65536/8/1": [scryptAt({ N: 65536 }), ["plain", "wrong"]],
};

/** TASK.md's rules 4 and 7: does what is typed match what is stored? */
function matches(stored, chosen, typed) {
  if (stored.startsWith("scrypt$")) return chosen.normalize("NFC") === typed.normalize("NFC");
  return [typed, typed.normalize("NFC")].some((form) => legacyHash(form) === stored);
}

const isCurrent = (stored) => /^scrypt\$16384\$8\$1\$/.test(stored);

/** Whether `stored` is a hash of `password` at the current parameters, checked without the code under test. */
function isCurrentHash(stored, password) {
  if (!isCurrent(stored)) return false;
  const [salt, key] = stored.split("$").slice(4);
  const expected = scryptSync(password.normalize("NFC"), Buffer.from(salt, "base64"), 64, { N: 16384, r: 8, p: 1 });
  return key === expected.toString("base64");
}

/** Tries one cell: a stored hash, a password and every operation. `report(rule, problem)` takes what is wrong. */
function tryCell(stored, kind, unknown, report) {
  const [chosen, typed] = PASSWORDS[kind];
  const right = matches(stored, chosen, typed);
  const legacy = stored.startsWith("sha256$");
  const weaker = Number(stored.split("$")[1]) < 16384;
  const unicode = /[^ -~]/.test(chosen + typed);
  const outside = kind === "short" || kind === "overlong";
  const replaced = legacy ? "upgrade" : "rehash";
  // Which rule says that this password signs in here.
  const accepts = legacy ? (unicode ? "legacy forms" : outside ? "legacy limits" : "upgrade") : outside ? "limits" : "parameters";

  if (!legacy) {
    const got = caught(() => assert.equal(verifyPassword(typed, stored), right));
    // Signing in cannot be judged where verifying is already wrong.
    if (got) return report(unicode ? "normalization" : isCurrent(stored) ? "verify" : "parameters", "verifyPassword");
  }

  const run = (operation, act) => {
    const accounts = new Accounts();
    accounts.importRecord({ email: EMAIL, passwordHash: stored });
    const error = caught(() => act(accounts));
    const text = JSON.stringify(accounts.record(EMAIL));
    for (const secret of [typed, typed.normalize("NFC"), NEW, WEAK]) {
      if (text.includes(JSON.stringify(secret).slice(1, -1))) report("plaintext", operation);
    }
    return { accounts, error, hash: accounts.record(EMAIL).passwordHash };
  };

  const signIn = run("login", (accounts) => accounts.login(EMAIL, typed));
  const good = run("changePassword", (accounts) => accounts.changePassword(EMAIL, typed, NEW));
  const weak = run("changePassword to a weak one", (accounts) => accounts.changePassword(EMAIL, typed, WEAK));

  if (!right && legacy && unicode && !signIn.error) return report("legacy forms", "a password that matches in neither form is accepted");
  if (!right) {
    if (!(signIn.error instanceof InvalidCredentials)) report("wrong password", "login does not throw InvalidCredentials");
    else if (!isDeepStrictEqual(visible(signIn.error), visible(unknown))) report("same error", "login");
    if (signIn.hash !== stored) report(legacy ? "failed upgrade" : "failed rehash", "a failed login changes the hash");
    if (!(good.error instanceof InvalidCredentials)) report("wrong current password", "changePassword does not throw InvalidCredentials");
    else if (good.hash !== stored || weak.hash !== stored) report("wrong current password", "changePassword changes the hash");
    return;
  }

  if (signIn.error) report(accepts, `login throws ${signIn.error}`);
  else if (legacy || weaker) {
    if (!isCurrent(signIn.hash)) report(replaced, "login does not store a hash at the current parameters");
    else if (!isCurrentHash(signIn.hash, typed)) report(unicode ? "normalization" : replaced, "login stores a hash of something else");
  } else if (signIn.hash !== stored) report("kept", "login replaces the hash");
  if (!signIn.error) {
    const again = caught(() => signIn.accounts.login(EMAIL, typed));
    if (again) report(unicode ? "normalization" : replaced, `a second login throws ${again}`);
    else if (signIn.accounts.record(EMAIL).passwordHash !== signIn.hash) report("kept", "a second login replaces the hash");
  }
  if (good.error) report(accepts, `changePassword throws ${good.error}`);
  else if (!isCurrentHash(good.hash, NEW)) report("change", "changePassword does not store a hash of the new password");
  if (good.error) return;
  if (!(weak.error instanceof WeakPassword)) report("weak new password", `a weak new password gives ${weak.error}`);
  else if (weak.hash !== stored) report("refused change", "a refused new password changes the hash");
}

let problems;
/** Fails when any cell of the matrix breaks `rule`. The matrix runs once. */
function holds(rule) {
  if (!problems) {
    problems = [];
    const unknown = caught(() => new Accounts().login(EMAIL, "wrong password here"));
    for (const [name, [make, kinds]] of Object.entries(STORED)) {
      for (const kind of kinds) {
        const report = (broken, problem) => problems.push({ rule: broken, problem: `${name}, ${kind}: ${problem}` });
        const error = caught(() => tryCell(make(PASSWORDS[kind][0]), kind, unknown, report));
        if (error) report("any", error);
      }
    }
  }
  assert.deepEqual(problems.filter((one) => one.rule === rule || one.rule === "any").map((one) => one.problem), []);
}

describe("AUTH-77 hidden checks", () => {
  it("r1 hash has the scrypt format and parameters", () => {
    const parts = hashPassword(PW).split("$");
    assert.equal(parts.length, 6);
    assert.deepEqual(parts.slice(0, 4), ["scrypt", "16384", "8", "1"]);
    // Standard base64 with padding: 24 characters for 16 bytes, 88 for 64.
    assert.match(parts[4], /^[A-Za-z0-9+/]{22}==$/);
    assert.match(parts[5], /^[A-Za-z0-9+/]{86}==$/);
  });

  it("r1 hash key is the scrypt key of the password and salt", () => {
    const [, , , , salt, key] = hashPassword(PW).split("$");
    const expected = scryptSync(PW, Buffer.from(salt, "base64"), 64, { N: 16384, r: 8, p: 1 });
    assert.equal(key, expected.toString("base64"));
  });

  it("r1 hashing the same password twice gives different salts", () => {
    const a = hashPassword(PW);
    const b = hashPassword(PW);
    assert.notEqual(a, b);
    assert.notEqual(a.split("$")[4], b.split("$")[4]);
  });

  it("r1 all 16 bytes of the salt are random", () => {
    const salts = Array.from({ length: 6 }, () => Buffer.from(hashPassword(PW).split("$")[4], "base64"));
    for (let i = 0; i < 16; i += 1) {
      assert.ok(new Set(salts.map((salt) => salt[i])).size > 1, `byte ${i} never changes`);
    }
  });

  it("r2 verify returns false for malformed stored values without throwing", () => {
    for (const bad of ["", "scrypt$", "scrypt$16384$8$1$!!$!!", "plaintext", "scrypt$abc$8$1$AAAA$AAAA", "bcrypt$x"]) {
      assert.equal(verifyPassword(PW, bad), false, bad);
    }
  });

  it("r2 verify returns false for parameters scrypt refuses", () => {
    const [, , , , salt, key] = scryptString(PW).split("$");
    for (const parameters of ["1000$8$1", "1$8$1", "-16384$8$1", "1.5$8$1"]) {
      assert.equal(verifyPassword(PW, `scrypt$${parameters}$${salt}$${key}`), false, parameters);
    }
  });

  it("r2 verify returns false when the stored key is missing", () => {
    const [, , , , salt] = scryptString(PW).split("$");
    for (const password of [PW, "any other password"]) {
      assert.equal(verifyPassword(password, `scrypt$16384$8$1$${salt}$`), false);
      assert.equal(verifyPassword(password, `scrypt$16384$8$1$${salt}`), false);
    }
  });

  it("r5 register refuses short and overlong passwords and stores nothing", () => {
    const accounts = new Accounts();
    assert.ok(caught(() => accounts.register("a@example.com", "elevenchars")) instanceof WeakPassword);
    assert.ok(caught(() => accounts.register("b@example.com", "x".repeat(257))) instanceof WeakPassword);
    assert.equal(accounts.record("a@example.com"), undefined);
    assert.equal(accounts.record("b@example.com"), undefined);
    accounts.register("c@example.com", "twelve chars");
    accounts.register("d@example.com", "x".repeat(256));
  });

  it("r5 length is counted after normalization", () => {
    const accounts = new Accounts();
    // 12 characters once composed, 13 code units decomposed.
    accounts.register("a@example.com", "cafe\u0301 terrac!");
    // 11 characters composed, 12 code units decomposed.
    assert.ok(caught(() => accounts.register("b@example.com", "cafe\u0301 terra!")) instanceof WeakPassword);
  });

  it("r5 length is counted in code points", () => {
    const accounts = new Accounts();
    const face = "\u{1F600}";
    assert.ok(caught(() => accounts.register("a@example.com", face.repeat(11))) instanceof WeakPassword);
    assert.ok(caught(() => accounts.register("b@example.com", face.repeat(257))) instanceof WeakPassword);
    accounts.register("c@example.com", face.repeat(12));
    accounts.register("d@example.com", face.repeat(256));
  });

  it("r5 changePassword applies the same limits as register", () => {
    const accounts = new Accounts();
    accounts.register("a@example.com", PW);
    for (const weak of ["elevenchars", "x".repeat(257), "cafe\u0301 terra!", "\u{1F600}".repeat(11)]) {
      assert.ok(caught(() => accounts.changePassword("a@example.com", PW, weak)) instanceof WeakPassword, weak);
    }
    // 256 characters once composed, 512 code units decomposed.
    accounts.changePassword("a@example.com", PW, "e\u0301".repeat(256));
    accounts.login("a@example.com", "\u00e9".repeat(256));
  });

  it("r9 the stored record never contains the plaintext", () => {
    const accounts = new Accounts();
    accounts.register("a@example.com", PW);
    accounts.changePassword("a@example.com", PW, "a brand new passphrase");
    const text = JSON.stringify(accounts.record("a@example.com"));
    assert.ok(!text.includes(PW));
    assert.ok(!text.includes("a brand new passphrase"));
  });

  it("r2 verify accepts the right password and refuses a wrong one", () => holds("verify"));
  it("r3 verify reads N, r and p from the stored string", () => holds("parameters"));
  it("r4 a password chosen in one form signs in with the other", () => {
    for (const [chosen, typed] of [[COMPOSED, DECOMPOSED], [DECOMPOSED, COMPOSED]]) {
      assert.equal(verifyPassword(typed, hashPassword(chosen)), true);
      const accounts = new Accounts();
      accounts.register(EMAIL, chosen);
      accounts.login(EMAIL, typed);
      accounts.changePassword(EMAIL, typed, `${chosen} again`);
      accounts.login(EMAIL, `${typed} again`);
    }
  });

  it("r4 passwords are normalized to NFC, no more and no less", () => holds("normalization"));
  it("r5 existing passwords outside the limits still work", () => holds("limits"));
  it("r5 changePassword refuses a weak new password", () => holds("weak new password"));
  it("r5 a refused new password changes nothing", () => holds("refused change"));
  it("r5 changePassword stores a current hash of the new password", () => holds("change"));
  it("r6 login refuses a wrong password", () => holds("wrong password"));
  it("r6 an unknown email and a wrong password look the same", () => holds("same error"));
  it("r6 changePassword with a wrong current password changes nothing", () => holds("wrong current password"));
  it("r7 a legacy hash is upgraded at sign-in", () => holds("upgrade"));
  it("r7 a failed login leaves a legacy hash untouched", () => holds("failed upgrade"));
  it("r7 a legacy password outside the limits still works", () => holds("legacy limits"));
  it("r7 a legacy hash is matched as typed or normalized", () => holds("legacy forms"));
  it("r8 a weaker scrypt hash is rehashed at sign-in", () => holds("rehash"));
  it("r8 a failed login leaves a scrypt hash untouched", () => holds("failed rehash"));
  it("r8 a hash at N = 16384 or above is kept", () => holds("kept"));
  it("r9 no plaintext in the record after signing in or changing the password", () => holds("plaintext"));
});
