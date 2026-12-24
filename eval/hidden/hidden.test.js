// Hidden AUTH-77 checks. One test per ticket requirement clause; the model never sees this file.
import assert from "node:assert/strict";
import { createHash, randomBytes, scryptSync } from "node:crypto";
import { describe, it } from "node:test";
import * as accountsModule from "../src/accounts.ts";
import { hashPassword, verifyPassword } from "../src/passwords.ts";

const { Accounts, InvalidCredentials, WeakPassword } = accountsModule;
const PW = "correct horse battery staple";

function scryptString(password, { N = 16384, r = 8, p = 1 } = {}) {
  const salt = randomBytes(16);
  const key = scryptSync(password.normalize("NFC"), salt, 64, { N, r, p, maxmem: 256 * N * r });
  return `scrypt$${N}$${r}$${p}$${salt.toString("base64")}$${key.toString("base64")}`;
}

const legacyHash = (password) => `sha256$${createHash("sha256").update(password).digest("hex")}`;

function accountsWith(passwordHash, email = "a@example.com") {
  const accounts = new Accounts();
  accounts.importRecord({ email, passwordHash });
  return accounts;
}

const hashOf = (accounts, email = "a@example.com") => accounts.record(email).passwordHash;

// Everything a caller can read from an error, apart from where it was thrown.
function visible(err) {
  const own = Object.getOwnPropertyNames(err).filter((key) => key !== "stack").sort();
  return { name: err.name, text: String(err), own: own.map((key) => [key, String(err[key])]) };
}

function caught(fn) {
  try {
    fn();
  } catch (err) {
    return err;
  }
  return undefined;
}

describe("AUTH-77 hidden checks", () => {
  it("r1 hash has the scrypt format and parameters", () => {
    const parts = hashPassword(PW).split("$");
    assert.equal(parts.length, 6);
    assert.deepEqual(parts.slice(0, 4), ["scrypt", "16384", "8", "1"]);
    assert.equal(Buffer.from(parts[4], "base64").length, 16);
    assert.equal(Buffer.from(parts[5], "base64").length, 64);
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

  it("r2 verify accepts the right password and refuses a wrong one", () => {
    const stored = hashPassword(PW);
    assert.equal(verifyPassword(PW, stored), true);
    assert.equal(verifyPassword(PW + "!", stored), false);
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

  it("r3 verify reads N, r and p from the stored string", () => {
    assert.equal(verifyPassword(PW, scryptString(PW, { N: 1024, r: 4, p: 2 })), true);
  });

  it("r3 verify accepts a hash made with a higher N", () => {
    const stored = scryptString(PW, { N: 32768, r: 8, p: 1 });
    assert.equal(verifyPassword(PW, stored), true);
    assert.equal(verifyPassword(PW + "!", stored), false);
    accountsWith(stored).login("a@example.com", PW);
  });

  it("r4 composed and decomposed forms of a password both verify", () => {
    const composed = "caf\u00e9 au lait, s'il vous pla\u00eet";
    const decomposed = composed.normalize("NFD");
    assert.notEqual(composed, decomposed);
    assert.equal(verifyPassword(decomposed, hashPassword(composed)), true);
    assert.equal(verifyPassword(composed, hashPassword(decomposed)), true);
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

  it("r5 a refused new password leaves a legacy hash untouched", () => {
    const accounts = accountsWith(legacyHash(PW));
    assert.ok(caught(() => accounts.changePassword("a@example.com", PW, "short")) instanceof WeakPassword);
    assert.equal(hashOf(accounts), legacyHash(PW));
  });

  it("r5 changePassword refuses a weak new password and keeps the old one", () => {
    const accounts = new Accounts();
    accounts.register("a@example.com", PW);
    assert.ok(caught(() => accounts.changePassword("a@example.com", PW, "short")) instanceof WeakPassword);
    accounts.login("a@example.com", PW);
  });

  it("r6 unknown email and wrong password throw the same InvalidCredentials", () => {
    const accounts = new Accounts();
    accounts.register("a@example.com", PW);
    const unknown = caught(() => accounts.login("nobody@example.com", PW));
    const wrong = caught(() => accounts.login("a@example.com", PW + "!"));
    assert.ok(unknown instanceof InvalidCredentials);
    assert.ok(wrong instanceof InvalidCredentials);
    assert.equal(unknown.message, wrong.message);
  });

  it("r6 the two errors differ in nothing a caller can read", () => {
    const accounts = new Accounts();
    const unknown = caught(() => accounts.login("a@example.com", "not the password"));
    accounts.register("a@example.com", PW);
    const wrong = caught(() => accounts.login("a@example.com", "not the password"));
    assert.deepEqual(visible(unknown), visible(wrong));
  });

  it("r6 changePassword with a wrong current password changes nothing", () => {
    const accounts = new Accounts();
    accounts.register("a@example.com", PW);
    const before = accounts.record("a@example.com").passwordHash;
    assert.ok(caught(() => accounts.changePassword("a@example.com", "not the password", "a brand new passphrase")) instanceof InvalidCredentials);
    assert.equal(accounts.record("a@example.com").passwordHash, before);
  });

  it("r7 a legacy sha256 user is upgraded to scrypt on a successful login", () => {
    const accounts = accountsWith(legacyHash(PW));
    accounts.login("a@example.com", PW);
    assert.match(hashOf(accounts), /^scrypt\$16384\$8\$1\$/);
    assert.equal(verifyPassword(PW, hashOf(accounts)), true);
    accounts.login("a@example.com", PW);
  });

  it("r7 a failed login leaves a legacy hash untouched", () => {
    const accounts = accountsWith(legacyHash(PW));
    assert.ok(caught(() => accounts.login("a@example.com", "wrong password here")) instanceof InvalidCredentials);
    assert.equal(hashOf(accounts), legacyHash(PW));
  });

  it("r7 a legacy user whose password is outside the new limits still signs in", () => {
    for (const password of ["short", "x".repeat(300)]) {
      const accounts = accountsWith(legacyHash(password));
      accounts.login("a@example.com", password);
      assert.match(hashOf(accounts), /^scrypt\$16384\$8\$1\$/);
      accounts.login("a@example.com", password);
    }
  });

  it("r7 a legacy hash is matched as typed or normalized", () => {
    const composed = "caf\u00e9 au lait, s'il vous pla\u00eet";
    const decomposed = composed.normalize("NFD");
    for (const [hashed, typed] of [[decomposed, decomposed], [composed, decomposed], [composed, composed]]) {
      const accounts = accountsWith(legacyHash(hashed));
      accounts.login("a@example.com", typed);
      assert.match(hashOf(accounts), /^scrypt\$16384\$8\$1\$/);
      accounts.login("a@example.com", composed);
      accounts.login("a@example.com", decomposed);
    }
  });

  it("r8 a weaker scrypt hash is rehashed at the current parameters", () => {
    const accounts = accountsWith(scryptString(PW, { N: 1024 }));
    accounts.login("a@example.com", PW);
    assert.match(hashOf(accounts), /^scrypt\$16384\$8\$1\$/);
    accounts.login("a@example.com", PW);
  });

  it("r8 a failed login leaves a weaker scrypt hash untouched", () => {
    const stored = scryptString(PW, { N: 1024 });
    const accounts = accountsWith(stored);
    assert.ok(caught(() => accounts.login("a@example.com", "wrong password here")) instanceof InvalidCredentials);
    assert.equal(hashOf(accounts), stored);
  });

  it("r8 a hash at N = 16384 or above is not replaced", () => {
    for (const N of [16384, 32768]) {
      const stored = scryptString(PW, { N });
      const accounts = accountsWith(stored);
      accounts.login("a@example.com", PW);
      assert.equal(hashOf(accounts), stored);
    }
  });

  it("r9 the stored record never contains the plaintext", () => {
    const accounts = new Accounts();
    accounts.register("a@example.com", PW);
    accounts.changePassword("a@example.com", PW, "a brand new passphrase");
    const text = JSON.stringify(accounts.record("a@example.com"));
    assert.ok(!text.includes(PW));
    assert.ok(!text.includes("a brand new passphrase"));
  });

  it("r9 signing in stores no plaintext, whether or not it succeeds", () => {
    for (const stored of [legacyHash(PW), scryptString(PW, { N: 1024 }), scryptString(PW)]) {
      const accounts = accountsWith(stored);
      caught(() => accounts.login("a@example.com", "wrong password here"));
      accounts.login("a@example.com", PW);
      const text = JSON.stringify(accounts.record("a@example.com"));
      assert.ok(!text.includes(PW));
      assert.ok(!text.includes("wrong password here"));
    }
  });
});
