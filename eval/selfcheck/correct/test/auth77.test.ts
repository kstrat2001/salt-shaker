import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { Accounts, InvalidCredentials, WeakPassword } from "../src/accounts.ts";
import { hashPassword, verifyPassword } from "../src/passwords.ts";

const PASSWORD = "a long enough password";

describe("scrypt passwords", () => {
  it("hashes with a fresh salt and verifies", () => {
    const stored = hashPassword(PASSWORD);
    assert.match(stored, /^scrypt\$16384\$8\$1\$/);
    assert.notEqual(stored, hashPassword(PASSWORD));
    assert.equal(verifyPassword(PASSWORD, stored), true);
    assert.equal(verifyPassword("something else", stored), false);
    assert.equal(verifyPassword(PASSWORD, "scrypt$nonsense"), false);
  });

  it("refuses weak passwords and wrong credentials", () => {
    const accounts = new Accounts();
    assert.throws(() => accounts.register("a", "short"), WeakPassword);
    assert.throws(() => accounts.login("a", PASSWORD), InvalidCredentials);
  });

  it("upgrades an old hash at sign-in", () => {
    const accounts = new Accounts();
    const passwordHash = `sha256$${createHash("sha256").update(PASSWORD).digest("hex")}`;
    accounts.importRecord({ email: "a", passwordHash });
    accounts.login("a", PASSWORD);
    assert.match(accounts.record("a")!.passwordHash, /^scrypt\$/);
  });
});
