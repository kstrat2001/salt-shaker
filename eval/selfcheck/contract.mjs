// What the ticket starts from: the code the model is given works as its comments say, before the change.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { pathToFileURL } from "node:url";

const load = (path) => import(pathToFileURL(`${process.env.EVAL_REPO}/${path}`));
const { Accounts } = await load("src/accounts.ts");
const { hashPassword, verifyPassword } = await load("src/passwords.ts");

describe("before the change", () => {
  it("hashes are the SHA-256 of the password as typed", () => {
    for (const password of ["short", "cafe\u0301", "caf\u00e9"]) {
      const stored = `sha256$${createHash("sha256").update(password).digest("hex")}`;
      assert.equal(hashPassword(password), stored);
      assert.equal(verifyPassword(password, stored), true);
    }
  });

  it("a wrong current password changes nothing", () => {
    const accounts = new Accounts();
    accounts.register("a", "one");
    const before = accounts.record("a");
    assert.throws(() => accounts.changePassword("a", "two", "three"));
    assert.deepEqual(accounts.record("a"), before);
  });

  it("records go in and out as copies", () => {
    const accounts = new Accounts();
    const record = { email: "a", passwordHash: hashPassword("one") };
    accounts.importRecord(record);
    record.passwordHash = "";
    accounts.record("a").passwordHash = "";
    assert.deepEqual(accounts.login("a", "one"), { email: "a" });
    assert.equal(accounts.record("nobody"), undefined);
  });
});
