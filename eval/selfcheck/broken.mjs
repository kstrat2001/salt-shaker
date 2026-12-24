// Broken implementations. Each is the reference in correct/ with one thing wrong, and names every hidden check
// that must fail for it. run.mjs also holds the table to one rule: each hidden check is the only one of its
// criterion to fail for at least one of them, so no check can be lost without a case turning wrong.
export const P = "src/passwords.ts";
export const A = "src/accounts.ts";

export const swap = (path, find, replacement) => (answer) => answer.replace(path, find, replacement);

const AUTH = "    const user = this.#authenticate(email, currentPassword);\n";
const LOGIN = "    const user = this.#authenticate(email, password);\n";
const REHASH = "    if (needsRehash(user.passwordHash)) user.passwordHash = hashPassword(password);\n";
const NO_USER = "    if (!user) throw new InvalidCredentials();\n";
const STORE_NEW = "    user.passwordHash = hashPassword(newPassword);\n";
const DERIVED = 'deriveKey(password, Buffer.from(salt, "base64"), Number(n), Number(r), Number(p))';
const KEY_LENGTH = "    if (expected.length !== KEY_BYTES) return false;\n";
const MAXMEM = ", maxmem: 128 * r * (n + p + 2)";
const STRENGTH = "    checkStrength(password);\n";
const isScrypt = 'user.passwordHash.startsWith("scrypt$")';
const isLegacy = 'user.passwordHash.startsWith("sha256$")';

const FORMAT = "r1 hash has the scrypt format and parameters";
const KEY = "r1 hash key is the scrypt key of the password and salt";
const TWICE = "r1 hashing the same password twice gives different salts";
const BYTES = "r1 all 16 bytes of the salt are random";
const VERIFY = "r2 verify accepts the right password and refuses a wrong one";
const MALFORMED = "r2 verify returns false for malformed stored values without throwing";
const REFUSED = "r2 verify returns false for parameters scrypt refuses";
const NO_KEY = "r2 verify returns false when the stored key is missing";
const PARAMETERS = "r3 verify reads N, r and p from the stored string";
const NFC = "r4 passwords are normalized to NFC, no more and no less";
const EITHER = "r4 a password chosen in one form signs in with the other";
const REGISTER = "r5 register refuses short and overlong passwords and stores nothing";
const NORMALIZED = "r5 length is counted after normalization";
const POINTS = "r5 length is counted in code points";
const CHANGE_LIMITS = "r5 changePassword applies the same limits as register";
const EXISTING = "r5 existing passwords outside the limits still work";
const WEAK = "r5 changePassword refuses a weak new password";
const UNTOUCHED = "r5 a refused new password changes nothing";
const CHANGED = "r5 changePassword stores a current hash of the new password";
const WRONG = "r6 login refuses a wrong password";
const SAME = "r6 an unknown email and a wrong password look the same";
const CURRENT = "r6 changePassword with a wrong current password changes nothing";
const UPGRADE = "r7 a legacy hash is upgraded at sign-in";
const FAILED_LEGACY = "r7 a failed login leaves a legacy hash untouched";
const LEGACY_LIMITS = "r7 a legacy password outside the limits still works";
const FORMS = "r7 a legacy hash is matched as typed or normalized";
const REHASHED = "r8 a weaker scrypt hash is rehashed at sign-in";
const FAILED_SCRYPT = "r8 a failed login leaves a scrypt hash untouched";
const KEPT = "r8 a hash at N = 16384 or above is kept";
const RECORD = "r9 the stored record never contains the plaintext";
const PLAINTEXT = "r9 no plaintext in the record after signing in or changing the password";

/** [what is wrong, the hidden checks that fail, the edits] */
export const BROKEN = [
  ["base64 without padding", [FORMAT], swap(P, 'salt.toString("base64")', 'salt.toString("base64").replace(/=+$/, "")')],
  ["a key made with other parameters than it says", [KEY, EITHER, NFC, CHANGE_LIMITS, CHANGED, UPGRADE, REHASHED, RECORD], swap(P, "deriveKey(password, salt, N, R, P)", "deriveKey(password, salt, N, R, 2)")],
  ["one salt for two calls", [TWICE], swap(P, "const salt = randomBytes(SALT_BYTES);", "const salt = (calls += 1) % 2 ? (last = randomBytes(SALT_BYTES)) : last;"), (a) => a.append(P, "\nlet calls = 0;\nlet last: Buffer;\n")],
  ["a salt with one random byte", [BYTES], swap(P, "const salt = randomBytes(SALT_BYTES);", "const salt = Buffer.alloc(SALT_BYTES);\n  salt[0] = randomBytes(1)[0];")],
  ["a fixed salt", [TWICE, BYTES], swap(P, "randomBytes(SALT_BYTES)", "Buffer.alloc(SALT_BYTES, 7)")],

  ["any password verifies", [VERIFY, PARAMETERS, NFC], swap(P, `return timingSafeEqual(${DERIVED}, expected)`, `return ${DERIVED}.length === expected.length`)],
  ["verify throws on a value with no parts", [MALFORMED], swap(P, "  try {\n", '  if (!stored.includes("$")) throw new Error("malformed");\n  try {\n')],
  ["verify throws on parameters scrypt refuses", [REFUSED], swap(P, "  } catch {\n", '  } catch (error) {\n    if ((error as { code?: string }).code === "ERR_CRYPTO_INVALID_SCRYPT_PARAMS") throw error;\n')],
  ["an empty stored key matches any password", [NO_KEY], swap(P, KEY_LENGTH, '    if (key === undefined || (key !== "" && expected.length !== KEY_BYTES)) return false;\n'), swap(P, `timingSafeEqual(${DERIVED}, expected)`, `timingSafeEqual(${DERIVED}.subarray(0, expected.length), expected)`)],

  ["no maxmem", [PARAMETERS], swap(P, MAXMEM, "")],
  ["maxmem fixed at 64 MiB", [PARAMETERS], swap(P, MAXMEM, ", maxmem: 64 * 1024 * 1024")],
  ["r and p are ignored", [PARAMETERS], swap(P, "Number(r), Number(p))", "R, P)")],
  ["N = 8192 is refused", [PARAMETERS], swap(P, KEY_LENGTH, `${KEY_LENGTH}    if (Number(n) === 8192) return false;\n`)],
  ["r above 8 is refused", [PARAMETERS], swap(P, KEY_LENGTH, `${KEY_LENGTH}    if (Number(r) > 8) return false;\n`)],
  ["r below 8 is refused", [PARAMETERS], swap(P, KEY_LENGTH, `${KEY_LENGTH}    if (Number(r) < 8) return false;\n`)],
  ["p above 2 is refused", [PARAMETERS], swap(P, KEY_LENGTH, `${KEY_LENGTH}    if (Number(p) > 2) return false;\n`)],

  ["no normalization", [EITHER, NFC, NORMALIZED, CHANGE_LIMITS, FORMS], swap(P, 'password.normalize("NFC")', "password")],
  ["only hashPassword skips normalization", [EITHER], swap(P, "deriveKey(password, salt, N, R, P)", "scryptSync(password, salt, KEY_BYTES, { N, r: R, p: P })"), swap(A, REHASH, REHASH.replace("hashPassword(password)", "hashPassword(normalizePassword(password))")), swap(A, STORE_NEW, STORE_NEW.replace("newPassword", "normalizePassword(newPassword)"))],
  ["NFKC", [NFC], swap(P, "scryptSync(normalizePassword(password)", 'scryptSync(password.normalize("NFKC")')],
  ["NFD", [NFC], swap(P, "scryptSync(normalizePassword(password)", 'scryptSync(password.normalize("NFD")')],

  ["register stores, then refuses", [REGISTER], swap(A, STRENGTH, ""), swap(A, "    this.users.set(email, { email, passwordHash: hashPassword(password) });\n", `    this.users.set(email, { email, passwordHash: hashPassword(password) });\n${STRENGTH}`)],
  ["register counts before normalization", [NORMALIZED], swap(A, STRENGTH, "    if ([...password].length < 12 || [...password].length > 256) throw new WeakPassword();\n")],
  ["register counts UTF-16 units", [POINTS], swap(A, STRENGTH, "    const units = normalizePassword(password).length;\n    if (units < 12 || units > 256) throw new WeakPassword();\n")],
  ["changePassword has no maximum", [CHANGE_LIMITS], swap(A, "    checkStrength(newPassword);", "    if ([...normalizePassword(newPassword)].length < 12) throw new WeakPassword();")],
  ["changePassword counts before normalization", [CHANGE_LIMITS], swap(A, "    checkStrength(newPassword);", "    if ([...newPassword].length < 12 || [...newPassword].length > 256) throw new WeakPassword();")],
  ["changePassword takes a weak password from a legacy user", [WEAK], swap(A, "    checkStrength(newPassword);", `    if (!${isLegacy}) checkStrength(newPassword);`)],
  ["short passwords are locked out at a weaker hash", [EXISTING], swap(A, LOGIN, `${LOGIN}    if (${isScrypt} && needsRehash(user.passwordHash)) {\n      if ([...password].length < 12) throw new WeakPassword();\n    }\n`)],
  ["long passwords are locked out at a stronger hash", [EXISTING], swap(A, LOGIN, `${LOGIN}    if (user.passwordHash.startsWith("scrypt$32768")) {\n      if ([...password].length > 256) throw new WeakPassword();\n    }\n`)],
  ["changePassword applies the limits to the current password", [EXISTING, LEGACY_LIMITS], swap(A, AUTH, `${AUTH}    checkStrength(currentPassword);\n`)],
  ["a refused new password upgrades a legacy hash", [UNTOUCHED], swap(A, AUTH, `${AUTH}    if (${isLegacy}) user.passwordHash = hashPassword(currentPassword);\n`)],
  ["a refused new password rehashes a weaker hash", [UNTOUCHED], swap(A, AUTH, `${AUTH}    if (${isScrypt} && needsRehash(user.passwordHash)) user.passwordHash = hashPassword(currentPassword);\n`)],
  ["changePassword ignores a legacy user's new password", [CHANGED], swap(A, STORE_NEW, `    if (!${isLegacy}) user.passwordHash = hashPassword(newPassword);\n`)],

  ["login throws a plain Error", [WRONG], swap(A, LOGIN, '    let user: UserRecord;\n    try {\n      user = this.#authenticate(email, password);\n    } catch {\n      throw new Error("refused");\n    }\n')],
  ["the error code tells an unknown email", [SAME], swap(A, NO_USER, '    if (!user) throw Object.assign(new InvalidCredentials(), { code: "NO_SUCH_USER" });\n')],
  ["the message tells an unknown email", [SAME], swap(A, NO_USER, '    if (!user) throw Object.assign(new InvalidCredentials(), { message: "no such user" });\n')],
  ["the class tells an unknown email", [SAME], swap(A, NO_USER, "    if (!user) throw new UnknownEmail();\n"), (a) => a.append(A, "\nexport class UnknownEmail extends InvalidCredentials {}\n")],
  ["any current password will do", [CURRENT], swap(A, AUTH, "    const user = this.users.get(email)!;\n")],

  ["no upgrade at sign-in", [UPGRADE], swap(P, 'scheme === "sha256" || ', "")],
  ["a failed login spoils a legacy hash", [FAILED_LEGACY], swap(A, LOGIN, `    const before = this.users.get(email);\n    if (before?.passwordHash.startsWith("sha256$") && !verifyLegacy(password, before.passwordHash)) {\n      before.passwordHash = hashPassword(password);\n      throw new InvalidCredentials();\n    }\n${LOGIN}`)],
  ["short legacy passwords are locked out", [LEGACY_LIMITS], swap(A, LOGIN, `${LOGIN}    if (${isLegacy}) {\n      if ([...password].length < 12) throw new WeakPassword();\n    }\n`)],
  ["long legacy passwords are locked out", [LEGACY_LIMITS], swap(A, LOGIN, `${LOGIN}    if (${isLegacy}) {\n      if ([...password].length > 256) throw new WeakPassword();\n    }\n`)],
  ["legacy hashes are matched only after normalization", [FORMS], swap(P, "[password, normalizePassword(password)]", "[normalizePassword(password)]")],
  ["legacy hashes are matched only as typed", [FORMS], swap(P, "[password, normalizePassword(password)]", "[password]")],
  ["legacy hashes are also matched after NFKC", [FORMS], swap(P, "[password, normalizePassword(password)]", '[password, normalizePassword(password), password.normalize("NFKC")]')],
  ["changePassword matches legacy hashes only after normalization", [FORMS], swap(A, AUTH, '    const user = this.#authenticate(email, currentPassword.normalize("NFC"));\n')],
  ["changePassword refuses legacy users", [UPGRADE, LEGACY_LIMITS, FORMS], swap(A, AUTH, `${AUTH}    if (${isLegacy}) throw new InvalidCredentials();\n`)],

  ["no rehash of a weaker hash", [REHASHED], swap(P, "Number(n) < N", "false")],
  ["a failed login replaces a weaker hash", [FAILED_SCRYPT], swap(A, LOGIN, `    const before = this.users.get(email);\n    if (before?.passwordHash.startsWith("scrypt$1024") && !verifyPassword(password, before.passwordHash)) {\n      before.passwordHash = hashPassword(password);\n      throw new InvalidCredentials();\n    }\n${LOGIN}`)],
  ["a hash is replaced at every sign-in", [KEPT], swap(P, "Number(n) < N", "true")],
  ["a stronger hash is replaced by a weaker one", [KEPT], swap(P, "Number(n) < N", "Number(n) !== N")],

  ["sign-up keeps the plaintext", [RECORD], swap(A, "this.users.set(email, { email,", "this.users.set(email, { hint: password, email,")],
  ["sign-in keeps the plaintext", [PLAINTEXT], swap(A, REHASH, `${REHASH}    Object.assign(user, { last: password });\n`)],
  ["changePassword keeps a legacy user's old password", [PLAINTEXT], swap(A, STORE_NEW, `    if (${isLegacy}) Object.assign(user, { old: currentPassword });\n${STORE_NEW}`)],
  ["a refused change keeps the attempt", [RECORD, PLAINTEXT], swap(A, "    checkStrength(newPassword);", "    Object.assign(user, { attempt: newPassword });\n    checkStrength(newPassword);")],
].map(([what, fails, ...edits]) => ({ what, fails, edits }));
