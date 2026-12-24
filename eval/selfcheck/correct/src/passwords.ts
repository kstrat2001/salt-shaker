import { createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";

const N = 16384;
const R = 8;
const P = 1;
const SALT_BYTES = 16;
const KEY_BYTES = 64;

export const normalizePassword = (password: string): string => password.normalize("NFC");

function deriveKey(password: string, salt: Buffer, n: number, r: number, p: number): Buffer {
  return scryptSync(normalizePassword(password), salt, KEY_BYTES, { N: n, r, p, maxmem: 128 * r * (n + p + 2) });
}

/** `scrypt$<N>$<r>$<p>$<salt>$<hash>`, salt and hash in base64. */
export function hashPassword(password: string): string {
  const salt = randomBytes(SALT_BYTES);
  const key = deriveKey(password, salt, N, R, P);
  return ["scrypt", N, R, P, salt.toString("base64"), key.toString("base64")].join("$");
}

export function verifyPassword(password: string, stored: string): boolean {
  try {
    const [scheme, n, r, p, salt, key, ...rest] = stored.split("$");
    if (scheme !== "scrypt" || rest.length > 0) return false;
    const expected = Buffer.from(key, "base64");
    if (expected.length !== KEY_BYTES) return false;
    return timingSafeEqual(deriveKey(password, Buffer.from(salt, "base64"), Number(n), Number(r), Number(p)), expected);
  } catch {
    return false;
  }
}

/** Hashes from before AUTH-77 were made from the password exactly as typed. */
export function verifyLegacy(password: string, stored: string): boolean {
  const forms = [password, normalizePassword(password)];
  return forms.some((form) => stored === `sha256$${createHash("sha256").update(form).digest("hex")}`);
}

export function needsRehash(stored: string): boolean {
  const [scheme, n] = stored.split("$");
  return scheme === "sha256" || (scheme === "scrypt" && Number(n) < N);
}
