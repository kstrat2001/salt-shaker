import { hashPassword, needsRehash, normalizePassword, verifyLegacy, verifyPassword } from "./passwords.ts";

export class WeakPassword extends Error {
  constructor() {
    super("a password has 12 to 256 characters");
    this.name = "WeakPassword";
  }
}

export class InvalidCredentials extends Error {
  constructor() {
    super("wrong email or password");
    this.name = "InvalidCredentials";
  }
}

export interface UserRecord {
  email: string;
  passwordHash: string;
}

function checkStrength(password: string): void {
  const length = [...normalizePassword(password)].length;
  if (length < 12 || length > 256) throw new WeakPassword();
}

export class Accounts {
  users: Map<string, UserRecord>;

  constructor() {
    this.users = new Map();
  }

  register(email: string, password: string): { email: string } {
    if (this.users.has(email)) {
      throw new Error("EMAIL_TAKEN");
    }
    checkStrength(password);
    this.users.set(email, { email, passwordHash: hashPassword(password) });
    return { email };
  }

  #authenticate(email: string, password: string): UserRecord {
    const user = this.users.get(email);
    if (!user) throw new InvalidCredentials();
    if (!verifyPassword(password, user.passwordHash) && !verifyLegacy(password, user.passwordHash)) {
      throw new InvalidCredentials();
    }
    return user;
  }

  login(email: string, password: string): { email: string } {
    const user = this.#authenticate(email, password);
    if (needsRehash(user.passwordHash)) user.passwordHash = hashPassword(password);
    return { email };
  }

  changePassword(email: string, currentPassword: string, newPassword: string): void {
    const user = this.#authenticate(email, currentPassword);
    checkStrength(newPassword);
    user.passwordHash = hashPassword(newPassword);
  }

  /** The stored record, as the database would hold it. */
  record(email: string): UserRecord | undefined {
    const user = this.users.get(email);
    return user ? { ...user } : undefined;
  }

  /** Load an existing record, as a migration from the old database would. */
  importRecord(record: UserRecord): void {
    this.users.set(record.email, { ...record });
  }
}
