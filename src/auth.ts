import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';

export type Row = Record<string, unknown>;

export interface Database {
  query(sql: string, params?: unknown[]): Promise<Row[]>;
}

export interface User {
  id: number;
  email: string;
}

export class AuthError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AuthError';
  }
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const SCRYPT_N = 16_384;
const SUPPORTED_SCRYPT_N = [16_384, 32_768];
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEY_LENGTH = 64;
const SCRYPT_MAXMEM = 128 * 1024 * 1024;
const SALT_LENGTH = 16;
const DUMMY_SALT = Buffer.from('auth-dummy-salt');
const EMAIL_UNIQUE_INDEX = 'users_email_lower_unique';

function normalizeEmail(email: string): string {
  return email.trim().toLowerCase();
}

function deriveKey(password: string, salt: Buffer, n = SCRYPT_N): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(
      password,
      salt,
      SCRYPT_KEY_LENGTH,
      { N: n, r: SCRYPT_R, p: SCRYPT_P, maxmem: SCRYPT_MAXMEM },
      (error, key) => {
        if (error) reject(error);
        else resolve(key);
      },
    );
  });
}

async function hashPassword(password: string): Promise<string> {
  const salt = randomBytes(SALT_LENGTH);
  const key = await deriveKey(password, salt);
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64')}$${key.toString('base64')}`;
}

async function verifyPassword(password: string, storedHash: string): Promise<boolean> {
  const parts = storedHash.split('$');
  if (parts[0] === 'scrypt' && parts.length === 6) {
    const [, n, r, p, saltText, keyText] = parts;
    if (
      !SUPPORTED_SCRYPT_N.includes(Number(n)) ||
      Number(r) !== SCRYPT_R ||
      Number(p) !== SCRYPT_P ||
      !saltText ||
      !keyText
    ) {
      return false;
    }

    const salt = Buffer.from(saltText, 'base64');
    const expected = Buffer.from(keyText, 'base64');
    if (salt.length !== SALT_LENGTH || expected.length !== SCRYPT_KEY_LENGTH) return false;

    const actual = await deriveKey(password, salt, Number(n));
    return timingSafeEqual(actual, expected);
  }

  if (/^[a-f\d]{64}$/i.test(storedHash)) {
    const actual = createHash('sha256').update(password).digest();
    const expected = Buffer.from(storedHash, 'hex');
    const matches = timingSafeEqual(actual, expected);
    if (!matches) await deriveKey(password, DUMMY_SALT);
    return matches;
  }

  await deriveKey(password, DUMMY_SALT);
  return false;
}

function needsPasswordRehash(storedHash: string): boolean {
  if (/^[a-f\d]{64}$/i.test(storedHash)) return true;
  const [algorithm, n] = storedHash.split('$');
  return algorithm === 'scrypt' && Number(n) < SCRYPT_N;
}

function isEmailUniqueViolation(error: unknown): boolean {
  if (typeof error !== 'object' || error === null) return false;
  const dbError = error as { code?: unknown; constraint?: unknown };
  return dbError.code === '23505' && dbError.constraint === EMAIL_UNIQUE_INDEX;
}

export class AuthService {
  constructor(private readonly db: Database) {}

  private async findByEmail(email: string): Promise<Row | undefined> {
    const rows = await this.db.query(
      'SELECT id, email, password_hash FROM users WHERE LOWER(email) = $1 LIMIT 1',
      [email],
    );
    return rows[0];
  }

  async signup(email: string, password: string): Promise<User> {
    const normalizedEmail = normalizeEmail(email);
    if (!EMAIL_PATTERN.test(normalizedEmail)) {
      throw new AuthError('Invalid email address');
    }
    if (!password) {
      throw new AuthError('Password is required');
    }

    const existing = await this.findByEmail(normalizedEmail);
    if (existing) {
      throw new AuthError('An account with this email already exists');
    }

    let rows: Row[];
    try {
      rows = await this.db.query(
        'INSERT INTO users (email, password_hash) VALUES ($1, $2) RETURNING id, email',
        [normalizedEmail, await hashPassword(password)],
      );
    } catch (error) {
      if (isEmailUniqueViolation(error)) {
        throw new AuthError('An account with this email already exists');
      }
      throw error;
    }

    return { id: Number(rows[0].id), email: normalizedEmail };
  }

  async login(email: string, password: string): Promise<User> {
    const normalizedEmail = normalizeEmail(email);
    if (!EMAIL_PATTERN.test(normalizedEmail)) {
      await deriveKey(password, DUMMY_SALT);
      throw new AuthError('Invalid email or password');
    }

    const user = await this.findByEmail(normalizedEmail);
    if (!user) {
      await deriveKey(password, DUMMY_SALT);
      throw new AuthError('Invalid email or password');
    }

    const storedHash = String(user.password_hash);
    if (!(await verifyPassword(password, storedHash))) {
      throw new AuthError('Invalid email or password');
    }

    if (needsPasswordRehash(storedHash)) {
      const upgradedHash = await hashPassword(password);
      await this.db.query(
        'UPDATE users SET password_hash = $1 WHERE id = $2',
        [upgradedHash, user.id],
      );
    }

    return { id: Number(user.id), email: normalizedEmail };
  }
}
