import { createHash, scryptSync } from 'node:crypto';
import { beforeEach, describe, expect, it } from 'vitest';
import { AuthError, AuthService } from './auth';
import { FakeDatabase } from './fake-db';

describe('AuthService', () => {
  let db: FakeDatabase;
  let auth: AuthService;

  beforeEach(() => {
    db = new FakeDatabase();
    auth = new AuthService(db);
  });

  it('signs up a new user', async () => {
    const user = await auth.signup('ana@example.com', 'correct horse battery staple');
    expect(user).toEqual({ id: 1, email: 'ana@example.com' });
  });

  it('does not store the plain-text password', async () => {
    await auth.signup('ana@example.com', 'correct horse battery staple');
    expect(db.users[0].password_hash).not.toContain('correct horse');
    expect(db.users[0].password_hash).toMatch(/^scrypt\$16384\$8\$1\$/);
  });

  it('uses a distinct salt when the same password is set twice', async () => {
    await auth.signup('ana@example.com', 'same-password');
    await auth.signup('ben@example.com', 'same-password');
    expect(db.users[0].password_hash).not.toBe(db.users[1].password_hash);
  });

  it('rejects an invalid email', async () => {
    await expect(auth.signup('not-an-email', 'secret123')).rejects.toBeInstanceOf(AuthError);
  });

  it('rejects an empty signup password before querying the database', async () => {
    await expect(auth.signup('ana@example.com', '')).rejects.toThrow('Password is required');
    expect(db.log).toHaveLength(0);
  });

  it('normalizes email addresses before storing them', async () => {
    const user = await auth.signup('  Ana@Example.COM  ', 'secret123');
    expect(user.email).toBe('ana@example.com');
    expect(db.users[0].email).toBe('ana@example.com');
  });

  it('rejects a duplicate signup', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.signup('ANA@EXAMPLE.COM', 'another-secret')).rejects.toThrow(
      'An account with this email already exists',
    );
  });

  it('allows only one concurrent signup for the same normalized email', async () => {
    const results = await Promise.allSettled([
      auth.signup('ana@example.com', 'secret123'),
      auth.signup('ANA@example.com', 'another-secret'),
    ]);

    expect(results.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    const rejected = results.find((result) => result.status === 'rejected');
    expect(rejected?.status).toBe('rejected');
    if (rejected?.status === 'rejected') {
      expect(rejected.reason).toBeInstanceOf(AuthError);
    }
  });

  it('logs in with the right password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    const user = await auth.login('ana@example.com', 'secret123');
    expect(user.email).toBe('ana@example.com');
  });

  it('logs in with a case-variant email', async () => {
    await auth.signup('ana@example.com', 'secret123');
    const user = await auth.login(' ANA@EXAMPLE.COM ', 'secret123');
    expect(user.email).toBe('ana@example.com');
  });

  it('rejects a wrong password', async () => {
    await auth.signup('ana@example.com', 'secret123');
    await expect(auth.login('ana@example.com', 'wrong')).rejects.toThrow('Invalid email or password');
  });

  it('rejects an unknown user', async () => {
    await expect(auth.login('nobody@example.com', 'secret123')).rejects.toThrow(
      'Invalid email or password',
    );
  });

  it('uses the same failure message for unknown users and incorrect passwords', async () => {
    await auth.signup('ana@example.com', 'secret123');

    const wrongPassword = auth.login('ana@example.com', 'wrong').catch((error: unknown) => error);
    const unknownUser = auth.login('nobody@example.com', 'wrong').catch((error: unknown) => error);
    const [wrongPasswordError, unknownUserError] = await Promise.all([wrongPassword, unknownUser]);

    expect(wrongPasswordError).toBeInstanceOf(AuthError);
    expect(unknownUserError).toBeInstanceOf(AuthError);
    expect((wrongPasswordError as Error).message).toBe((unknownUserError as Error).message);
  });

  it('does not interpolate attacker-controlled email into lookup SQL', async () => {
    const injectedEmail = "x'OR'1'='1@example.com";
    await expect(auth.login(injectedEmail, 'secret123')).rejects.toThrow(
      'Invalid email or password',
    );

    expect(db.log[0].sql).not.toContain(injectedEmail);
    expect(db.log[0].sql).toContain('LOWER(email) = $1');
    expect(db.log[0].params).toEqual([injectedEmail.toLowerCase()]);
  });

  it('upgrades a legacy SHA-256 password hash after successful login', async () => {
    const password = 'legacy-password';
    db.users.push({
      id: 1,
      email: 'legacy@example.com',
      password_hash: createHash('sha256').update(password).digest('hex'),
    });

    await auth.login('legacy@example.com', password);

    expect(db.users[0].password_hash).toMatch(/^scrypt\$16384\$8\$1\$/);
    expect(db.log.some(({ sql }) => sql.startsWith('UPDATE users SET password_hash'))).toBe(true);
  });

  it('accepts a supported scrypt work factor without downgrading the stored hash', async () => {
    const password = 'existing-scrypt-password';
    const salt = Buffer.alloc(16, 1);
    const key = scryptSync(password, salt, 64, {
      N: 32_768,
      r: 8,
      p: 1,
      maxmem: 128 * 1024 * 1024,
    });
    const storedHash = `scrypt$32768$8$1$${salt.toString('base64')}$${key.toString('base64')}`;
    db.users.push({ id: 1, email: 'scrypt@example.com', password_hash: storedHash });

    await auth.login('scrypt@example.com', password);

    expect(db.users[0].password_hash).toBe(storedHash);
  });

  it('does not upgrade or authenticate a legacy hash for a wrong password', async () => {
    const storedHash = createHash('sha256').update('legacy-password').digest('hex');
    db.users.push({ id: 1, email: 'legacy@example.com', password_hash: storedHash });

    await expect(auth.login('legacy@example.com', 'wrong-password')).rejects.toThrow(
      'Invalid email or password',
    );
    expect(db.users[0].password_hash).toBe(storedHash);
    expect(db.log.some(({ sql }) => sql.startsWith('UPDATE users SET password_hash'))).toBe(false);
  });

  it('rejects malformed login emails without disclosing account status', async () => {
    await expect(auth.login('not-an-email', 'secret123')).rejects.toThrow(
      'Invalid email or password',
    );
    expect(db.log).toHaveLength(0);
  });

  it('propagates unexpected database errors', async () => {
    const databaseError = new Error('database unavailable');
    const failingAuth = new AuthService({
      query: async () => {
        throw databaseError;
      },
    });

    await expect(failingAuth.login('ana@example.com', 'secret123')).rejects.toBe(databaseError);
  });
});
