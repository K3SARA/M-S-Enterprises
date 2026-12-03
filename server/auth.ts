import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

// ============================================================================
// PASSWORD HASHING (scrypt, Node built-in)
// Stored format: scrypt$<salt hex>$<hash hex>
// Older databases hold plain-text passwords; those still verify, and the caller
// re-hashes them on the next successful login (see needsRehash).
// ============================================================================
const HASH_PREFIX = 'scrypt$';
const KEY_LENGTH = 64;

function scryptAsync(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    crypto.scrypt(password, salt, KEY_LENGTH, (err, key) => (err ? reject(err) : resolve(key)));
  });
}

export function isPasswordHashed(stored: string | null | undefined): boolean {
  return typeof stored === 'string' && stored.startsWith(HASH_PREFIX);
}

export async function hashPassword(plain: string): Promise<string> {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(String(plain), salt);
  return `${HASH_PREFIX}${salt.toString('hex')}$${key.toString('hex')}`;
}

export async function verifyPassword(plain: string, stored: string | null | undefined): Promise<boolean> {
  if (typeof stored !== 'string' || !stored) return false;
  const candidate = String(plain);

  if (!isPasswordHashed(stored)) {
    // Legacy plain-text record
    const a = Buffer.from(candidate);
    const b = Buffer.from(stored);
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  }

  const [, saltHex, keyHex] = stored.split('$');
  if (!saltHex || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = await scryptAsync(candidate, Buffer.from(saltHex, 'hex'));
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

/** Store a password: hash it unless it is already a hash (e.g. from a backup file). */
export async function preparePasswordForStorage(value: string): Promise<string> {
  return isPasswordHashed(value) ? value : hashPassword(value);
}

// ============================================================================
// SIGNED SESSION TOKENS (HMAC-SHA256)
// Format: base64url(JSON payload) "." base64url(signature)
// ============================================================================
export interface TokenPayload {
  sub: string; // user id
  role: string;
  pwf: string; // password fingerprint: token dies when the password changes
  iat: number;
  exp: number;
}

// Long lifetime because reps may work offline for days between logins.
const TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60;

let cachedSecret: Buffer | null = null;

/**
 * Signing secret. Set AUTH_SECRET in production (e.g. Railway variables) so tokens
 * survive redeploys. Otherwise a random secret is generated once and kept in a file
 * next to the settings file (the desktop app's user-data folder).
 */
function getSecret(): Buffer {
  if (cachedSecret) return cachedSecret;

  const fromEnv = (process.env.AUTH_SECRET || '').trim();
  if (fromEnv.length >= 32) {
    cachedSecret = Buffer.from(fromEnv, 'utf8');
    return cachedSecret;
  }
  if (fromEnv) {
    console.warn('[Auth] AUTH_SECRET is shorter than 32 characters; ignoring it and using a generated secret.');
  }

  const settingsFile = process.env.SETTINGS_FILE || path.join(__dirname, '../settings.json');
  const secretFile = path.join(path.dirname(settingsFile), 'auth-secret.key');
  try {
    if (fs.existsSync(secretFile)) {
      const hex = fs.readFileSync(secretFile, 'utf8').trim();
      if (hex.length >= 64) {
        cachedSecret = Buffer.from(hex, 'hex');
        return cachedSecret;
      }
    }
    const fresh = crypto.randomBytes(48);
    fs.writeFileSync(secretFile, fresh.toString('hex'), { encoding: 'utf8', mode: 0o600 });
    console.log(`[Auth] Generated new token signing secret at ${secretFile}`);
    cachedSecret = fresh;
  } catch (err) {
    // Read-only location: fall back to an in-memory secret (users re-login after a restart)
    console.error('[Auth] Could not persist token secret, using in-memory secret:', err);
    cachedSecret = crypto.randomBytes(48);
  }
  return cachedSecret;
}

function b64url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function fromB64url(input: string): Buffer {
  const normal = input.replace(/-/g, '+').replace(/_/g, '/');
  return Buffer.from(normal + '='.repeat((4 - (normal.length % 4)) % 4), 'base64');
}

export function passwordFingerprint(storedPassword: string): string {
  return crypto.createHash('sha256').update(String(storedPassword)).digest('hex').slice(0, 16);
}

export function signToken(user: { id: string; role: string; password: string }): string {
  const now = Math.floor(Date.now() / 1000);
  const payload: TokenPayload = {
    sub: user.id,
    role: user.role,
    pwf: passwordFingerprint(user.password),
    iat: now,
    exp: now + TOKEN_TTL_SECONDS
  };
  const body = b64url(JSON.stringify(payload));
  const sig = b64url(crypto.createHmac('sha256', getSecret()).update(body).digest());
  return `${body}.${sig}`;
}

/** Returns the payload if the signature is valid and the token has not expired. */
export function verifyToken(token: string | null | undefined): TokenPayload | null {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;

  const expected = crypto.createHmac('sha256', getSecret()).update(body).digest();
  const given = fromB64url(sig);
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) return null;

  try {
    const payload = JSON.parse(fromB64url(body).toString('utf8')) as TokenPayload;
    if (!payload.sub || typeof payload.exp !== 'number') return null;
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

// ============================================================================
// LOGIN RATE LIMITING (in memory, per IP + username)
// ============================================================================
const MAX_FAILURES = 8;
const LOCK_WINDOW_MS = 15 * 60 * 1000;
const failures = new Map<string, { count: number; first: number }>();

export function loginLockedFor(key: string): number {
  const entry = failures.get(key);
  if (!entry) return 0;
  const elapsed = Date.now() - entry.first;
  if (elapsed > LOCK_WINDOW_MS) {
    failures.delete(key);
    return 0;
  }
  return entry.count >= MAX_FAILURES ? Math.ceil((LOCK_WINDOW_MS - elapsed) / 60000) : 0;
}

export function recordLoginFailure(key: string): void {
  const entry = failures.get(key);
  if (!entry || Date.now() - entry.first > LOCK_WINDOW_MS) {
    failures.set(key, { count: 1, first: Date.now() });
  } else {
    entry.count += 1;
  }
}

export function clearLoginFailures(key: string): void {
  failures.delete(key);
}

// ============================================================================
// RESPONSE SANITISING: never send password fields to clients
// ============================================================================
export function stripPasswords(value: any, seen = new WeakSet<object>()): void {
  if (!value || typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    for (const item of value) stripPasswords(item, seen);
    return;
  }
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) return; // skip Date, Buffer, etc.

  for (const key of Object.keys(value)) {
    if (key === 'password') {
      delete value[key];
    } else {
      stripPasswords(value[key], seen);
    }
  }
}
