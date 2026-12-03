import { User } from '../types';

// ============================================================================
// Login session storage (token + user) and offline login credentials.
// ============================================================================

const USER_KEY = 'distributor_auth_user';
const TOKEN_KEY = 'distributor_auth_token';
const OFFLINE_CREDENTIALS_KEY = 'distributor_offline_credentials';
// Old format stored user profiles with no password check; removed on load.
const LEGACY_OFFLINE_MAP_KEY = 'distributor_offline_users_map';

/** Fired on window when the server rejects the saved token. */
export const AUTH_EXPIRED_EVENT = 'distributor-auth-expired';

export function getAuthToken(): string {
  try {
    return localStorage.getItem(TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

export function setAuthSession(user: User, token: string): void {
  localStorage.setItem(USER_KEY, JSON.stringify(user));
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

export function clearAuthSession(): void {
  localStorage.removeItem(USER_KEY);
  localStorage.removeItem(TOKEN_KEY);
}

// ----------------------------------------------------------------------------
// Offline login: after a successful online login, a salted, stretched hash of
// the password is kept on this device so the same person can log in again
// without a connection. No password, no entry: offline login is refused.
// ----------------------------------------------------------------------------
interface OfflineCredential {
  user: User;
  token: string;
  salt: string;
  hash: string;
}

const HASH_ROUNDS = 4000;

function readOfflineCredentials(): Record<string, OfflineCredential> {
  try {
    localStorage.removeItem(LEGACY_OFFLINE_MAP_KEY);
    const raw = localStorage.getItem(OFFLINE_CREDENTIALS_KEY);
    const parsed = raw ? JSON.parse(raw) : {};
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

function stretchPassword(password: string, salt: string): string {
  let digest = sha256Hex(`${salt}:${password}`);
  for (let i = 0; i < HASH_ROUNDS; i++) {
    digest = sha256Hex(`${digest}:${salt}`);
  }
  return digest;
}

function randomSalt(): string {
  const bytes = new Uint8Array(16);
  if (typeof crypto !== 'undefined' && typeof crypto.getRandomValues === 'function') {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256);
  }
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export function saveOfflineCredential(username: string, password: string, user: User, token: string): void {
  try {
    const all = readOfflineCredentials();
    const salt = randomSalt();
    all[username.trim().toLowerCase()] = { user, token, salt, hash: stretchPassword(password, salt) };
    localStorage.setItem(OFFLINE_CREDENTIALS_KEY, JSON.stringify(all));
  } catch {
    // Storage full or unavailable: offline login just won't be available
  }
}

export function checkOfflineCredential(username: string, password: string): { user: User; token: string } | null {
  const entry = readOfflineCredentials()[username.trim().toLowerCase()];
  if (!entry || !entry.salt || !entry.hash) return null;
  return stretchPassword(password, entry.salt) === entry.hash ? { user: entry.user, token: entry.token } : null;
}

export function removeOfflineCredential(username: string): void {
  try {
    const all = readOfflineCredentials();
    delete all[username.trim().toLowerCase()];
    localStorage.setItem(OFFLINE_CREDENTIALS_KEY, JSON.stringify(all));
  } catch {
    // ignore
  }
}

// ----------------------------------------------------------------------------
// SHA-256 (FIPS 180-4). Pure JS so it also works over plain http:// on the LAN,
// where crypto.subtle is unavailable.
// ----------------------------------------------------------------------------
const K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

export function sha256Hex(message: string): string {
  const data = new TextEncoder().encode(message);
  const bitLength = data.length * 8;
  const paddedLength = (((data.length + 9 + 63) >> 6) << 6);
  const bytes = new Uint8Array(paddedLength);
  bytes.set(data);
  bytes[data.length] = 0x80;
  const view = new DataView(bytes.buffer);
  view.setUint32(paddedLength - 8, Math.floor(bitLength / 0x100000000));
  view.setUint32(paddedLength - 4, bitLength >>> 0);

  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
  ]);
  const w = new Uint32Array(64);

  for (let offset = 0; offset < paddedLength; offset += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(offset + i * 4);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15];
      const y = w[i - 2];
      const s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      const s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (hh + S1 + ch + K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0; h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
    h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0; h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
  }

  return Array.from(h, v => v.toString(16).padStart(8, '0')).join('');
}
