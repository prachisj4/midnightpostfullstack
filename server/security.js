const crypto = require('crypto');

const TOKEN_PEPPER = process.env.TOKEN_PEPPER || 'dev-only-change-me';

/**
 * Generates a cryptographically strong 256-bit random token.
 */
function generateOwnerToken() {
  return crypto.randomBytes(32).toString('base64url');
}

/**
 * Hashes an owner token with SHA-256 + server pepper.
 */
function hashToken(token) {
  return crypto
    .createHash('sha256')
    .update(`${TOKEN_PEPPER}:${token}`)
    .digest('hex');
}

/**
 * Constant-time token verification to prevent timing attacks.
 */
function verifyToken(providedToken, storedHash) {
  if (!providedToken || !storedHash || typeof providedToken !== 'string') {
    return false;
  }
  const computed = Buffer.from(hashToken(providedToken), 'hex');
  const stored = Buffer.from(storedHash, 'hex');
  if (computed.length !== stored.length) return false;
  return crypto.timingSafeEqual(computed, stored);
}

/**
 * Constant-time comparison for two plaintext secrets (e.g. ADMIN_KEY).
 */
function verifySecret(provided, expected) {
  if (!provided || !expected || typeof provided !== 'string') {
    return false;
  }
  const a = crypto.createHash('sha256').update(provided).digest();
  const b = crypto.createHash('sha256').update(expected).digest();
  return crypto.timingSafeEqual(a, b);
}

/**
 * Generates a clean URL slug (e.g. maya-2027-a4f9).
 */
function generateSlug(name) {
  const base = String(name || 'vault')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 20) || 'vault';
  const suffix = crypto.randomBytes(3).toString('hex');
  return `${base}-${suffix}`;
}

/**
 * Generates an unguessable clean URL slug for personalised letters
 * (e.g. samiksha-8f3c91a4b2e7d05f19a3c4e2, <= 40 chars, 96-bit random suffix).
 */
function generatePersonalSlug(name) {
  const base = String(name || 'letter')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 15)
    .replace(/-+$/g, '') || 'letter';
  const suffix = crypto.randomBytes(12).toString('hex');
  return `${base}-${suffix}`;
}

/**
 * Generates an unguessable clean URL slug for vaults
 * (e.g. best-of-2026-8f3c91a4b2e7d05f19a3c4e2, <= 40 chars, 96-bit random suffix).
 */
function generateVaultSlug(name) {
  const base = String(name || 'vault')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 15)
    .replace(/-+$/g, '') || 'vault';
  const suffix = crypto.randomBytes(12).toString('hex');
  return `${base}-${suffix}`;
}

const ADMIN_SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const revokedAdminSessions = new Map();

/**
 * Reads ADMIN_KEY from environment, returning null if unset or placeholder.
 */
function getConfiguredAdminKey() {
  const raw = String(process.env.ADMIN_KEY || '').trim();
  if (!raw || raw === 'change_me_admin_key') return null;
  return raw;
}

function deriveAdminSessionKey(adminKey) {
  return crypto
    .createHmac('sha256', TOKEN_PEPPER)
    .update(`admin-session:${adminKey}`)
    .digest();
}

/**
 * Creates an HMAC-SHA256 signed admin session token (never contains ADMIN_KEY).
 */
function createAdminSessionToken(adminKey) {
  const now = Date.now();
  const payloadObj = {
    sid: crypto.randomBytes(16).toString('hex'),
    iat: now,
    exp: now + ADMIN_SESSION_TTL_MS
  };
  const payload = Buffer.from(JSON.stringify(payloadObj), 'utf8').toString('base64url');
  const sig = crypto
    .createHmac('sha256', deriveAdminSessionKey(adminKey))
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

/**
 * Verifies an HMAC-SHA256 admin session token in constant time.
 */
function verifyAdminSessionToken(token, adminKey) {
  if (!token || !adminKey || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  if (!payload || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', deriveAdminSessionKey(adminKey))
    .update(payload)
    .digest('base64url');
  const a = Buffer.from(sig, 'utf8');
  const b = Buffer.from(expectedSig, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;

  try {
    const parsed = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.sid !== 'string' || typeof parsed.exp !== 'number') return null;
    if (Date.now() > parsed.exp) return null;
    if (revokedAdminSessions.has(parsed.sid)) return null;
    return parsed;
  } catch {
    return null;
  }
}

/**
 * Revokes an admin session token on logout and prunes expired entries.
 */
function revokeAdminSessionToken(token, adminKey) {
  const parsed = verifyAdminSessionToken(token, adminKey);
  if (!parsed) return;
  const now = Date.now();
  for (const [sid, exp] of revokedAdminSessions.entries()) {
    if (exp <= now) revokedAdminSessions.delete(sid);
  }
  revokedAdminSessions.set(parsed.sid, parsed.exp);
}

/**
 * Optional Cloudflare Turnstile verification.
 */
async function verifyTurnstile(token, remoteIp) {
  if (process.env.TURNSTILE_ENABLED !== 'true') return true;
  if (!token) return false;

  const formData = new URLSearchParams();
  formData.append('secret', process.env.TURNSTILE_SECRET_KEY || '');
  formData.append('response', token);
  if (remoteIp) formData.append('remoteip', remoteIp);

  const resp = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
    method: 'POST',
    body: formData
  });
  const data = await resp.json();
  return Boolean(data.success);
}

module.exports = {
  generateOwnerToken,
  hashToken,
  verifyToken,
  verifySecret,
  ADMIN_SESSION_TTL_MS,
  getConfiguredAdminKey,
  createAdminSessionToken,
  verifyAdminSessionToken,
  revokeAdminSessionToken,
  generateSlug,
  generateVaultSlug,
  generatePersonalSlug,
  verifyTurnstile
};
