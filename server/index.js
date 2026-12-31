require('dotenv').config();
const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const { z } = require('zod');
const { createStore } = require('./store');
const {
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
} = require('./security');

const app = express();
const PORT = process.env.PORT || 3000;
const store = createStore();

app.set('trust proxy', 1);

// 1. Security Headers (CSP, XSS, Clickjacking, HSTS)
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'", "'unsafe-inline'"],
        styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
        fontSrc: ["'self'", "https://fonts.gstatic.com"],
        imgSrc: ["'self'", "data:", "blob:"],
        connectSrc: ["'self'"],
        frameAncestors: ["'none'"]
      }
    },
    crossOriginEmbedderPolicy: false
  })
);

// 2. Strict CORS
const allowedOrigin = process.env.ALLOWED_ORIGIN;
app.use(
  cors({
    origin: allowedOrigin ? [allowedOrigin] : true,
    methods: ['GET', 'POST', 'PATCH'],
    allowedHeaders: ['Content-Type', 'X-Owner-Token', 'X-Letter-Token', 'X-Admin-Key']
  })
);

// 3. Body size limit (prevent DoS with giant payloads)
app.use(express.json({ limit: '16kb' }));

// 4. Rate Limiters
const globalLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 200,
  standardHeaders: true,
  legacyHeaders: false
});
app.use('/api/', globalLimiter);

const createVaultLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 15,
  message: { error: 'Too many vaults created from this IP. Try again later.' }
});

const submitLetterLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  message: { error: 'Too many letters submitted. Please wait a few minutes.' }
});

const createPersonalLetterLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  max: 60,
  message: { error: 'Too many personalised letters created. Please try again later.' }
});

const adminLoginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 15,
  message: { error: 'Too many login attempts. Please wait a few minutes.' }
});

// 5. Validation Schemas
const createVaultSchema = z
  .object({
    vaultName: z.string().trim().min(1).max(60).optional(),
    ownerName: z.string().trim().min(1).max(60).optional(),
    unlockAt: z.string().datetime().optional().nullable()
  })
  .refine((d) => Boolean(d.vaultName || d.ownerName), {
    message: 'Vault name is required.'
  });

const submitLetterSchema = z.object({
  senderName: z.string().trim().min(1).max(60).optional().default('Anonymous'),
  envelopeStyle: z.enum(['ivory', 'burgundy', 'navy', 'forest', 'charcoal']).default('ivory'),
  sealStyle: z.enum(['gold', 'crimson', 'antique', 'obsidian']).default('crimson'),
  inkColor: z.enum(['#1c1a19', '#7a2330', '#1e3a5f', '#254534']).default('#1c1a19'),
  teaser: z.string().trim().max(120).optional().nullable(),
  body: z.string().trim().min(1).max(4000),
  turnstileToken: z.string().optional()
});

const createPersonalLetterSchema = z.object({
  recipientName: z.string().trim().min(1).max(60),
  senderName: z.string().trim().min(1).max(60).optional().default('Best of 2026'),
  body: z.string().trim().min(1).max(4000)
});

const adminLoginSchema = z.object({
  password: z.string().min(1).max(200)
});

function parseCookie(cookieHeader, targetName) {
  if (!cookieHeader) return null;
  const parts = String(cookieHeader).split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    if (key !== targetName) continue;
    const val = part.slice(idx + 1).trim();
    try {
      return decodeURIComponent(val);
    } catch {
      return val;
    }
  }
  return null;
}

function parseVisitorCookie(cookieHeader) {
  const val = parseCookie(cookieHeader, 'mp_vid');
  if (val && /^[a-f0-9-]{36}$/i.test(val)) {
    return val;
  }
  return null;
}

function isLocalHostname(host) {
  return /^(localhost|127\.0\.0\.1)(:\d+)?$/i.test(String(host || '').trim());
}

function getPublicBaseUrl(req) {
  const configured = String(process.env.PUBLIC_BASE_URL || '').trim().replace(/\/+$/, '');
  if (configured && !configured.includes('your-domain.com') && !configured.includes('yourdomain.com')) {
    try {
      const parsed = new URL(configured);
      if (!isLocalHostname(parsed.host)) {
        return parsed.origin;
      }
    } catch {}
  }

  const forwardedHost = String(req.get('x-forwarded-host') || '').split(',')[0].trim();
  const host = forwardedHost || String(req.get('host') || '').trim();
  if (host && !isLocalHostname(host)) {
    return `https://${host}`;
  }

  return `${req.protocol}://${host || `localhost:${PORT}`}`;
}

async function trackPageVisit(req, res) {
  try {
    const purpose = String(req.get('purpose') || req.get('sec-purpose') || '').toLowerCase();
    if (purpose.includes('prefetch')) return;

    let vid = parseVisitorCookie(req.headers.cookie);
    if (!vid) {
      vid = crypto.randomUUID();
      res.cookie('mp_vid', vid, {
        httpOnly: true,
        sameSite: 'lax',
        secure: req.secure,
        maxAge: 365 * 24 * 60 * 60 * 1000
      });
    }
    await store.recordVisit(hashToken(`visitor:${vid}`));
  } catch (err) {
    console.error('[VISIT TRACK ERROR]', err.message);
  }
}

// 6. Track Visits & Serve Static Frontend
app.get(['/', '/index.html'], async (req, res, next) => {
  await trackPageVisit(req, res);
  next();
});

app.get('/letter/:slug', async (req, res) => {
  await trackPageVisit(req, res);
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.get('/vault/:slug', async (req, res) => {
  await trackPageVisit(req, res);
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

app.get(['/admin', '/admin.html'], (req, res) => {
  res.set('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, '..', 'public', 'admin.html'));
});

app.use(express.static(path.join(__dirname, '..', 'public')));

// ─── API ROUTES ───────────────────────────────────────────────────────────────

/**
 * GET /api/health
 * Health check for hosting platforms.
 */
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    storage: store.mode,
    serverTime: new Date().toISOString()
  });
});

/**
 * POST /api/vaults
 * Creates a new vault and returns the friend inviteUrl + private ownerToken ONCE.
 */
app.post('/api/vaults', createVaultLimiter, async (req, res) => {
  try {
    const parsed = createVaultSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid vault details.', details: parsed.error.flatten() });
    }

    const vaultName = parsed.data.vaultName || parsed.data.ownerName;
    const ownerName = parsed.data.ownerName || parsed.data.vaultName;
    const unlockAt = parsed.data.unlockAt || new Date().toISOString();

    const slug = generateVaultSlug(vaultName);
    const ownerToken = generateOwnerToken();
    const ownerTokenHash = hashToken(ownerToken);

    const data = await store.createVault({
      slug,
      vaultName,
      ownerName,
      ownerTokenHash,
      unlockAt
    });

    const inviteUrl = `${getPublicBaseUrl(req)}/vault/${data.slug}`;

    return res.status(201).json({
      vault: {
        slug: data.slug,
        vaultName: data.vault_name || data.owner_name,
        ownerName: data.owner_name,
        unlockAt: data.unlock_at
      },
      inviteUrl,
      ownerToken // Shown ONCE to the creator; store safely on client
    });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to create vault.' });
  }
});

/**
 * GET /api/vaults/:slug/public
 * Public info for the friend composer (NO letters, NO secrets).
 */
app.get('/api/vaults/:slug/public', async (req, res) => {
  try {
    const slug = String(req.params.slug || '').toLowerCase();
    if (!/^[a-z0-9-]{3,40}$/.test(slug)) {
      return res.status(400).json({ error: 'Invalid vault link.' });
    }

    const data = await store.getVaultBySlug(slug, 'slug, vault_name, owner_name, unlock_at');
    if (!data) {
      return res.status(404).json({ error: 'Vault not found.' });
    }

    return res.json({
      slug: data.slug,
      vaultName: data.vault_name || data.owner_name,
      ownerName: data.owner_name,
      unlockAt: data.unlock_at,
      serverTime: new Date().toISOString()
    });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to load vault info.' });
  }
});

/**
 * POST /api/vaults/:slug/letters
 * Public friend submission (no login required, rate-limited + Turnstile).
 */
app.post('/api/vaults/:slug/letters', submitLetterLimiter, async (req, res) => {
  try {
    const slug = String(req.params.slug || '').toLowerCase();
    if (!/^[a-z0-9-]{3,40}$/.test(slug)) {
      return res.status(400).json({ error: 'Invalid vault link.' });
    }

    const parsed = submitLetterSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid letter payload.', details: parsed.error.flatten() });
    }

    const human = await verifyTurnstile(parsed.data.turnstileToken, req.ip);
    if (!human) {
      return res.status(403).json({ error: 'Bot verification failed.' });
    }

    const vault = await store.getVaultBySlug(slug, 'id');
    if (!vault) {
      return res.status(404).json({ error: 'Vault not found.' });
    }

    const inserted = await store.createLetter({
      vaultId: vault.id,
      senderName: parsed.data.senderName,
      envelopeStyle: parsed.data.envelopeStyle,
      sealStyle: parsed.data.sealStyle,
      inkColor: parsed.data.inkColor,
      teaser: parsed.data.teaser || null,
      body: parsed.data.body
    });

    return res.status(201).json({
      sealed: true,
      letter: {
        id: inserted.id,
        envelopeStyle: inserted.envelope_style,
        sealStyle: inserted.seal_style,
        createdAt: inserted.created_at
      }
    });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to seal letter.' });
  }
});

/**
 * GET /api/vaults/:slug/letters
 * PRIVATE endpoint — requires valid X-Owner-Token header.
 * Physically STRIPS `body` until server UTC time >= unlock_at.
 */
app.get('/api/vaults/:slug/letters', async (req, res) => {
  try {
    const slug = String(req.params.slug || '').toLowerCase();
    if (!/^[a-z0-9-]{3,40}$/.test(slug)) {
      return res.status(400).json({ error: 'Invalid vault link.' });
    }
    const providedToken = req.header('X-Owner-Token');

    if (!providedToken) {
      return res.status(401).json({ error: 'Missing owner authorization token.' });
    }

    const vault = await store.getVaultBySlug(
      slug,
      'id, slug, vault_name, owner_name, owner_token_hash, unlock_at'
    );
    if (!vault) {
      return res.status(404).json({ error: 'Vault not found.' });
    }

    if (!verifyToken(providedToken, vault.owner_token_hash)) {
      return res.status(403).json({ error: 'Access denied. You do not own this vault.' });
    }

    const nowUtc = Date.now();
    const unlockUtc = new Date(vault.unlock_at).getTime();
    const isUnlocked = nowUtc >= unlockUtc;

    // NEVER select `body` before unlock time!
    const letters = await store.listLetters(vault.id, isUnlocked);

    return res.json({
      vault: {
        slug: vault.slug,
        vaultName: vault.vault_name || vault.owner_name,
        ownerName: vault.owner_name,
        unlockAt: vault.unlock_at,
        isUnlocked,
        serverTime: new Date(nowUtc).toISOString()
      },
      letters
    });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Could not load letters.' });
  }
});

/**
 * PATCH /api/vaults/:slug/letters/:letterId/open
 * Marks a letter as opened (requires owner token + unlocked vault).
 */
app.patch('/api/vaults/:slug/letters/:letterId/open', async (req, res) => {
  try {
    const slug = String(req.params.slug || '').toLowerCase();
    const letterId = String(req.params.letterId || '');
    if (!/^[a-z0-9-]{3,40}$/.test(slug)) {
      return res.status(400).json({ error: 'Invalid vault link.' });
    }
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(letterId)) {
      return res.status(400).json({ error: 'Invalid letter identifier.' });
    }
    const providedToken = req.header('X-Owner-Token');

    if (!providedToken) {
      return res.status(401).json({ error: 'Missing owner authorization token.' });
    }

    const vault = await store.getVaultBySlug(slug, 'id, owner_token_hash, unlock_at');
    if (!vault) {
      return res.status(404).json({ error: 'Vault not found.' });
    }

    if (!verifyToken(providedToken, vault.owner_token_hash)) {
      return res.status(403).json({ error: 'Access denied.' });
    }

    if (Date.now() < new Date(vault.unlock_at).getTime()) {
      return res.status(403).json({ error: 'This vault is still time-locked until midnight.' });
    }

    await store.markLetterOpened(vault.id, letterId);
    return res.json({ opened: true });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Could not update letter state.' });
  }
});

/**
 * POST /api/letters
 * Saves a personalised letter and returns a clean, unguessable shareable URL.
 */
app.post('/api/letters', createPersonalLetterLimiter, async (req, res) => {
  try {
    const parsed = createPersonalLetterSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid letter details.', details: parsed.error.flatten() });
    }

    const slug = generatePersonalSlug(parsed.data.recipientName);
    const accessTokenHash = hashToken(slug);

    const saved = await store.createPersonalLetter({
      slug,
      recipientName: parsed.data.recipientName,
      senderName: parsed.data.senderName,
      accessTokenHash,
      body: parsed.data.body
    });

    const shareUrl = `${getPublicBaseUrl(req)}/letter/${saved.slug}`;

    return res.status(201).json({
      letter: {
        slug: saved.slug,
        recipientName: saved.recipient_name,
        senderName: saved.sender_name,
        createdAt: saved.created_at
      },
      shareUrl
    });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Failed to save personalised letter.' });
  }
});

/**
 * GET /api/letters/:slug
 * Loads a single personalised letter by its unguessable slug (or legacy slug + X-Letter-Token).
 */
app.get('/api/letters/:slug', async (req, res) => {
  try {
    const slug = String(req.params.slug || '').toLowerCase();
    if (!/^[a-z0-9-]{3,40}$/.test(slug)) {
      return res.status(400).json({ error: 'Invalid letter link.' });
    }

    const providedToken = req.header('X-Letter-Token');
    const isSelfAuthenticatingSlug = /^[a-z0-9-]+-[a-f0-9]{24}$/.test(slug);
    if (!providedToken && !isSelfAuthenticatingSlug) {
      return res.status(401).json({ error: 'Missing letter access token.' });
    }

    const letter = await store.getPersonalLetterBySlug(slug);
    if (!letter) {
      return res.status(404).json({ error: 'Letter not found.' });
    }

    const secretToVerify = providedToken || slug;
    if (!verifyToken(secretToVerify, letter.access_token_hash)) {
      return res.status(403).json({ error: 'Access denied. Invalid letter link.' });
    }

    return res.json({
      letter: {
        slug: letter.slug,
        recipientName: letter.recipient_name,
        senderName: letter.sender_name,
        body: letter.body,
        createdAt: letter.created_at
      }
    });
  } catch (err) {
    console.error('[DB ERROR]', err.message);
    return res.status(500).json({ error: 'Could not load letter.' });
  }
});

const ADMIN_COOKIE_NAME = 'mp_admin_session';

function getAdminCookieOptions(req) {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: req.secure,
    path: '/',
    maxAge: ADMIN_SESSION_TTL_MS
  };
}

function getAuthenticatedAdminSession(req) {
  const adminKey = getConfiguredAdminKey();
  if (!adminKey) return { configured: false, session: null, adminKey: null };
  const token = parseCookie(req.headers.cookie, ADMIN_COOKIE_NAME);
  const session = verifyAdminSessionToken(token, adminKey);
  return { configured: true, session, adminKey };
}

/**
 * GET /api/admin/session
 * Checks whether ADMIN_KEY is configured and whether the caller holds a valid session cookie.
 */
app.get('/api/admin/session', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const { configured, session } = getAuthenticatedAdminSession(req);
  if (!configured) {
    return res.status(503).json({
      configured: false,
      authenticated: false,
      error: 'Admin password (ADMIN_KEY) is not configured in .env.'
    });
  }
  return res.json({
    configured: true,
    authenticated: Boolean(session)
  });
});

/**
 * POST /api/admin/login
 * Validates admin password against ADMIN_KEY and issues an HttpOnly signed session cookie.
 */
app.post('/api/admin/login', adminLoginLimiter, (req, res) => {
  res.set('Cache-Control', 'no-store');
  const adminKey = getConfiguredAdminKey();
  if (!adminKey) {
    return res.status(503).json({
      configured: false,
      error: 'Admin password (ADMIN_KEY) is not configured in .env.'
    });
  }

  const parsed = adminLoginSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Enter your admin password.' });
  }

  if (!verifySecret(parsed.data.password, adminKey)) {
    return res.status(403).json({ error: 'Invalid admin password.' });
  }

  const sessionToken = createAdminSessionToken(adminKey);
  res.cookie(ADMIN_COOKIE_NAME, sessionToken, getAdminCookieOptions(req));
  return res.json({ configured: true, authenticated: true });
});

/**
 * POST /api/admin/logout
 * Revokes the current admin session and clears the session cookie.
 */
app.post('/api/admin/logout', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const adminKey = getConfiguredAdminKey();
  const token = parseCookie(req.headers.cookie, ADMIN_COOKIE_NAME);
  if (adminKey && token) {
    revokeAdminSessionToken(token, adminKey);
  }
  res.clearCookie(ADMIN_COOKIE_NAME, {
    httpOnly: true,
    sameSite: 'lax',
    secure: req.secure,
    path: '/'
  });
  return res.json({ authenticated: false });
});

/**
 * GET /api/admin/stats
 * Protected visitor counter — requires valid HttpOnly admin session cookie.
 */
app.get('/api/admin/stats', async (req, res) => {
  res.set('Cache-Control', 'no-store');
  try {
    const { configured, session } = getAuthenticatedAdminSession(req);
    if (!configured) {
      return res.status(503).json({
        configured: false,
        error: 'Admin password (ADMIN_KEY) is not configured in .env.'
      });
    }

    if (!session) {
      return res.status(401).json({
        configured: true,
        authenticated: false,
        error: 'Authentication required.'
      });
    }

    const stats = await store.getVisitorStats();
    return res.json({
      totalVisitors: stats.totalVisitors,
      uniqueVisitors: stats.uniqueVisitors,
      storage: store.mode
    });
  } catch (err) {
    console.error('[ADMIN STATS ERROR]', err.message);
    return res.status(500).json({ error: 'Could not load visitor stats.' });
  }
});

app.listen(PORT, () => {
  console.log(`Midnight Post server running securely on http://localhost:${PORT} (storage: ${store.mode})`);
});
