require('dotenv').config();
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
  generateSlug,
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
    allowedHeaders: ['Content-Type', 'X-Owner-Token']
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

// 5. Validation Schemas
const createVaultSchema = z.object({
  ownerName: z.string().trim().min(1).max(60),
  unlockAt: z.string().datetime()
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

// 6. Serve Static Frontend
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
 * Creates a new vault and returns the private ownerToken ONCE.
 */
app.post('/api/vaults', createVaultLimiter, async (req, res) => {
  try {
    const parsed = createVaultSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid vault details.', details: parsed.error.flatten() });
    }

    const slug = generateSlug(parsed.data.ownerName);
    const ownerToken = generateOwnerToken();
    const ownerTokenHash = hashToken(ownerToken);

    const data = await store.createVault({
      slug,
      ownerName: parsed.data.ownerName,
      ownerTokenHash,
      unlockAt: parsed.data.unlockAt
    });

    return res.status(201).json({
      vault: {
        slug: data.slug,
        ownerName: data.owner_name,
        unlockAt: data.unlock_at
      },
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

    const data = await store.getVaultBySlug(slug, 'slug, owner_name, unlock_at');
    if (!data) {
      return res.status(404).json({ error: 'Vault not found.' });
    }

    return res.json({
      slug: data.slug,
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
    const providedToken = req.header('X-Owner-Token');

    if (!providedToken) {
      return res.status(401).json({ error: 'Missing owner authorization token.' });
    }

    const vault = await store.getVaultBySlug(
      slug,
      'id, slug, owner_name, owner_token_hash, unlock_at'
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

app.listen(PORT, () => {
  console.log(`Midnight Post server running securely on http://localhost:${PORT} (storage: ${store.mode})`);
});
