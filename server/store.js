const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const hasRealSupabaseConfig =
  Boolean(SUPABASE_URL && SUPABASE_KEY) &&
  !SUPABASE_URL.includes('YOUR_PROJECT') &&
  SUPABASE_KEY !== 'your_service_role_key_here' &&
  SUPABASE_KEY !== 'missing';

const DATA_DIR = path.join(__dirname, '..', 'data');
const DATA_FILE = path.join(DATA_DIR, 'store.json');

function ensureLocalStore() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(
      DATA_FILE,
      JSON.stringify({ vaults: [], letters: [], personalLetters: [], stats: { totalVisits: 0, uniqueVisitorHashes: [] } }, null, 2),
      'utf8'
    );
  }
}

function readLocalStore() {
  ensureLocalStore();
  const db = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
  if (!Array.isArray(db.vaults)) db.vaults = [];
  if (!Array.isArray(db.letters)) db.letters = [];
  if (!Array.isArray(db.personalLetters)) db.personalLetters = [];
  if (!db.stats || typeof db.stats !== 'object') {
    db.stats = { totalVisits: 0, uniqueVisitorHashes: [] };
  }
  if (typeof db.stats.totalVisits !== 'number') db.stats.totalVisits = 0;
  if (!Array.isArray(db.stats.uniqueVisitorHashes)) db.stats.uniqueVisitorHashes = [];
  return db;
}

function writeLocalStore(db) {
  ensureLocalStore();
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2), 'utf8');
}

function createStore() {
  if (hasRealSupabaseConfig) {
    const supabase = createClient(SUPABASE_URL, SUPABASE_KEY, {
      auth: { persistSession: false, autoRefreshToken: false }
    });

    return {
      mode: 'supabase',

      async createVault({ slug, vaultName, ownerName, ownerTokenHash, unlockAt }) {
        const { data, error } = await supabase
          .from('vaults')
          .insert({
            slug,
            vault_name: vaultName || ownerName,
            owner_name: ownerName,
            owner_token_hash: ownerTokenHash,
            unlock_at: unlockAt
          })
          .select('id, slug, vault_name, owner_name, unlock_at, created_at')
          .single();
        if (error) throw error;
        return data;
      },

      async getVaultBySlug(slug, fields = 'id, slug, vault_name, owner_name, owner_token_hash, unlock_at') {
        const { data, error } = await supabase
          .from('vaults')
          .select(fields)
          .eq('slug', slug)
          .single();
        if (error || !data) return null;
        return data;
      },

      async createLetter({ vaultId, senderName, envelopeStyle, sealStyle, inkColor, teaser, body }) {
        const { data, error } = await supabase
          .from('letters')
          .insert({
            vault_id: vaultId,
            sender_name: senderName,
            envelope_style: envelopeStyle,
            seal_style: sealStyle,
            ink_color: inkColor,
            teaser: teaser || null,
            body
          })
          .select('id, envelope_style, seal_style, created_at')
          .single();
        if (error) throw error;
        return data;
      },

      async listLetters(vaultId, includeBody) {
        const columns = includeBody
          ? 'id, sender_name, envelope_style, seal_style, ink_color, teaser, body, is_opened, opened_at, created_at'
          : 'id, sender_name, envelope_style, seal_style, ink_color, teaser, is_opened, created_at';
        const { data, error } = await supabase
          .from('letters')
          .select(columns)
          .eq('vault_id', vaultId)
          .order('created_at', { ascending: false });
        if (error) throw error;
        return data;
      },

      async markLetterOpened(vaultId, letterId) {
        const { error } = await supabase
          .from('letters')
          .update({ is_opened: true, opened_at: new Date().toISOString() })
          .eq('id', letterId)
          .eq('vault_id', vaultId);
        if (error) throw error;
        return true;
      },

      async createPersonalLetter({ slug, recipientName, senderName, accessTokenHash, body }) {
        const { data, error } = await supabase
          .from('personal_letters')
          .insert({
            slug,
            recipient_name: recipientName,
            sender_name: senderName,
            access_token_hash: accessTokenHash,
            body
          })
          .select('id, slug, recipient_name, sender_name, created_at')
          .single();
        if (error) throw error;
        return data;
      },

      async getPersonalLetterBySlug(slug) {
        const { data, error } = await supabase
          .from('personal_letters')
          .select('id, slug, recipient_name, sender_name, access_token_hash, body, created_at')
          .eq('slug', slug)
          .single();
        if (error || !data) return null;
        return data;
      },

      async recordVisit(visitorHash) {
        if (visitorHash) {
          const { error: vErr } = await supabase
            .from('site_visitors')
            .upsert({ visitor_hash: visitorHash }, { onConflict: 'visitor_hash', ignoreDuplicates: true });
          if (vErr) throw vErr;
        }
        const { data: existing, error: selErr } = await supabase
          .from('site_stats')
          .select('total_visits')
          .eq('id', 'global')
          .maybeSingle();
        if (selErr) throw selErr;
        const nextTotal = (existing ? Number(existing.total_visits) : 0) + 1;
        const { error: upErr } = await supabase
          .from('site_stats')
          .upsert({ id: 'global', total_visits: nextTotal, updated_at: new Date().toISOString() });
        if (upErr) throw upErr;
      },

      async getVisitorStats() {
        const [statRes, countRes] = await Promise.all([
          supabase.from('site_stats').select('total_visits').eq('id', 'global').maybeSingle(),
          supabase.from('site_visitors').select('*', { count: 'exact', head: true })
        ]);
        if (statRes.error) throw statRes.error;
        if (countRes.error) throw countRes.error;
        return {
          totalVisitors: statRes.data ? Number(statRes.data.total_visits) : 0,
          uniqueVisitors: typeof countRes.count === 'number' ? countRes.count : 0
        };
      }
    };
  }

  console.warn('[INFO] Supabase not configured — using local JSON store at data/store.json for development.');

  return {
    mode: 'local',

    async createVault({ slug, vaultName, ownerName, ownerTokenHash, unlockAt }) {
      const db = readLocalStore();
      const vault = {
        id: crypto.randomUUID(),
        slug,
        vault_name: vaultName || ownerName,
        owner_name: ownerName,
        owner_token_hash: ownerTokenHash,
        unlock_at: unlockAt,
        created_at: new Date().toISOString()
      };
      db.vaults.push(vault);
      writeLocalStore(db);
      return {
        id: vault.id,
        slug: vault.slug,
        vault_name: vault.vault_name,
        owner_name: vault.owner_name,
        unlock_at: vault.unlock_at,
        created_at: vault.created_at
      };
    },

    async getVaultBySlug(slug) {
      const db = readLocalStore();
      return db.vaults.find((v) => v.slug === slug) || null;
    },

    async createLetter({ vaultId, senderName, envelopeStyle, sealStyle, inkColor, teaser, body }) {
      const db = readLocalStore();
      const letter = {
        id: crypto.randomUUID(),
        vault_id: vaultId,
        sender_name: senderName,
        envelope_style: envelopeStyle,
        seal_style: sealStyle,
        ink_color: inkColor,
        teaser: teaser || null,
        body,
        is_opened: false,
        opened_at: null,
        created_at: new Date().toISOString()
      };
      db.letters.push(letter);
      writeLocalStore(db);
      return {
        id: letter.id,
        envelope_style: letter.envelope_style,
        seal_style: letter.seal_style,
        created_at: letter.created_at
      };
    },

    async listLetters(vaultId, includeBody) {
      const db = readLocalStore();
      return db.letters
        .filter((l) => l.vault_id === vaultId)
        .sort((a, b) => new Date(b.created_at) - new Date(a.created_at))
        .map((l) => {
          const base = {
            id: l.id,
            sender_name: l.sender_name,
            envelope_style: l.envelope_style,
            seal_style: l.seal_style,
            ink_color: l.ink_color,
            teaser: l.teaser,
            is_opened: l.is_opened,
            created_at: l.created_at
          };
          if (includeBody) {
            base.body = l.body;
            base.opened_at = l.opened_at;
          }
          return base;
        });
    },

    async markLetterOpened(vaultId, letterId) {
      const db = readLocalStore();
      const letter = db.letters.find((l) => l.id === letterId && l.vault_id === vaultId);
      if (!letter) return false;
      letter.is_opened = true;
      letter.opened_at = new Date().toISOString();
      writeLocalStore(db);
      return true;
    },

    async createPersonalLetter({ slug, recipientName, senderName, accessTokenHash, body }) {
      const db = readLocalStore();
      const letter = {
        id: crypto.randomUUID(),
        slug,
        recipient_name: recipientName,
        sender_name: senderName,
        access_token_hash: accessTokenHash,
        body,
        created_at: new Date().toISOString()
      };
      db.personalLetters.push(letter);
      writeLocalStore(db);
      return {
        id: letter.id,
        slug: letter.slug,
        recipient_name: letter.recipient_name,
        sender_name: letter.sender_name,
        created_at: letter.created_at
      };
    },

    async getPersonalLetterBySlug(slug) {
      const db = readLocalStore();
      return db.personalLetters.find((l) => l.slug === slug) || null;
    },

    async recordVisit(visitorHash) {
      const db = readLocalStore();
      db.stats.totalVisits += 1;
      if (visitorHash && !db.stats.uniqueVisitorHashes.includes(visitorHash)) {
        db.stats.uniqueVisitorHashes.push(visitorHash);
      }
      writeLocalStore(db);
    },

    async getVisitorStats() {
      const db = readLocalStore();
      return {
        totalVisitors: db.stats.totalVisits,
        uniqueVisitors: db.stats.uniqueVisitorHashes.length
      };
    }
  };
}

module.exports = { createStore };
