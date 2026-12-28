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
    fs.writeFileSync(DATA_FILE, JSON.stringify({ vaults: [], letters: [] }, null, 2), 'utf8');
  }
}

function readLocalStore() {
  ensureLocalStore();
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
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

      async createVault({ slug, ownerName, ownerTokenHash, unlockAt }) {
        const { data, error } = await supabase
          .from('vaults')
          .insert({
            slug,
            owner_name: ownerName,
            owner_token_hash: ownerTokenHash,
            unlock_at: unlockAt
          })
          .select('id, slug, owner_name, unlock_at, created_at')
          .single();
        if (error) throw error;
        return data;
      },

      async getVaultBySlug(slug, fields = 'id, slug, owner_name, owner_token_hash, unlock_at') {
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
      }
    };
  }

  console.warn('[INFO] Supabase not configured — using local JSON store at data/store.json for development.');

  return {
    mode: 'local',

    async createVault({ slug, ownerName, ownerTokenHash, unlockAt }) {
      const db = readLocalStore();
      const vault = {
        id: crypto.randomUUID(),
        slug,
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
    }
  };
}

module.exports = { createStore };
