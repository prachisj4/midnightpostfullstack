# Midnight Post — Secure Full-Stack New Year Letter Vault

A production-ready, security-hardened full-stack scaffold for **Midnight Post** where:
1. A creator creates a private New Year letter vault (`slug` + `owner_token`).
2. Friends write and seal vintage typewriter letters via a public share link **without logging in** (frictionless for virality).
3. All letter bodies remain **locked on the server** until `unlock_at` (UTC server clock).
4. **No one can access another person's vault or letters**, and no user can peek early by changing their device clock or inspecting network traffic.

## Security Architecture Highlights
- **Strict Tenant Isolation:** Every vault has a cryptographically random 256-bit `owner_token`. Only a SHA-256 hash (`owner_token_hash`) is stored in the database and compared in constant time via `crypto.timingSafeEqual`.
- **Server-Enforced Time-Lock:** Before `unlock_at`, the backend physically strips the `body` column from API responses and database RPC queries. The text never leaves the server early.
- **Database Row Level Security (RLS):** `supabase/schema.sql` denies all direct public `SELECT` access to `letters.body`.
- **Anti-XSS & Header Hardening:** Express uses `helmet` with strict Content Security Policy (CSP). Frontend renders all user-supplied text via `textContent` (never unsafe `innerHTML`).
- **Anti-Spam / Bot Protection:** Rate limiting per IP + Cloudflare Turnstile verification on `POST /api/vaults/:slug/letters`.
- **Input Validation:** Strict `zod` schemas enforce payload types, envelope/seal allowlists, and character limits.
- **Secrets Protection:** The `SUPABASE_SERVICE_ROLE_KEY` lives strictly on the backend (`.env`). It is never shipped to the browser.

## Project Structure
```
midnight_post_fullstack/
├── README.md
├── .env.example
├── .gitignore
├── package.json
├── package-lock.json
├── supabase/
│   └── schema.sql
├── server/
│   ├── index.js
│   ├── security.js
│   └── store.js
└── public/
    └── index.html
```

## Quick Start
1. Clone the repository (recommended) and enter the project folder containing `package.json`:
   ```bash
   git clone https://github.com/prachisj4/midnightpostfullstack.git
   cd midnightpostfullstack
   ```
   *(If you downloaded the GitHub ZIP and used Windows "Extract All", open the inner `midnightpostfullstack-main` folder where `package.json` lives.)*
2. Install dependencies:
   ```bash
   npm install
   ```
3. *(Optional for production/Supabase)* Create a Supabase project, run `supabase/schema.sql` in the SQL Editor, then copy `.env.example` to `.env` and fill in your credentials. Without `.env`, the app runs in local JSON development mode (`data/store.json`).
4. Start the server:
   ```bash
   npm start
   ```
5. Open `http://localhost:3000`.
