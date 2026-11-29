// One schema, two adapters: SQLite (local/tests, node:sqlite) and Neon PostgreSQL (Vercel, over HTTP).
export const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS companies(id TEXT PRIMARY KEY, name TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, created TEXT NOT NULL)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS ux_companies_name ON companies(lower(name))`,
  `CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN('candidate','hr','admin')), name TEXT NOT NULL,
    email TEXT NOT NULL UNIQUE, pw TEXT NOT NULL, company_id TEXT REFERENCES companies(id), approved INTEGER NOT NULL DEFAULT 1,
    fails INTEGER NOT NULL DEFAULT 0, lock_until BIGINT NOT NULL DEFAULT 0, totp_enc TEXT, totp_ok INTEGER NOT NULL DEFAULT 0,
    totp_step BIGINT NOT NULL DEFAULT 0, created TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS sessions(sid_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf TEXT NOT NULL, expires BIGINT NOT NULL, created BIGINT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS ix_sessions_user ON sessions(user_id)`,
  `CREATE TABLE IF NOT EXISTS offers(id TEXT PRIMARY KEY, candidate_id TEXT NOT NULL REFERENCES users(id), company TEXT NOT NULL,
    role TEXT NOT NULL, salary DOUBLE PRECISION NOT NULL, hr_email TEXT NOT NULL, offer_date TEXT NOT NULL, hash TEXT NOT NULL,
    text TEXT NOT NULL DEFAULT '', file_b64 TEXT, mime TEXT, scan TEXT NOT NULL, flags TEXT NOT NULL, score INTEGER NOT NULL,
    status TEXT NOT NULL, hr_decision TEXT, created TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS ix_offers_hash ON offers(hash)`,
  `CREATE INDEX IF NOT EXISTS ix_offers_company ON offers(lower(company))`,
  `CREATE INDEX IF NOT EXISTS ix_offers_candidate ON offers(candidate_id)`,
  `CREATE TABLE IF NOT EXISTS notes(id TEXT PRIMARY KEY, kind TEXT NOT NULL, ref TEXT NOT NULL, actor TEXT NOT NULL, note TEXT NOT NULL, created TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS ix_notes_ref ON notes(kind, ref)`,
  `CREATE TABLE IF NOT EXISTS reports(id TEXT PRIMARY KEY, by_id TEXT NOT NULL REFERENCES users(id), company TEXT NOT NULL,
    vid TEXT, text TEXT NOT NULL, status TEXT NOT NULL, created TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS blacklist(id TEXT PRIMARY KEY, company TEXT NOT NULL, reason TEXT NOT NULL, report_id TEXT, created TEXT NOT NULL)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS ux_blacklist_company ON blacklist(lower(company))`,
  `CREATE TABLE IF NOT EXISTS audit(seq BIGINT PRIMARY KEY, t TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS passkeys(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, cred_id TEXT NOT NULL UNIQUE,
    pub TEXT NOT NULL, alg INTEGER NOT NULL, counter BIGINT NOT NULL DEFAULT 0, label TEXT NOT NULL, created TEXT NOT NULL)`,
  `CREATE INDEX IF NOT EXISTS ix_passkeys_user ON passkeys(user_id)`,
  `CREATE TABLE IF NOT EXISTS challenges(id TEXT PRIMARY KEY, kind TEXT NOT NULL, user_id TEXT, challenge TEXT NOT NULL, expires BIGINT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS rl(k TEXT PRIMARY KEY, c INTEGER NOT NULL, reset BIGINT NOT NULL)`,
];

export async function sqliteAdapter(file) {
  const { DatabaseSync } = await import('node:sqlite');
  const fs = await import('node:fs'), path = await import('node:path');
  if (file !== ':memory:') fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;');
  return {
    kind: 'sqlite',
    async q(sql, params = []) {
      const st = db.prepare(sql.replace(/\$(\d+)/g, '?$1'));
      if (/^\s*(SELECT|WITH)\b|\bRETURNING\b/i.test(sql)) return st.all(...params);
      st.run(...params); return [];
    },
    async init() { for (const s of SCHEMA) db.exec(s); },
    async close() { db.close(); },
  };
}

export async function neonAdapter(url) {
  const { neon } = await import('@neondatabase/serverless');
  const sql = neon(url);
  return { kind: 'postgres', q: (text, params = []) => sql.query(text, params), async init() { for (const s of SCHEMA) await sql.query(s); }, async close() {} };
}

export const openDb = (file, url) => (url ? neonAdapter(url) : sqliteAdapter(file));
