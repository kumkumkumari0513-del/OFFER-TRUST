import http from 'node:http';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { openDb } from './db.js';
import * as S from './security.js';
import { analyse, score, category } from './rules.js';
import * as W from './webauthn.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const E = (s, m) => new HttpError(s, m);
const now = () => new Date().toISOString();
const MIME = { '.png': 'image/png', '.jpg': 'image/jpeg', '.svg': 'image/svg+xml' };

export function createApp(opts = {}) {
  const env = process.env;
  const cfg = {
    prod: (opts.prod ?? env.NODE_ENV === 'production'),
    secret: opts.secret ?? env.APP_SECRET ?? '',
    dbPath: opts.dbPath ?? env.DB_PATH ?? path.resolve('data/offertrust.db'),
    dbUrl: opts.dbUrl ?? env.DATABASE_URL ?? '',
    frontendDir: opts.frontendDir ?? env.FRONTEND_DIR ?? path.resolve(HERE, '../..'),
    require2fa: opts.require2fa ?? env.REQUIRE_ADMIN_2FA === 'true',
    trustProxy: opts.trustProxy ?? (env.TRUST_PROXY === '1' || !!env.VERCEL),
    clamHost: opts.clamHost ?? env.CLAMD_HOST, clamPort: opts.clamPort ?? env.CLAMD_PORT ?? 3310,
    rpOrigin: (opts.rpOrigin ?? env.WEBAUTHN_ORIGIN ?? (env.VERCEL_PROJECT_PRODUCTION_URL ? 'https://' + env.VERCEL_PROJECT_PRODUCTION_URL : 'http://localhost:3000')).replace(/\/$/, ''),
    limits: { api: 300, login: 10, upload: 20, ...(opts.limits || {}) },
  };
  if (cfg.prod && cfg.secret.length < 32) throw new Error('APP_SECRET must be set to at least 32 characters in production.');
  if (!cfg.secret) cfg.secret = 'dev-only-secret-do-not-use-in-production!!';
  const key = S.keyFrom(cfg.secret);
  const rpId = new URL(cfg.rpOrigin).hostname;
  let db; const N = Number;
  const q = (sql, ...p) => db.q(sql, p);
  const one = async (sql, ...p) => (await db.q(sql, p))[0];
  const run = (sql, ...p) => db.q(sql, p);
  async function hit(key, max, ms) {
    const t = Date.now();
    const r = await one('INSERT INTO rl(k,c,reset) VALUES($1,1,$2) ON CONFLICT(k) DO UPDATE SET c=CASE WHEN rl.reset<$3 THEN 1 ELSE rl.c+1 END, reset=CASE WHEN rl.reset<$3 THEN $2 ELSE rl.reset END RETURNING c', key, t + ms, t);
    if (Math.random() < 0.01) await run('DELETE FROM rl WHERE reset<$1', t);
    return N(r.c) <= max;
  }

  // ---------- audit (hash-linked; PK on seq stops forks, retries on conflict) ----------
  async function audit(actor, action) {
    for (let i = 0; i < 5; i++) {
      const last = await one('SELECT seq,hash FROM audit ORDER BY seq DESC LIMIT 1'), prev = last ? last.hash : 'GENESIS', t = now();
      try { await run('INSERT INTO audit(seq,t,actor,action,prev,hash) VALUES($1,$2,$3,$4,$5,$6)', last ? N(last.seq) + 1 : 1, t, actor, action, prev, S.sha(prev + t + actor + action)); return; }
      catch (x) { if (i === 4) throw x; }
    }
  }
  async function verifyAudit() {
    let prev = 'GENESIS';
    for (const r of await q('SELECT * FROM audit ORDER BY seq')) {
      if (r.prev !== prev || r.hash !== S.sha(prev + r.t + r.actor + r.action)) return { ok: false, brokenAt: N(r.seq) };
      prev = r.hash;
    }
    return { ok: true, brokenAt: null };
  }

  // ---------- init: schema + admin seed (never public) ----------
  const adminEmail = (opts.adminEmail ?? env.ADMIN_EMAIL ?? '').toLowerCase(), adminPw = opts.adminPassword ?? env.ADMIN_PASSWORD ?? '';
  const ready = (async () => {
    db = await openDb(cfg.dbPath, cfg.dbUrl); await db.init();
    if (adminEmail && adminPw && !(await one("SELECT 1 AS x FROM users WHERE role='admin'"))) {
      const err = S.passwordError(adminPw, adminEmail);
      if (err) throw new Error('ADMIN_PASSWORD rejected: ' + err);
      await run('INSERT INTO users(id,role,name,email,pw,created) VALUES($1,$2,$3,$4,$5,$6)', S.rand(8), 'admin', 'Platform Admin', adminEmail, S.hashPassword(adminPw), now());
      await audit('system', 'admin provisioned');
    }
  })();
  ready.catch((x) => console.error('Init failed:', x.message));

  // ---------- helpers ----------
  const str = (v, min, max, name) => { if (typeof v !== 'string' || v.trim().length < min || v.length > max) throw E(400, `${name} must be ${min}-${max} characters.`); return v.trim(); };
  const emailOf = (v) => { const x = str(v, 5, 160, 'Email').toLowerCase(); if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(x)) throw E(400, 'Email is invalid.'); return x; };
  const isVerified = async (name) => !!(await one('SELECT 1 AS x FROM companies WHERE lower(name)=lower($1) AND verified=1', name));
  const publicUser = (u) => ({ id: u.id, role: u.role, name: u.name, email: u.email, companyId: u.company_id, approved: !!N(u.approved), twoFactor: !!N(u.totp_ok) });
  const notesOf = (kind, ref) => q('SELECT actor,note,created FROM notes WHERE kind=$1 AND ref=$2 ORDER BY created', kind, ref);
  const addNote = (kind, ref, actor, note) => run('INSERT INTO notes(id,kind,ref,actor,note,created) VALUES($1,$2,$3,$4,$5,$6)', S.rand(8), kind, ref, actor, note, now());
  const offerView = async (o, withText) => ({ id: o.id, company: o.company, role: o.role, salary: N(o.salary), hrEmail: o.hr_email, offerDate: o.offer_date, status: o.status,
    riskScore: N(o.score), riskCategory: category(N(o.score)), indicators: JSON.parse(o.flags), hrDecision: o.hr_decision, scan: o.scan, fileSha256: o.hash,
    hasDocument: !!o.file_b64, created: o.created, notes: await notesOf('offer', o.id), ...(withText ? { text: o.text } : {}) });
  const getOffer = (id) => one('SELECT * FROM offers WHERE id=$1', id);
  const clientIp = (req) => (cfg.trustProxy ? String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() : '') || req.socket.remoteAddress || 'unknown';

  async function newSession(res, userId) {
    const sid = S.rand(32), csrf = S.rand(16), t = Date.now();
    await run('INSERT INTO sessions(sid_hash,user_id,csrf,expires,created) VALUES($1,$2,$3,$4,$5)', S.sha(sid), userId, csrf, t + 7 * 864e5, t);
    const all = await q('SELECT sid_hash FROM sessions WHERE user_id=$1 ORDER BY created DESC', userId);
    for (const old of all.slice(5)) await run('DELETE FROM sessions WHERE sid_hash=$1', old.sid_hash);
    res.setHeader('Set-Cookie', `ot_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${cfg.prod ? '; Secure' : ''}`);
    return csrf;
  }
  async function getSession(req) {
    const m = /(?:^|;\s*)ot_sid=([a-f0-9]{64})/.exec(req.headers.cookie || '');
    return m ? (await one('SELECT * FROM sessions WHERE sid_hash=$1 AND expires>$2', S.sha(m[1]), Date.now())) || null : null;
  }

  // ---------- document handling ----------
  function detectType(buf, declared) {
    const h = buf.subarray(0, 8).toString('hex');
    if (buf.subarray(0, 4).toString('latin1') === '%PDF') {
      if (/\/(JavaScript|JS|EmbeddedFile|Launch|OpenAction)\b/.test(buf.toString('latin1'))) throw E(422, 'PDF contains active content (JavaScript, embedded files or launch actions) and was rejected.');
      return 'application/pdf';
    }
    if (h.startsWith('89504e47')) return 'image/png';
    if (h.startsWith('ffd8ff')) return 'image/jpeg';
    if (declared === 'text/plain' && !buf.includes(0)) { try { new TextDecoder('utf-8', { fatal: true }).decode(buf); return 'text/plain'; } catch { /* fallthrough */ } }
    throw E(422, 'Only PDF, JPG, PNG or TXT files with a valid signature are accepted.');
  }
  function clamScan(buf) {
    return new Promise((resolve) => {
      if (!cfg.clamHost) return resolve('not_scanned');
      const s = net.connect(+cfg.clamPort, cfg.clamHost); let out = '';
      const done = (v) => { clearTimeout(t); s.destroy(); resolve(v); };
      const t = setTimeout(() => done('scan_error'), 10000);
      s.on('error', () => done('scan_error')); s.on('data', (d) => (out += d));
      s.on('close', () => done(/FOUND/.test(out) ? 'infected' : /OK/.test(out) ? 'clean' : 'scan_error'));
      s.write('zINSTREAM\0');
      for (let i = 0; i < buf.length; i += 65536) { const c = buf.subarray(i, i + 65536), l = Buffer.alloc(4); l.writeUInt32BE(c.length); s.write(l); s.write(c); }
      s.write(Buffer.alloc(4));
    });
  }

  // ---------- routes ----------
  const routes = [];
  const R = (m, p, o, fn) => { if (typeof o === 'function') { fn = o; o = {}; } routes.push({ m, re: new RegExp('^' + p.replace(/:(\w+)/g, '(?<$1>[^/]+)') + '$'), o, fn }); };
  const ANY = ['candidate', 'hr', 'admin'];

  R('GET', '/api/health', () => ({ status: 'ok', time: now(), db: db.kind }));

  R('POST', '/api/auth/register', { noCsrf: true }, async ({ body, ip }) => {
    if (!(await hit('reg:' + ip, 10, 36e5))) throw E(429, 'Too many registrations. Try later.');
    const role = body.role, email = emailOf(body.email), name = str(body.name, 2, 80, 'Name');
    if (!['candidate', 'hr'].includes(role)) throw E(400, 'Role must be candidate or hr.');
    const pe = S.passwordError(body.password, email); if (pe) throw E(400, pe);
    if (await one('SELECT 1 AS x FROM users WHERE email=$1', email)) throw E(400, 'Could not register with these details.');
    let companyId = null;
    if (role === 'hr') {
      const cn = str(body.company, 2, 120, 'Company');
      companyId = (await one('SELECT id FROM companies WHERE lower(name)=lower($1)', cn))?.id;
      if (!companyId) { companyId = S.rand(6); await run('INSERT INTO companies(id,name,verified,created) VALUES($1,$2,0,$3)', companyId, cn, now()); }
    }
    const id = S.rand(8);
    await run('INSERT INTO users(id,role,name,email,pw,company_id,approved,created) VALUES($1,$2,$3,$4,$5,$6,$7,$8)', id, role, name, email, S.hashPassword(body.password), companyId, role === 'hr' ? 0 : 1, now());
    await audit(email, 'register ' + role);
    return { id, message: role === 'hr' ? 'Registered. An admin must approve your HR account before you can confirm offers.' : 'Registered.' };
  });

  R('POST', '/api/auth/login', { noCsrf: true }, async ({ body, res, ip }) => {
    if (!(await hit('login:' + ip, cfg.limits.login, 15 * 6e4))) throw E(429, 'Too many login attempts. Try again later.');
    const bad = E(401, 'Invalid credentials.'), email = String(body.email || '').trim().toLowerCase();
    const u = await one('SELECT * FROM users WHERE email=$1 AND role=$2', email, String(body.role || ''));
    if (!u) { try { S.verifyPassword(String(body.password || ''), S.DUMMY_HASH); } catch { /* equalise timing */ } throw bad; }
    if (N(u.lock_until) > Date.now()) throw E(423, 'Account locked for 15 minutes after repeated failures.');
    let ok = false; try { ok = S.verifyPassword(String(body.password || ''), u.pw); } catch { /* bad input */ }
    if (!ok) {
      const fails = N(u.fails) + 1;
      await run('UPDATE users SET fails=$1, lock_until=$2 WHERE id=$3', fails >= 5 ? 0 : fails, fails >= 5 ? Date.now() + 15 * 6e4 : 0, u.id);
      await audit(email, 'login failed' + (fails >= 5 ? ' - locked' : '')); throw bad;
    }
    if (N(u.totp_ok)) {
      const step = S.checkTotp(S.open(u.totp_enc, key), body.totp, N(u.totp_step));
      if (!step) throw E(401, 'A valid authenticator code is required.');
      await run('UPDATE users SET totp_step=$1 WHERE id=$2', step, u.id);
    }
    await run('UPDATE users SET fails=0, lock_until=0 WHERE id=$1', u.id);
    const csrfToken = await newSession(res, u.id); await audit(email, 'login ' + u.role);
    return { user: publicUser(u), csrfToken, needs2faEnrolment: u.role === 'admin' && !N(u.totp_ok) };
  });

  R('GET', '/api/auth/me', { roles: ANY }, ({ user, session }) => ({ user: publicUser(user), csrfToken: session.csrf }));
  R('POST', '/api/auth/logout', { roles: ANY }, async ({ user, session, res }) => {
    await run('DELETE FROM sessions WHERE sid_hash=$1', session.sid_hash); await audit(user.email, 'logout');
    res.setHeader('Set-Cookie', 'ot_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'); return null;
  });
  R('POST', '/api/auth/change-password', { roles: ANY }, async ({ user, session, body }) => {
    if (!S.verifyPassword(String(body.current || ''), user.pw)) throw E(401, 'Current password is incorrect.');
    const pe = S.passwordError(body.next, user.email); if (pe) throw E(400, pe);
    await run('UPDATE users SET pw=$1 WHERE id=$2', S.hashPassword(body.next), user.id);
    await run('DELETE FROM sessions WHERE user_id=$1 AND sid_hash<>$2', user.id, session.sid_hash);
    await audit(user.email, 'password changed; other sessions revoked'); return null;
  });
  R('POST', '/api/auth/2fa/enroll', { roles: ['admin'] }, async ({ user }) => {
    if (N(user.totp_ok)) throw E(400, '2FA is already enabled.');
    const secret = S.b32enc(crypto.randomBytes(20));
    await run('UPDATE users SET totp_enc=$1 WHERE id=$2', S.seal(secret, key), user.id);
    return { secret, otpauthUri: `otpauth://totp/OfferTrust:${encodeURIComponent(user.email)}?secret=${secret}&issuer=OfferTrust` };
  });
  R('POST', '/api/auth/2fa/confirm', { roles: ['admin'] }, async ({ user, body }) => {
    if (!user.totp_enc) throw E(400, 'Start enrolment first.');
    const step = S.checkTotp(S.open(user.totp_enc, key), body.code, 0);
    if (!step) throw E(400, 'Code is incorrect.');
    await run('UPDATE users SET totp_ok=1, totp_step=$1 WHERE id=$2', step, user.id); await audit(user.email, '2FA enabled'); return null;
  });

  // ----- passkeys (WebAuthn: fingerprint / face / device screen-lock) -----
  const newChallenge = async (kind, userId) => { const id = S.rand(8), ch = crypto.randomBytes(32).toString('base64url'); await run('INSERT INTO challenges(id,kind,user_id,challenge,expires) VALUES($1,$2,$3,$4,$5)', id, kind, userId, ch, Date.now() + 3e5); return { id, ch }; };
  const takeChallenge = async (id, kind) => { const c = await one('SELECT * FROM challenges WHERE id=$1 AND kind=$2', String(id), kind); await run('DELETE FROM challenges WHERE id=$1', String(id)); if (!c || N(c.expires) < Date.now()) throw E(400, 'Challenge expired. Try again.'); return c; };
  R('POST', '/api/auth/passkey/register/options', { roles: ANY }, async ({ user }) => {
    const { id, ch } = await newChallenge('reg', user.id), have = await q('SELECT cred_id FROM passkeys WHERE user_id=$1', user.id);
    return { challengeId: id, publicKey: { challenge: ch, rp: { id: rpId, name: 'OfferTrust' }, user: { id: W.b64u(user.id), name: user.email, displayName: user.name }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
      authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'required' }, excludeCredentials: have.map((x) => ({ type: 'public-key', id: x.cred_id })), attestation: 'none', timeout: 60000 } };
  });
  R('POST', '/api/auth/passkey/register/verify', { roles: ANY }, async ({ user, body }) => {
    const c = await takeChallenge(body.challengeId, 'reg'); if (c.user_id !== user.id) throw E(403, 'Not allowed.');
    let cred; try { cred = W.verifyRegistration({ body, challenge: c.challenge, origin: cfg.rpOrigin, rpId }); } catch (x) { throw E(400, 'Passkey registration failed: ' + x.message); }
    if (await one('SELECT 1 AS x FROM passkeys WHERE cred_id=$1', cred.credId)) throw E(409, 'This passkey is already registered.');
    await run('INSERT INTO passkeys(id,user_id,cred_id,pub,alg,counter,label,created) VALUES($1,$2,$3,$4,$5,$6,$7,$8)', S.rand(8), user.id, cred.credId, cred.pub, cred.alg, cred.counter, String(body.label || 'This device').slice(0, 60), now());
    await audit(user.email, 'passkey added'); return null;
  });
  R('GET', '/api/auth/passkeys', { roles: ANY }, async ({ user }) => ({ items: await q('SELECT id,label,created FROM passkeys WHERE user_id=$1 ORDER BY created', user.id) }));
  R('DELETE', '/api/auth/passkeys/:id', { roles: ANY }, async ({ user, params }) => { await run('DELETE FROM passkeys WHERE id=$1 AND user_id=$2', params.id, user.id); await audit(user.email, 'passkey removed'); return null; });
  R('POST', '/api/auth/passkey/login/options', { noCsrf: true }, async ({ ip }) => {
    if (!(await hit('pk:' + ip, cfg.limits.login * 3, 15 * 6e4))) throw E(429, 'Too many attempts. Try again later.');
    const { id, ch } = await newChallenge('login', null);
    return { challengeId: id, publicKey: { challenge: ch, rpId, userVerification: 'required', timeout: 60000 } };
  });
  R('POST', '/api/auth/passkey/login/verify', { noCsrf: true }, async ({ body, res, ip }) => {
    if (!(await hit('pk:' + ip, cfg.limits.login * 3, 15 * 6e4))) throw E(429, 'Too many attempts. Try again later.');
    const bad = E(401, 'Passkey sign-in failed.'), c = await takeChallenge(body.challengeId, 'login');
    const k = await one('SELECT * FROM passkeys WHERE cred_id=$1', String(body.id)); if (!k) throw bad;
    const u = await one('SELECT * FROM users WHERE id=$1', k.user_id); if (!u || (body.role && u.role !== body.role)) throw bad;
    if (N(u.lock_until) > Date.now()) throw E(423, 'Account locked for 15 minutes after repeated failures.');
    let counter; try { counter = W.verifyAssertion({ body, challenge: c.challenge, origin: cfg.rpOrigin, rpId, pub: k.pub, storedCounter: N(k.counter) }); } catch { await audit(u.email, 'passkey login failed'); throw bad; }
    await run('UPDATE passkeys SET counter=$1 WHERE id=$2', counter, k.id);
    const csrfToken = await newSession(res, u.id); await audit(u.email, 'login via passkey ' + u.role);
    return { user: publicUser(u), csrfToken, needs2faEnrolment: false };
  });

  // ----- offers -----
  R('POST', '/api/offers', { roles: ['candidate'] }, async ({ user, body }) => {
    if (!(await hit('up:' + user.id, cfg.limits.upload, 36e5))) throw E(429, 'Upload limit reached. Try later.');
    const company = str(body.company, 2, 120, 'Company'), role = str(body.role, 2, 120, 'Job role'), hrEmail = emailOf(body.hrEmail);
    const salary = Number(body.salary); if (!(salary >= 0 && salary <= 10000)) throw E(400, 'Salary (LPA) must be between 0 and 10000.');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(body.date || '')) throw E(400, 'Offer date must be YYYY-MM-DD.');
    let text = typeof body.text === 'string' ? body.text.slice(0, 20000) : '', hash, file = null, scan = 'not_scanned', mime = null;
    if (body.fileBase64) {
      const buf = Buffer.from(String(body.fileBase64), 'base64');
      if (buf.length === 0) throw E(400, 'File is empty.'); if (buf.length > 2 * 1048576) throw E(413, 'File exceeds the 2 MB limit.');
      mime = detectType(buf, body.mime); hash = S.sha(buf);
      scan = await clamScan(buf);
      if (scan === 'infected') { await audit(user.email, 'upload rejected (malware detected)'); throw E(422, 'File was rejected by the malware scanner.'); }
      if (mime === 'text/plain' && !text) text = buf.toString('utf8').slice(0, 20000);
      file = buf.toString('base64');
    } else if (text.length > 20) hash = S.sha(text); else throw E(400, 'Attach a file or provide the offer text.');
    const dupe = !!(await one('SELECT 1 AS x FROM offers WHERE hash=$1', hash)), blacklisted = !!(await one('SELECT 1 AS x FROM blacklist WHERE lower(company)=lower($1)', company));
    const flags = analyse({ company, hrEmail, salary, text }, { dupe, blacklisted, verified: await isVerified(company) });
    const sc = score(flags), id = 'OT-' + S.rand(4).toUpperCase();
    await run('INSERT INTO offers(id,candidate_id,company,role,salary,hr_email,offer_date,hash,text,file_b64,mime,scan,flags,score,status,created) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)',
      id, user.id, company, role, salary, hrEmail, body.date, hash, text, file, mime, scan, JSON.stringify(flags), sc, sc >= 50 ? 'Suspicious' : 'Pending', now());
    await audit(user.email, 'offer submitted ' + id);
    return offerView(await getOffer(id), true);
  });

  const canSee = async (u, o) => u.role === 'admin' || o.candidate_id === u.id || (u.role === 'hr' && !!N(u.approved) && !!(await one('SELECT 1 AS x FROM companies WHERE id=$1 AND lower(name)=lower($2)', u.company_id, o.company)));
  R('GET', '/api/offers', { roles: ANY }, async ({ user, url }) => {
    const page = Math.max(1, +url.searchParams.get('page') || 1), size = Math.min(50, +url.searchParams.get('size') || 20), st = url.searchParams.get('status');
    const conds = [], p = [];
    if (user.role === 'candidate') { p.push(user.id); conds.push(`candidate_id=$${p.length}`); }
    else if (user.role === 'hr') { if (!N(user.approved)) return { page, size, items: [] }; p.push(user.company_id); conds.push(`lower(company)=(SELECT lower(name) FROM companies WHERE id=$${p.length})`); }
    if (st) { p.push(st); conds.push(`status=$${p.length}`); }
    p.push(size, (page - 1) * size);
    const rows = await q('SELECT * FROM offers' + (conds.length ? ' WHERE ' + conds.join(' AND ') : '') + ` ORDER BY created DESC LIMIT $${p.length - 1} OFFSET $${p.length}`, ...p);
    return { page, size, items: await Promise.all(rows.map((o) => offerView(o, false))) };
  });
  R('GET', '/api/offers/:id', { roles: ANY }, async ({ user, params }) => {
    const o = await getOffer(params.id); if (!o || !(await canSee(user, o))) throw E(404, 'Offer not found.');
    return offerView(o, true);
  });
  R('GET', '/api/offers/:id/document', { roles: ANY }, async ({ user, params }) => {
    const o = await getOffer(params.id); if (!o || !o.file_b64 || !(await canSee(user, o))) throw E(404, 'Document not found.');
    await audit(user.email, 'document accessed ' + o.id);
    return { raw: Buffer.from(o.file_b64, 'base64'), headers: { 'Content-Type': o.mime, 'Content-Disposition': 'attachment; filename="offer-' + o.id + '"', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'private, no-store' } };
  });
  R('POST', '/api/offers/:id/decision', { roles: ['hr'] }, async ({ user, params, body }) => {
    const o = await getOffer(params.id), c = await one('SELECT * FROM companies WHERE id=$1', user.company_id);
    if (!o || o.company.toLowerCase() !== c.name.toLowerCase()) throw E(404, 'Offer not found.');
    if (!N(user.approved)) throw E(403, 'Your HR account is not approved yet.');
    if (!N(c.verified)) throw E(403, 'Your company is not verified yet.');
    if (!['yes', 'no'].includes(body.decision)) throw E(400, 'Decision must be yes or no.');
    if (o.hr_decision) throw E(409, 'A decision was already recorded.');
    const blacklisted = JSON.parse(o.flags).some((f) => f.title === 'Confirmed blacklist match');
    await run('UPDATE offers SET hr_decision=$1, status=$2 WHERE id=$3', body.decision, body.decision === 'no' ? 'Rejected' : blacklisted ? 'Under Investigation' : 'Verified', o.id);
    await audit(user.email, `hr decision ${body.decision} ${o.id}`); return offerView(await getOffer(o.id), false);
  });

  // ----- reports -----
  R('POST', '/api/fraud-reports', { roles: ['candidate'] }, async ({ user, body }) => {
    const id = 'CMP-' + S.rand(3).toUpperCase();
    await run('INSERT INTO reports(id,by_id,company,vid,text,status,created) VALUES($1,$2,$3,$4,$5,$6,$7)', id, user.id, str(body.company, 2, 120, 'Company'), String(body.vid || '').slice(0, 20), str(body.text, 10, 4000, 'Description'), 'Submitted', now());
    await audit(user.email, 'fraud report ' + id); return { id, status: 'Submitted' };
  });
  R('GET', '/api/fraud-reports', { roles: ['candidate', 'admin'] }, async ({ user }) => {
    const rows = user.role === 'admin' ? await q('SELECT * FROM reports ORDER BY created DESC') : await q('SELECT * FROM reports WHERE by_id=$1 ORDER BY created DESC', user.id);
    return { items: await Promise.all(rows.map(async (r) => ({ id: r.id, company: r.company, vid: r.vid, text: r.text, status: r.status, created: r.created, notes: user.role === 'admin' ? await notesOf('report', r.id) : [] }))) };
  });

  // ----- admin -----
  const adm = { roles: ['admin'] };
  R('GET', '/api/admin/users', adm, async () => ({ items: (await q('SELECT u.id,u.role,u.name,u.email,u.approved,c.name AS company FROM users u LEFT JOIN companies c ON c.id=u.company_id ORDER BY u.created DESC')).map((u) => ({ ...u, approved: N(u.approved) })) }));
  R('POST', '/api/admin/users/:id/approve', adm, async ({ user, params }) => { await run("UPDATE users SET approved=1 WHERE id=$1 AND role='hr'", params.id); await audit(user.email, 'approved HR ' + params.id); return null; });
  R('GET', '/api/admin/companies', adm, async () => ({ items: (await q('SELECT id,name,verified FROM companies ORDER BY name')).map((c) => ({ ...c, verified: N(c.verified) })) }));
  R('POST', '/api/admin/companies/:id/verify', adm, async ({ user, params, body }) => {
    const c = await one('SELECT * FROM companies WHERE id=$1', params.id); if (!c) throw E(404, 'Company not found.');
    await run('UPDATE companies SET verified=$1 WHERE id=$2', body.verified ? 1 : 0, c.id); await audit(user.email, `company ${c.name} verified=${!!body.verified}`); return null;
  });
  R('POST', '/api/admin/offers/:id/status', adm, async ({ user, params, body }) => {
    if (!['Verified', 'Pending', 'Rejected', 'Suspicious', 'Under Investigation'].includes(body.status)) throw E(400, 'Invalid status.');
    const reason = str(body.reason, 5, 1000, 'Reason'), o = await getOffer(params.id); if (!o) throw E(404, 'Offer not found.');
    await run('UPDATE offers SET status=$1 WHERE id=$2', body.status, o.id); await addNote('offer', o.id, user.email, reason);
    await audit(user.email, `offer ${o.id} -> ${body.status}: ${reason}`); return null;
  });
  R('POST', '/api/admin/fraud-reports/:id/status', adm, async ({ user, params, body }) => {
    const r = await one('SELECT * FROM reports WHERE id=$1', params.id); if (!r) throw E(404, 'Report not found.');
    if (!['Under Investigation', 'Dismissed', 'Confirmed'].includes(body.status)) throw E(400, 'Invalid status.');
    const note = str(body.note, 5, 2000, 'Investigation note');
    if (body.status === 'Confirmed' && r.status !== 'Under Investigation') throw E(409, 'Start an investigation before confirming. A complaint alone never blacklists a company.');
    // Sequential statements (HTTP Postgres has no interactive transaction). Blacklist is written first, report status last.
    if (body.status === 'Confirmed') await run('INSERT INTO blacklist(id,company,reason,report_id,created) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING', S.rand(8), r.company, note, r.id, now());
    await addNote('report', r.id, user.email, note);
    await run('UPDATE reports SET status=$1 WHERE id=$2', body.status, r.id);
    await audit(user.email, `report ${r.id} -> ${body.status}`); return null;
  });
  R('GET', '/api/admin/blacklist', adm, async () => ({ items: await q('SELECT * FROM blacklist ORDER BY created DESC') }));
  R('DELETE', '/api/admin/blacklist/:id', adm, async ({ user, params }) => { await run('DELETE FROM blacklist WHERE id=$1', params.id); await audit(user.email, 'blacklist entry removed ' + params.id); return null; });
  R('GET', '/api/admin/audit', adm, async ({ url }) => ({ items: (await q('SELECT seq,t,actor,action,hash FROM audit ORDER BY seq DESC LIMIT $1', Math.min(200, +url.searchParams.get('limit') || 50))).map((r) => ({ ...r, seq: N(r.seq) })) }));
  R('GET', '/api/admin/audit/verify', adm, () => verifyAudit());

  // ----- public -----
  R('GET', '/api/public/stats', async () => {
    const by = Object.fromEntries((await q('SELECT status, COUNT(*) AS n FROM offers GROUP BY status')).map((r) => [r.status, N(r.n)]));
    return { totalOffers: Object.values(by).reduce((a, b) => a + b, 0), byStatus: by, verifiedCompanies: N((await one('SELECT COUNT(*) AS n FROM companies WHERE verified=1')).n), confirmedBlacklist: N((await one('SELECT COUNT(*) AS n FROM blacklist')).n),
      salaryByRole: (await q('SELECT lower(role) AS role, COUNT(*) AS offers, AVG(salary) AS avg FROM offers GROUP BY lower(role) ORDER BY COUNT(*) DESC LIMIT 20')).map((r) => ({ role: r.role, offers: N(r.offers), avgLpa: Math.round(N(r.avg) * 10) / 10 })) };
  });
  R('GET', '/api/public/check/:id', async ({ params, ip }) => {
    if (!(await hit('chk:' + ip, 60, 6e4))) throw E(429, 'Too many lookups.');
    const o = await getOffer(params.id.toUpperCase()); if (!o) throw E(404, 'No record found for that ID.');
    return { id: o.id, status: o.status, verificationDate: o.created.slice(0, 10), company: o.company, companyVerified: await isVerified(o.company), indicatorCount: JSON.parse(o.flags).length, hrConfirmation: o.hr_decision ? (o.hr_decision === 'yes' ? 'confirmed' : 'denied') : 'pending' };
  });

  // ---------- security headers / CSP ----------
  let indexHtml = null, csp = "default-src 'none'; frame-ancestors 'none'";
  try {
    indexHtml = fs.readFileSync(path.join(cfg.frontendDir, 'index.html'), 'utf8');
    const h = (re) => [...indexHtml.matchAll(re)].map((m) => `'sha256-${crypto.createHash('sha256').update(m[1]).digest('base64')}'`).join(' ');
    csp = ["default-src 'none'", `script-src 'self' ${h(/<script>([\s\S]*?)<\/script>/g)} https://cdnjs.cloudflare.com`, `style-src 'self' ${h(/<style>([\s\S]*?)<\/style>/g)}`,
      "style-src-attr 'unsafe-inline'", "img-src 'self' data:", "connect-src 'self'", "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'"].join('; ');
  } catch { /* frontend optional */ }
  const secure = (res) => {
    res.setHeader('Content-Security-Policy', csp); res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('Cross-Origin-Opener-Policy', 'same-origin'); res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    if (cfg.prod) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  };
  const send = (res, status, obj) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(obj)); };
  const readJson = async (req) => {
    if (env.VERCEL) { // Vercel pre-parses (and consumes) the body
      const b = req.body; if (b == null || b === '') return {};
      if (typeof b === 'object' && !Buffer.isBuffer(b)) return b;
      try { return JSON.parse(Buffer.isBuffer(b) ? b.toString() : b); } catch { throw E(400, 'Invalid JSON.'); }
    }
    return new Promise((resolve, reject) => {
      let n = 0; const parts = [];
      req.on('data', (c) => { n += c.length; if (n > 4 * 1048576) { reject(E(413, 'Request too large.')); req.destroy(); } else parts.push(c); });
      req.on('end', () => { try { resolve(parts.length ? JSON.parse(Buffer.concat(parts).toString()) : {}); } catch { reject(E(400, 'Invalid JSON.')); } });
      req.on('error', reject);
    });
  };

  const handler = async (req, res) => {
    secure(res);
    try {
      await ready;
      const url = new URL(req.url, 'http://localhost'), ip = clientIp(req);
      if (url.pathname.startsWith('/api/')) {
        if (!(await hit('g:' + ip, cfg.limits.api, 6e4))) throw E(429, 'Too many requests.');
        const r = routes.find((x) => x.m === req.method && x.re.test(url.pathname));
        if (!r) throw E(404, 'Not found.');
        const ctx = { req, res, url, ip, params: r.re.exec(url.pathname).groups || {}, body: {}, user: null, session: await getSession(req) };
        if (ctx.session) ctx.user = await one('SELECT * FROM users WHERE id=$1', ctx.session.user_id);
        if (r.o.roles) { if (!ctx.user) throw E(401, 'Login required.'); if (!r.o.roles.includes(ctx.user.role)) throw E(403, 'Not allowed.'); }
        if (req.method !== 'GET') ctx.body = await readJson(req);
        if (ctx.user && req.method !== 'GET' && !r.o.noCsrf && !S.eq(req.headers['x-csrf-token'] || '', ctx.session.csrf)) throw E(403, 'Invalid CSRF token.');
        if (ctx.user?.role === 'admin' && cfg.require2fa && !N(ctx.user.totp_ok) && !url.pathname.startsWith('/api/auth/') && !(await one('SELECT 1 AS x FROM passkeys WHERE user_id=$1', ctx.user.id))) throw E(403, 'Admin 2FA enrolment required.');
        const out = await r.fn(ctx);
        if (out && out.raw) { res.writeHead(200, out.headers); return res.end(out.raw); }
        return send(res, 200, { ok: true, data: out ?? null });
      }
      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html') && indexHtml) { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' }); return res.end(indexHtml); }
      if (req.method === 'GET' && url.pathname.startsWith('/assets/')) {
        const f = path.join(cfg.frontendDir, 'assets', path.basename(url.pathname));
        if (fs.existsSync(f)) { res.writeHead(200, { 'Content-Type': MIME[path.extname(f)] || 'application/octet-stream', 'Cache-Control': 'public, max-age=86400' }); return res.end(fs.readFileSync(f)); }
      }
      throw E(404, 'Not found.');
    } catch (x) {
      if (!(x instanceof HttpError)) console.error('Unhandled error:', x.message);
      send(res, x.status || 500, { ok: false, error: x.status ? x.message : 'Internal server error.' });
    }
  };
  const server = http.createServer(handler);
  return { server, handler, ready, get db() { return db; }, cfg, verifyAudit, close: async () => { server.closeAllConnections?.(); await new Promise((r) => (server.listening ? server.close(r) : r())); await ready.catch(() => {}); await db?.close(); } };
}
