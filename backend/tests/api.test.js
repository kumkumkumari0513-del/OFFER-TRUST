import test from 'node:test';
import assert from 'node:assert/strict';
import { createApp } from '../src/app.js';
import { totp, b32dec } from '../src/security.js';

const STRONG = 'Correct-Horse-Battery-9';
const ADMIN = { email: 'admin@example.org', pw: 'Adm1n-Strong-Passphrase!' };
let n = 0;

async function boot(extra = {}) {
  const app = createApp({ dbPath: ':memory:', adminEmail: ADMIN.email, adminPassword: ADMIN.pw, limits: { login: 1000, api: 100000, upload: 1000 }, ...extra });
  await app.ready; await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.server.address().port}`;
  const client = () => {
    const c = { cookie: '', csrf: '' };
    c.call = async (method, url, body, raw) => {
      const res = await fetch(base + url, { method, headers: { 'Content-Type': 'application/json', ...(c.cookie ? { Cookie: c.cookie } : {}), ...(c.csrf ? { 'X-CSRF-Token': c.csrf } : {}) }, body: body ? JSON.stringify(body) : undefined });
      const sc = res.headers.get('set-cookie'); if (sc) c.cookie = sc.split(';')[0];
      if (raw) return res;
      const j = await res.json(); return { status: res.status, ...j };
    };
    c.login = async (email, password, role, extraBody = {}) => { const r = await c.call('POST', '/api/auth/login', { email, password, role, ...extraBody }); if (r.ok) c.csrf = r.data.csrfToken; return r; };
    return c;
  };
  const register = async (role, company) => { const email = `u${++n}@example.com`, c = client(); const r = await c.call('POST', '/api/auth/register', { role, name: 'Test User', email, password: STRONG, company }); assert.equal(r.status, 200, JSON.stringify(r)); await c.login(email, STRONG, role); c.email = email; c.id = r.data.id; return c; };
  const admin = async () => { const c = client(); const r = await c.login(ADMIN.email, ADMIN.pw, 'admin'); assert.ok(r.ok, JSON.stringify(r)); return c; };
  return { app, base, client, register, admin };
}
const offerBody = (o = {}) => ({ company: 'Acme Technologies', role: 'Engineer', salary: 12, hrEmail: 'hr@acme.com', date: '2026-11-01', text: 'We are pleased to offer you the role of Engineer at Acme.', ...o });
const b64 = (b) => Buffer.from(b).toString('base64');

test('health, strict CSP and security headers', async () => {
  const t = await boot(); const r = await fetch(t.base + '/api/health');
  assert.equal(r.status, 200);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(r.headers.get('x-frame-options'), 'DENY');
  const home = await fetch(t.base + '/'); const csp = home.headers.get('content-security-policy');
  assert.equal(home.status, 200);
  const scriptSrc = csp.split(';').find((d) => d.trim().startsWith('script-src'));
  assert.ok(!scriptSrc.includes("'unsafe-inline'") && !scriptSrc.includes("'unsafe-eval'"), scriptSrc);
  assert.match(scriptSrc, /sha256-/); assert.match(csp, /object-src 'none'/); assert.match(csp, /frame-ancestors 'none'/);
  await t.app.close();
});

test('registration enforces password policy; admin registration is not public', async () => {
  const t = await boot(), c = t.client();
  for (const [pw, re] of [['short1', /12 characters/], ['aaaaaaaaaaaaaaaa', /repetitive/], ['MyPassword-1234567', /common/], ['jane.doe-Secret-99', /email/]]) {
    const r = await c.call('POST', '/api/auth/register', { role: 'candidate', name: 'Jane', email: 'jane.doe@example.com', password: pw });
    assert.equal(r.status, 400); assert.match(r.error, re);
  }
  assert.equal((await c.call('POST', '/api/auth/register', { role: 'admin', name: 'Eve', email: 'eve@example.com', password: STRONG })).status, 400);
  await t.app.close();
});

test('wrong password gives generic error; 5 failures lock the account for 15 minutes', async () => {
  const t = await boot(), u = await t.register('candidate'), c = t.client();
  const unknown = await c.login('nobody@example.com', 'whatever-password-1', 'candidate');
  for (let i = 0; i < 5; i++) { const r = await c.login(u.email, 'wrong-password-123', 'candidate'); assert.equal(r.status, 401); assert.equal(r.error, unknown.error); }
  const locked = await c.login(u.email, STRONG, 'candidate'); assert.equal(locked.status, 423);
  await t.app.close();
});

test('role portals are isolated; CSRF token is required for state changes', async () => {
  const t = await boot(), cand = await t.register('candidate');
  assert.equal((await t.client().login(cand.email, STRONG, 'hr')).status, 401); // wrong portal
  assert.equal((await cand.call('GET', '/api/admin/users')).status, 403);
  assert.equal((await cand.call('POST', '/api/offers/OT-X/decision', { decision: 'yes' })).status, 403);
  assert.equal((await t.client().call('GET', '/api/offers')).status, 401);
  const saved = cand.csrf; cand.csrf = 'bad';
  assert.equal((await cand.call('POST', '/api/offers', offerBody())).status, 403);
  cand.csrf = ''; assert.equal((await cand.call('POST', '/api/offers', offerBody())).status, 403);
  cand.csrf = saved; assert.equal((await cand.call('POST', '/api/offers', offerBody())).status, 200);
  await t.app.close();
});

test('upload never auto-verifies; duplicates, free email and fee requests are flagged with reasons', async () => {
  const t = await boot(), cand = await t.register('candidate');
  const a = await cand.call('POST', '/api/offers', offerBody()); assert.equal(a.data.status, 'Pending'); assert.match(a.data.id, /^OT-[0-9A-F]{8}$/);
  const b = await cand.call('POST', '/api/offers', offerBody());
  assert.ok(b.data.indicators.some((i) => i.title === 'Duplicate document'));
  const c = await cand.call('POST', '/api/offers', offerBody({ hrEmail: 'recruiter@gmail.com', salary: 80, text: 'Pay a refundable registration fee of Rs 5000. Contact us on Telegram.' }));
  assert.equal(c.data.status, 'Suspicious'); assert.equal(c.data.riskCategory, 'High');
  for (const t2 of ['Free email domain', 'Payment request found', 'Telegram communication', 'Unusually high salary']) assert.ok(c.data.indicators.some((i) => i.title === t2), t2);
  assert.ok(c.data.indicators.every((i) => i.why.length > 10));
  await t.app.close();
});

test('file validation: signature, size, active PDF content; unscanned files are never marked clean', async () => {
  const t = await boot(), cand = await t.register('candidate');
  const bad = await cand.call('POST', '/api/offers', offerBody({ fileBase64: b64('MZ-not-a-pdf'), mime: 'application/pdf', text: '' })); assert.equal(bad.status, 422);
  const js = await cand.call('POST', '/api/offers', offerBody({ fileBase64: b64('%PDF-1.4\n1 0 obj<</S/JavaScript /JS (app.alert(1))>>endobj'), mime: 'application/pdf', text: '' })); assert.equal(js.status, 422); assert.match(js.error, /active content/);
  const big = await cand.call('POST', '/api/offers', offerBody({ fileBase64: b64(Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.alloc(2 * 1048576)])), mime: 'application/pdf', text: '' })); assert.equal(big.status, 413);
  const ok = await cand.call('POST', '/api/offers', offerBody({ fileBase64: b64('%PDF-1.4\n%%EOF'), mime: 'application/pdf', text: '' }));
  assert.equal(ok.status, 200); assert.equal(ok.data.scan, 'not_scanned'); assert.equal(ok.data.hasDocument, true);
  assert.equal((await t.app.db.q('SELECT COUNT(*) AS n FROM offers WHERE file_b64 IS NOT NULL'))[0].n, 1); // stored in the database, never on disk
  await t.app.close();
});

test('documents: owner/admin can download, other candidates cannot', async () => {
  const t = await boot(), c1 = await t.register('candidate'), c2 = await t.register('candidate'), ad = await t.admin();
  const o = await c1.call('POST', '/api/offers', offerBody({ fileBase64: b64('%PDF-1.4\n%%EOF'), mime: 'application/pdf' }));
  const mine = await c1.call('GET', `/api/offers/${o.data.id}/document`, null, true); assert.equal(mine.status, 200); assert.equal(mine.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await c2.call('GET', `/api/offers/${o.data.id}/document`, null, true)).status, 404);
  assert.equal((await c2.call('GET', `/api/offers/${o.data.id}`)).status, 404);
  assert.equal((await ad.call('GET', `/api/offers/${o.data.id}/document`, null, true)).status, 200);
  await t.app.close();
});

test('HR flow: needs approval + verified company + own company only', async () => {
  const t = await boot(), cand = await t.register('candidate'), hr = await t.register('hr', 'Acme Technologies'), other = await t.register('hr', 'Other Corp'), ad = await t.admin();
  const o = await cand.call('POST', '/api/offers', offerBody());
  assert.equal((await hr.call('POST', `/api/offers/${o.data.id}/decision`, { decision: 'yes' })).status, 403); // not approved
  const users = (await ad.call('GET', '/api/admin/users')).data.items;
  for (const u of users.filter((x) => x.role === 'hr')) await ad.call('POST', `/api/admin/users/${u.id}/approve`, {});
  assert.equal((await hr.call('POST', `/api/offers/${o.data.id}/decision`, { decision: 'yes' })).status, 403); // company unverified
  const comps = (await ad.call('GET', '/api/admin/companies')).data.items;
  await ad.call('POST', `/api/admin/companies/${comps.find((c) => c.name === 'Acme Technologies').id}/verify`, { verified: true });
  await ad.call('POST', `/api/admin/companies/${comps.find((c) => c.name === 'Other Corp').id}/verify`, { verified: true });
  assert.equal((await other.call('POST', `/api/offers/${o.data.id}/decision`, { decision: 'yes' })).status, 404); // company isolation
  assert.equal((await other.call('GET', '/api/offers')).data.items.length, 0);
  const d = await hr.call('POST', `/api/offers/${o.data.id}/decision`, { decision: 'yes' }); assert.equal(d.status, 200); assert.equal(d.data.status, 'Verified');
  assert.equal((await hr.call('POST', `/api/offers/${o.data.id}/decision`, { decision: 'no' })).status, 409);
  await t.app.close();
});

test('public check exposes only permitted fields', async () => {
  const t = await boot(), cand = await t.register('candidate'), o = await cand.call('POST', '/api/offers', offerBody());
  const r = await t.client().call('GET', '/api/public/check/' + o.data.id);
  assert.equal(r.status, 200); assert.deepEqual(Object.keys(r.data).sort(), ['company', 'companyVerified', 'hrConfirmation', 'id', 'indicatorCount', 'status', 'verificationDate']);
  const s = JSON.stringify(r); assert.ok(!s.includes(cand.email) && !s.includes('hr@acme.com') && !s.includes('salary'));
  assert.equal((await t.client().call('GET', '/api/public/check/OT-00000000')).status, 404);
  const stats = await t.client().call('GET', '/api/public/stats'); assert.equal(stats.data.totalOffers, 1);
  await t.app.close();
});

test('blacklist needs an investigation first and then flags later offers; audit chain is tamper-evident', async () => {
  const t = await boot(), cand = await t.register('candidate'), ad = await t.admin();
  const rep = await cand.call('POST', '/api/fraud-reports', { company: 'Scam Corp', text: 'They asked me to pay a fee.' }); assert.match(rep.data.id, /^CMP-/);
  assert.equal((await ad.call('POST', `/api/admin/fraud-reports/${rep.data.id}/status`, { status: 'Confirmed', note: 'looks bad to me' })).status, 409);
  assert.equal((await ad.call('GET', '/api/admin/blacklist')).data.items.length, 0);
  assert.equal((await ad.call('POST', `/api/admin/fraud-reports/${rep.data.id}/status`, { status: 'Under Investigation', note: 'x' })).status, 400); // note too short
  await ad.call('POST', `/api/admin/fraud-reports/${rep.data.id}/status`, { status: 'Under Investigation', note: 'Collected evidence screenshots' });
  assert.equal((await ad.call('POST', `/api/admin/fraud-reports/${rep.data.id}/status`, { status: 'Confirmed', note: 'Two independent victims and payment proof' })).status, 200);
  assert.equal((await ad.call('GET', '/api/admin/blacklist')).data.items.length, 1);
  const o = await cand.call('POST', '/api/offers', offerBody({ company: 'scam corp' })); assert.ok(o.data.indicators.some((i) => i.title === 'Confirmed blacklist match'));
  assert.equal((await ad.call('POST', `/api/admin/offers/${o.data.id}/status`, { status: 'Rejected', reason: '' })).status, 400);
  assert.equal((await ad.call('POST', `/api/admin/offers/${o.data.id}/status`, { status: 'Rejected', reason: 'Company blacklisted after investigation' })).status, 200);
  assert.equal((await ad.call('GET', '/api/admin/audit/verify')).data.ok, true);
  await t.app.db.q("UPDATE audit SET action='tampered' WHERE seq=2");
  const v = (await ad.call('GET', '/api/admin/audit/verify')).data; assert.equal(v.ok, false); assert.equal(v.brokenAt, 2);
  await t.app.close();
});

test('password change revokes other sessions; max 5 sessions; logout works', async () => {
  const t = await boot(), a = await t.register('candidate'), b = t.client(); await b.login(a.email, STRONG, 'candidate');
  assert.equal((await b.call('GET', '/api/auth/me')).status, 200);
  const NEW = 'Another-Strong-Pass-77'; assert.equal((await a.call('POST', '/api/auth/change-password', { current: STRONG, next: NEW })).status, 200);
  assert.equal((await b.call('GET', '/api/auth/me')).status, 401); assert.equal((await a.call('GET', '/api/auth/me')).status, 200);
  for (let i = 0; i < 7; i++) await t.client().login(a.email, NEW, 'candidate');
  assert.equal(Number((await t.app.db.q('SELECT COUNT(*) AS n FROM sessions'))[0].n) <= 5, true);
  assert.equal((await a.call('GET', '/api/auth/me')).status, 401); // oldest session was evicted
  const z = t.client(); await z.login(a.email, NEW, 'candidate');
  assert.equal((await z.call('POST', '/api/auth/logout', {})).status, 200); assert.equal((await z.call('GET', '/api/auth/me')).status, 401);
  await t.app.close();
});

test('admin 2FA: enrolment, required code on login, replay rejected, secret encrypted at rest', async () => {
  const t = await boot({ require2fa: true }), ad = await t.admin();
  assert.equal((await ad.call('GET', '/api/admin/users')).status, 403); // must enrol first
  const e = await ad.call('POST', '/api/auth/2fa/enroll', {}); assert.ok(e.data.otpauthUri.startsWith('otpauth://totp/'));
  const row = (await t.app.db.q("SELECT totp_enc FROM users WHERE role='admin'"))[0]; assert.ok(!row.totp_enc.includes(e.data.secret));
  assert.ok(b32dec(e.data.secret).length === 20);
  assert.equal((await ad.call('POST', '/api/auth/2fa/confirm', { code: '000000' })).status, 400);
  const step = Math.floor(Date.now() / 30000), code = totp(e.data.secret, step);
  assert.equal((await ad.call('POST', '/api/auth/2fa/confirm', { code })).status, 200);
  assert.equal((await ad.call('GET', '/api/admin/users')).status, 200);
  const c2 = t.client(); assert.equal((await c2.login(ADMIN.email, ADMIN.pw, 'admin')).status, 401); // no code
  assert.equal((await c2.login(ADMIN.email, ADMIN.pw, 'admin', { totp: code })).status, 401); // replay of the enrolment code
  const next = totp(e.data.secret, step + 1); assert.equal((await c2.login(ADMIN.email, ADMIN.pw, 'admin', { totp: next })).status, 200);
  await t.app.close();
});

test('login rate limiting per IP', async () => {
  const t = await boot({ limits: { login: 3, api: 100000, upload: 100 } }), c = t.client();
  const codes = []; for (let i = 0; i < 5; i++) codes.push((await c.login('x@example.com', 'wrong-password-123', 'candidate')).status);
  assert.deepEqual(codes, [401, 401, 401, 429, 429]); await t.app.close();
});
