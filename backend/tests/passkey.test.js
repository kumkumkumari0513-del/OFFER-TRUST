import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createApp } from '../src/app.js';

const ORIGIN = 'https://offertrust.example', RPID = 'offertrust.example', PW = 'Correct-Horse-Battery-9';
const sha = (b) => crypto.createHash('sha256').update(b).digest();
const hd = (mt, n) => (n < 24 ? Buffer.from([(mt << 5) | n]) : n < 256 ? Buffer.from([(mt << 5) | 24, n]) : Buffer.from([(mt << 5) | 25, n >> 8, n & 255]));
const enc = (v) => (Buffer.isBuffer(v) ? Buffer.concat([hd(2, v.length), v]) : typeof v === 'string' ? Buffer.concat([hd(3, Buffer.byteLength(v)), Buffer.from(v)]) : typeof v === 'number' ? (v >= 0 ? hd(0, v) : hd(1, -1 - v)) : Buffer.concat([hd(5, v.size), ...[...v].flatMap(([k, x]) => [enc(k), enc(x)])]));
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

/** Simulated platform authenticator (what Windows Hello / Touch ID / Face ID does). */
function authenticator(alg = 'es256') {
  const credId = crypto.randomBytes(16);
  const { publicKey, privateKey } = alg === 'es256' ? crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }) : crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const j = publicKey.export({ format: 'jwk' }), B = (x) => Buffer.from(x, 'base64url');
  const cose = alg === 'es256' ? new Map([[1, 2], [3, -7], [-1, 1], [-2, B(j.x)], [-3, B(j.y)]]) : new Map([[1, 3], [3, -257], [-1, B(j.n)], [-2, B(j.e)]]);
  const a = { id: credId.toString('base64url'), counter: 0, privateKey,
    create(challenge, o = {}) {
      const cd = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin: o.origin ?? ORIGIN }));
      const ad = Buffer.concat([sha(o.rpId ?? RPID), Buffer.from([o.flags ?? 0x45]), u32(0), Buffer.alloc(16), Buffer.from([0, credId.length]), credId, enc(cose)]);
      return { id: a.id, clientDataJSON: cd.toString('base64url'), attestationObject: enc(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', ad]])).toString('base64url') };
    },
    get(challenge, o = {}) {
      a.counter = o.counter ?? a.counter + 1;
      const cd = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin: o.origin ?? ORIGIN }));
      const ad = Buffer.concat([sha(RPID), Buffer.from([o.flags ?? 0x05]), u32(a.counter)]);
      const sig = crypto.sign('sha256', Buffer.concat([ad, sha(cd)]), o.key ?? privateKey);
      return { id: a.id, clientDataJSON: cd.toString('base64url'), authenticatorData: ad.toString('base64url'), signature: sig.toString('base64url') };
    } };
  return a;
}

async function boot() {
  const app = createApp({ dbPath: ':memory:', rpOrigin: ORIGIN, adminEmail: 'admin@example.org', adminPassword: 'Adm1n-Strong-Passphrase!', limits: { login: 1000, api: 1e5, upload: 1000 } });
  await app.ready; await new Promise((r) => app.server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${app.server.address().port}`;
  const client = () => { const c = { cookie: '', csrf: '' }; c.call = async (m, u, b) => { const r = await fetch(base + u, { method: m, headers: { 'Content-Type': 'application/json', ...(c.cookie ? { Cookie: c.cookie } : {}), ...(c.csrf ? { 'X-CSRF-Token': c.csrf } : {}) }, body: b ? JSON.stringify(b) : undefined }); const sc = r.headers.get('set-cookie'); if (sc) c.cookie = sc.split(';')[0]; return { status: r.status, ...(await r.json()) }; }; return c; };
  const user = async () => { const c = client(), email = `p${crypto.randomInt(1e9)}@example.com`; await c.call('POST', '/api/auth/register', { role: 'candidate', name: 'Pat', email, password: PW }); const r = await c.call('POST', '/api/auth/login', { email, password: PW, role: 'candidate' }); c.csrf = r.data.csrfToken; return c; };
  const enrol = async (c, a, o) => { const opt = await c.call('POST', '/api/auth/passkey/register/options', {}); const r = await c.call('POST', '/api/auth/passkey/register/verify', { challengeId: opt.data.challengeId, ...a.create(opt.data.publicKey.challenge, o) }); return r; };
  const login = async (a, o, role = 'candidate') => { const c = client(), opt = await c.call('POST', '/api/auth/passkey/login/options', {}); const r = await c.call('POST', '/api/auth/passkey/login/verify', { challengeId: opt.data.challengeId, role, ...a.get(opt.data.publicKey.challenge, o) }); return { c, r, opt }; };
  return { app, client, user, enrol, login };
}

for (const alg of ['es256', 'rs256']) {
  test(`passkey (${alg}): enrol with biometrics, then sign in without a password`, async () => {
    const t = await boot(), c = await t.user(), a = authenticator(alg);
    assert.equal((await t.enrol(c, a)).status, 200);
    assert.equal((await c.call('GET', '/api/auth/passkeys')).data.items.length, 1);
    const { c: c2, r } = await t.login(a); assert.equal(r.status, 200); assert.equal(r.data.user.role, 'candidate');
    c2.csrf = r.data.csrfToken; assert.equal((await c2.call('GET', '/api/auth/me')).status, 200);
    await t.app.close();
  });
}

test('passkey login rejects: wrong key, wrong origin, missing biometric flag, replay, reused challenge, wrong portal', async () => {
  const t = await boot(), c = await t.user(), a = authenticator(); await t.enrol(c, a);
  assert.equal((await t.login(a, { key: authenticator().privateKey })).r.status, 401); // signed by another device
  assert.equal((await t.login(a, { origin: 'https://evil.example' })).r.status, 401); // phishing origin
  assert.equal((await t.login(a, { flags: 0x01 })).r.status, 401); // user presence only, no biometric/PIN
  const ok = await t.login(a, { counter: 10 }); assert.equal(ok.r.status, 200);
  assert.equal((await t.login(a, { counter: 10 })).r.status, 401); // counter replay
  const o = await ok.c.call('POST', '/api/auth/passkey/login/verify', { challengeId: ok.opt.data.challengeId, ...a.get(ok.opt.data.publicKey.challenge, { counter: 11 }) });
  assert.equal(o.status, 400); // challenge already used
  assert.equal((await t.login(a, { counter: 12 }, 'hr')).r.status, 401); // wrong portal
  await t.app.close();
});

test('passkey enrolment rejects a bad ceremony and needs login; passkeys can be removed', async () => {
  const t = await boot(), c = await t.user();
  assert.equal((await t.enrol(c, authenticator(), { rpId: 'other.example' })).status, 400);
  assert.equal((await t.enrol(c, authenticator(), { flags: 0x41 })).status, 400); // no biometric verification
  assert.equal((await t.client().call('POST', '/api/auth/passkey/register/options', {})).status, 401);
  const a = authenticator(); await t.enrol(c, a);
  assert.equal((await t.enrol(c, a)).status, 409); // duplicate
  const id = (await c.call('GET', '/api/auth/passkeys')).data.items[0].id;
  assert.equal((await c.call('DELETE', '/api/auth/passkeys/' + id)).status, 200);
  assert.equal((await t.login(a)).r.status, 401);
  await t.app.close();
});
