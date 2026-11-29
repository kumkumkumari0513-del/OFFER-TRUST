import crypto from 'node:crypto';

export const sha = (d) => crypto.createHash('sha256').update(d).digest('hex');
export const rand = (n = 32) => crypto.randomBytes(n).toString('hex');
export const eq = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

const SCRYPT = { N: 32768, r: 8, p: 1, maxmem: 128 * 1024 * 1024 };
export function hashPassword(p) {
  const salt = crypto.randomBytes(16);
  return `s1$${salt.toString('hex')}$${crypto.scryptSync(p.normalize('NFKC'), salt, 64, SCRYPT).toString('hex')}`;
}
export function verifyPassword(p, stored) {
  const [, s, h] = stored.split('$');
  return crypto.timingSafeEqual(crypto.scryptSync(p.normalize('NFKC'), Buffer.from(s, 'hex'), 64, SCRYPT), Buffer.from(h, 'hex'));
}
export const DUMMY_HASH = hashPassword('timing-equaliser-password');

const COMMON = ['password', '123456', 'qwerty', 'letmein', 'welcome', 'admin', 'iloveyou', 'abc123', 'changeme'];
export function passwordError(p, email = '') {
  if (typeof p !== 'string') return 'Password is required.';
  if (p.length < 12) return 'Password must be at least 12 characters.';
  if (p.length > 128) return 'Password must be at most 128 characters.';
  const l = p.toLowerCase(), u = email.split('@')[0].toLowerCase();
  if (COMMON.some((c) => l.includes(c))) return 'Password is too common.';
  if (u.length > 2 && l.includes(u)) return 'Password must not contain your email name.';
  if (new Set(p).size < 5 || /(.)\1{3,}/.test(p)) return 'Password is too repetitive.';
  return '';
}

// AES-256-GCM sealing (used for TOTP secrets)
export const keyFrom = (secret) => crypto.createHash('sha256').update(secret).digest();
export function seal(text, key) {
  const iv = crypto.randomBytes(12), c = crypto.createCipheriv('aes-256-gcm', key, iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return [iv, c.getAuthTag(), enc].map((b) => b.toString('base64')).join('.');
}
export function open(s, key) {
  const [iv, tag, enc] = s.split('.').map((x) => Buffer.from(x, 'base64'));
  const d = crypto.createDecipheriv('aes-256-gcm', key, iv); d.setAuthTag(tag);
  return Buffer.concat([d.update(enc), d.final()]).toString('utf8');
}

// TOTP (RFC 6238, SHA-1, 30 s, 6 digits)
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
export const b32enc = (buf) => { let bits = '', out = ''; for (const b of buf) bits += b.toString(2).padStart(8, '0'); for (let i = 0; i < bits.length; i += 5) out += B32[parseInt(bits.slice(i, i + 5).padEnd(5, '0'), 2)]; return out; };
export const b32dec = (s) => { let bits = ''; for (const c of s) bits += B32.indexOf(c).toString(2).padStart(5, '0'); const o = []; for (let i = 0; i + 8 <= bits.length; i += 8) o.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(o); };
export function totp(secret, step) {
  const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(step));
  const h = crypto.createHmac('sha1', b32dec(secret)).update(b).digest(), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}
/** Returns the matched time step (> lastStep, for replay protection) or 0. */
export function checkTotp(secret, code, lastStep) {
  const now = Math.floor(Date.now() / 30000);
  for (const d of [-1, 0, 1]) { const st = now + d; if (st > lastStep && eq(totp(secret, st), String(code))) return st; }
  return 0;
}

export function limiter() {
  const m = new Map();
  return (key, max, ms) => {
    const n = Date.now();
    if (m.size > 20000) for (const [k, v] of m) if (v.reset < n) m.delete(k);
    let r = m.get(key);
    if (!r || r.reset < n) { r = { c: 0, reset: n + ms }; m.set(key, r); }
    return ++r.c <= max;
  };
}
