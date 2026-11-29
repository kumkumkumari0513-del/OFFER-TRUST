// Minimal, dependency-free WebAuthn (passkey) verification: fingerprint / face / device screen-lock.
// Supports ES256 (-7) and RS256 (-257). Attestation statements are not verified (attestation "none").
import crypto from 'node:crypto';
import { eq } from './security.js';

const sha = (b) => crypto.createHash('sha256').update(b).digest();
export const b64u = (b) => Buffer.from(b).toString('base64url');

export function cbor(buf) {
  let o = 0;
  function item() {
    const ib = buf[o++], mt = ib >> 5, ai = ib & 31;
    const len = () => { if (ai < 24) return ai; if (ai === 24) return buf[o++]; if (ai === 25) { const v = buf.readUInt16BE(o); o += 2; return v; } if (ai === 26) { const v = buf.readUInt32BE(o); o += 4; return v; } throw new Error('unsupported CBOR length'); };
    if (mt === 0) return len();
    if (mt === 1) return -1 - len();
    if (mt === 2) { const n = len(), v = buf.subarray(o, o + n); o += n; return v; }
    if (mt === 3) { const n = len(), v = buf.toString('utf8', o, o + n); o += n; return v; }
    if (mt === 4) { const n = len(), a = []; for (let i = 0; i < n; i++) a.push(item()); return a; }
    if (mt === 5) { const n = len(), m = new Map(); for (let i = 0; i < n; i++) { const k = item(); m.set(k, item()); } return m; }
    throw new Error('unsupported CBOR type');
  }
  const value = item(); return { value, offset: o };
}

function parseAuthData(buf) {
  if (buf.length < 37) throw new Error('authenticator data too short');
  const out = { rpIdHash: buf.subarray(0, 32), flags: buf[32], counter: buf.readUInt32BE(33), cred: null };
  if (out.flags & 0x40) {
    const idLen = buf.readUInt16BE(53), id = buf.subarray(55, 55 + idLen), { value } = cbor(buf.subarray(55 + idLen));
    out.cred = { id, cose: value };
  }
  return out;
}

function coseToSpki(m) {
  const kty = m.get(1), alg = m.get(3);
  let jwk;
  if (kty === 2 && alg === -7 && m.get(-1) === 1) jwk = { kty: 'EC', crv: 'P-256', x: b64u(m.get(-2)), y: b64u(m.get(-3)) };
  else if (kty === 3 && alg === -257) jwk = { kty: 'RSA', n: b64u(m.get(-1)), e: b64u(m.get(-2)) };
  else throw new Error('unsupported key type (use ES256 or RS256)');
  return { alg, pub: crypto.createPublicKey({ key: jwk, format: 'jwk' }).export({ type: 'spki', format: 'der' }).toString('base64') };
}

function checkClient(raw, type, challenge, origin) {
  const c = JSON.parse(raw.toString('utf8'));
  if (c.type !== type) throw new Error('wrong ceremony type');
  if (!eq(c.challenge || '', challenge)) throw new Error('challenge mismatch');
  if (c.origin !== origin) throw new Error('origin mismatch');
  if (c.crossOrigin === true) throw new Error('cross-origin request refused');
}
function checkAuth(ad, rpId) {
  if (!eq(ad.rpIdHash.toString('hex'), sha(rpId).toString('hex'))) throw new Error('relying party mismatch');
  if (!(ad.flags & 0x01)) throw new Error('user presence missing');
  if (!(ad.flags & 0x04)) throw new Error('biometric / screen-lock verification missing');
}

export function verifyRegistration({ body, challenge, origin, rpId }) {
  checkClient(Buffer.from(String(body.clientDataJSON), 'base64url'), 'webauthn.create', challenge, origin);
  const att = cbor(Buffer.from(String(body.attestationObject), 'base64url')).value;
  const ad = parseAuthData(att.get('authData'));
  checkAuth(ad, rpId);
  if (!ad.cred) throw new Error('no credential in response');
  const credId = b64u(ad.cred.id);
  if (body.id !== credId) throw new Error('credential id mismatch');
  const { pub, alg } = coseToSpki(ad.cred.cose);
  return { credId, pub, alg, counter: ad.counter };
}

/** Returns the new signature counter. Throws on any failure. */
export function verifyAssertion({ body, challenge, origin, rpId, pub, storedCounter }) {
  const cdRaw = Buffer.from(String(body.clientDataJSON), 'base64url');
  checkClient(cdRaw, 'webauthn.get', challenge, origin);
  const adBuf = Buffer.from(String(body.authenticatorData), 'base64url'), ad = parseAuthData(adBuf);
  checkAuth(ad, rpId);
  const key = crypto.createPublicKey({ key: Buffer.from(pub, 'base64'), format: 'der', type: 'spki' });
  if (!crypto.verify('sha256', Buffer.concat([adBuf, sha(cdRaw)]), key, Buffer.from(String(body.signature), 'base64url'))) throw new Error('bad signature');
  if ((ad.counter || storedCounter) && ad.counter <= storedCounter) throw new Error('signature counter did not increase (cloned or replayed)');
  return ad.counter;
}
