# OfferTrust

A transparent, verified recruitment-offer portal: candidates, HR teams and admins verify offer letters, flag scams and keep an evidence-backed blacklist.

- `index.html` - front-end demo (stores data in the browser; not yet wired to the API)
- `backend/` + `api/` - Node.js 22 REST API (SQLite locally, Neon PostgreSQL on Vercel; scrypt, sessions, CSRF, TOTP 2FA, audit chain, upload validation, fraud rules)
- `docs/API.md`, `docs/DEPLOYMENT.md`, `docs/DEPLOY-VERCEL.md`

```
cp .env.example .env     # set APP_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD
npm test                 # 13 backend tests
npm start                # http://localhost:3000
```

## Fingerprint and face unlock
Uses WebAuthn passkeys: the device (Windows Hello, Touch ID, Face ID, Android) checks the biometric and OfferTrust stores only a public key. Needs https. Backend: `backend/src/webauthn.js` (set `WEBAUTHN_ORIGIN`). The front-end demo verifies locally in the browser.

## Status and limitations
- Backend tests: 13 API/security tests pass locally. No browser, load or accessibility testing has been done.
- Passwords use scrypt (built in), not Argon2id. Database is SQLite, not PostgreSQL.
- Email verification, password reset, OCR and appeals are not implemented. ClamAV scanning is implemented but untested against a real daemon.
- The front-end does not call the backend yet; the next step is replacing its local storage layer with `fetch` calls to `/api`.

Demo front-end admin login (browser-only demo): `admin@offertrust.demo` / `Admin-Demo-Pass-2026`. The real backend has no default admin; it is created from `ADMIN_EMAIL`/`ADMIN_PASSWORD`.

MIT licensed.
