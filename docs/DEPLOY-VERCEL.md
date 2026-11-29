# Deploy on Vercel only (no Render)

Frontend (`index.html`) and API (`api/[...path].js` + `backend/`) both run on Vercel. Data lives in Neon PostgreSQL; uploaded files are stored in the database (max 2 MB each), because Vercel's disk is temporary.

1. Push this folder to a GitHub repo.
2. vercel.com -> Add New -> Project -> import the repo. Framework preset: Other. Leave build settings empty.
3. In the project: Storage -> Create / Connect Database -> Neon (Postgres). This adds `DATABASE_URL` automatically.
4. Settings -> Environment Variables (Production):
   - `APP_SECRET` = output of `openssl rand -hex 32`
   - `ADMIN_EMAIL` = your admin email
   - `ADMIN_PASSWORD` = strong 12+ character password
   - `REQUIRE_ADMIN_2FA` = `true`
5. Deploy. Open `/api/health`; it should return `"db":"postgres"`. Tables are created on the first request.
6. Enrol admin 2FA with `/api/auth/2fa/enroll` and `/api/auth/2fa/confirm` (see docs/API.md).

Notes
- Rate limits and sessions are stored in the database, so they work across serverless instances.
- The Postgres adapter has not been run against a real Neon database yet; the same code is tested on SQLite. Check the first deployment carefully.
- The frontend does not call the API yet (it still stores data in the browser).
- Not available: email verification, password reset, OCR, ClamAV scanning (no scanner on Vercel; uploads are recorded as `not_scanned`).
