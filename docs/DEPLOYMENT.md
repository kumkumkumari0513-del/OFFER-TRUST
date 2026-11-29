# Deployment

## 1. Local
```
node -v            # must be 22.13+
cp .env.example .env   # fill APP_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD
export $(grep -v '^#' .env | xargs) && NODE_ENV=development npm start
npm test
```
Open http://localhost:3000. No `npm install` needed: there are zero dependencies.

## 2. Docker
```
cp .env.example .env   # edit it
docker compose up -d --build
```
Data (SQLite DB and uploaded files) lives in the `offertrust-data` volume.

## 3. Render
Push to GitHub, then Render -> New -> Blueprint -> select the repo (`render.yaml`). Set `ADMIN_EMAIL` and `ADMIN_PASSWORD` when asked. A persistent disk requires a paid plan; without it data is lost on every deploy.

## 4. Any VPS
Run the Docker image behind Nginx/Caddy with HTTPS, set `TRUST_PROXY=1`, open only ports 80/443.

## Production checklist
- `APP_SECRET` is 32+ random characters and stored only in your host's secret manager.
- Log in as admin, enrol 2FA, then keep `REQUIRE_ADMIN_2FA=true`.
- Back up `/data` regularly (stop writes or use `sqlite3 .backup`), and test a restore.
- Run ClamAV (`CLAMD_HOST`) so uploads are scanned; otherwise they are stored as `not_scanned`.
- Serve only over HTTPS (cookies are `Secure` when `NODE_ENV=production`).

## Not implemented yet
Email verification and password reset (needs an SMTP provider), OCR, appeals, PostgreSQL (the backend uses SQLite via `node:sqlite`; the schema in `backend/src/db.js` is portable), and wiring the frontend to this API (the current `index.html` still stores data in the browser).
