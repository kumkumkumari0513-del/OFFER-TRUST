# OfferTrust API

All responses: `{ "ok": true, "data": ... }` or `{ "ok": false, "error": "..." }`.
Auth uses an HttpOnly, SameSite=Strict cookie (`ot_sid`). Every state-changing request while logged in must send the header `X-CSRF-Token` (returned by `/api/auth/login` and `/api/auth/me`).

| Method | Path | Role | Purpose |
|---|---|---|---|
| GET | /api/health | public | Liveness |
| POST | /api/auth/register | public | `{role: candidate\|hr, name, email, password, company?}` (HR needs admin approval) |
| POST | /api/auth/login | public | `{role, email, password, totp?}` returns `csrfToken` |
| GET | /api/auth/me | any | Current user |
| POST | /api/auth/logout | any | Ends session |
| POST | /api/auth/change-password | any | `{current, next}`; revokes other sessions |
| POST | /api/auth/2fa/enroll, /confirm | admin | TOTP enrolment (`otpauthUri`, then `{code}`) |
| POST | /api/auth/passkey/register/options, /register/verify | any (logged in) | Enrol fingerprint / face / device lock (WebAuthn passkey) |
| POST | /api/auth/passkey/login/options, /login/verify | public | Passwordless sign-in `{challengeId, id, role?, clientDataJSON, authenticatorData, signature}` |
| GET/DELETE | /api/auth/passkeys(/:id) | any | List / remove own passkeys |
| POST | /api/offers | candidate | `{company, role, salary, hrEmail, date, text?, fileBase64?, mime?}` |
| GET | /api/offers?page&size&status | any | Own offers (candidate), company offers (approved HR), all (admin) |
| GET | /api/offers/:id | owner/HR of company/admin | Offer + indicators |
| GET | /api/offers/:id/document | owner/HR of company/admin | Download stored file |
| POST | /api/offers/:id/decision | hr | `{decision: yes\|no}` (verified company + approved HR only) |
| POST/GET | /api/fraud-reports | candidate (GET also admin) | File / list complaints |
| GET | /api/admin/users | admin | List users |
| POST | /api/admin/users/:id/approve | admin | Approve HR account |
| GET | /api/admin/companies | admin | List companies |
| POST | /api/admin/companies/:id/verify | admin | `{verified: bool}` |
| POST | /api/admin/offers/:id/status | admin | `{status, reason}` |
| POST | /api/admin/fraud-reports/:id/status | admin | `{status: Under Investigation\|Dismissed\|Confirmed, note}`; Confirmed needs prior investigation and creates a blacklist entry |
| GET/DELETE | /api/admin/blacklist(/:id) | admin | Confirmed blacklist |
| GET | /api/admin/audit, /audit/verify | admin | Audit log and hash-chain check |
| GET | /api/public/stats | public | Aggregate statistics |
| GET | /api/public/check/:id | public | Limited verification result (no private data) |
