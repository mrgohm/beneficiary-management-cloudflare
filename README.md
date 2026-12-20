# Beneficiary Management System — Cloudflare starter

A new Cloudflare Workers + D1 implementation with Gmail API OTP authentication, Google Drive uploads, role-based API access, correction-field allowlisting, verification/approval workflow, audit logs, and table-level CSV/JSON/XLSX exports.

## 1. Requirements

- Node.js 20 or later
- Cloudflare account with Workers and D1
- Google Cloud project with Gmail API and Google Drive API enabled
- A Google account authorized to send portal OTP emails and store uploaded documents

## 2. Install and create D1

```powershell
npm install
npx wrangler login
npx wrangler d1 create beneficiary-management-db
```

Copy the returned `database_id` into `wrangler.jsonc`, replacing `REPLACE_WITH_YOUR_D1_DATABASE_ID`.

Apply migration locally, then remotely:

```powershell
npm run db:migrate:local
npm run db:migrate:remote
```

## 3. Configure secrets

Create OAuth credentials in Google Cloud. Configure a refresh token that has the Gmail send and Drive file scopes. Do not put secrets in `wrangler.jsonc`, source code, ZIP files, or Git.

```powershell
npx wrangler secret put SESSION_SECRET
npx wrangler secret put GOOGLE_CLIENT_ID
npx wrangler secret put GOOGLE_CLIENT_SECRET
npx wrangler secret put GOOGLE_REFRESH_TOKEN
npx wrangler secret put GMAIL_SENDER
```

`GMAIL_SENDER` is the authorized Gmail address. `GOOGLE_DRIVE_ROOT_FOLDER_ID` is a private Drive folder ID set in `wrangler.jsonc`. Create district subfolders in Drive and set optional Worker vars named `DRIVE_FOLDER_<DISTRICT_NAME_NORMALIZED>` to each folder ID. If a district-specific folder variable is absent, the root folder is used.

## 4. Create the first administrator

After the remote migration, use the D1 console or Wrangler:

```sql
INSERT INTO Users(UserId,Email,DisplayName,Role,Districts,Status)
VALUES('usr-admin-001','admin@example.com','Portal Administrator','ADMIN','["*"]','ACTIVE');
```

Replace the email with the real administrator Gmail address. Do not use a public self-registration endpoint.

## 5. Run and deploy

```powershell
npm run dev
npm run deploy
```

Open the Worker URL. The first administrator signs in using email OTP.

## 6. Main API routes

- `POST /api/auth/request-otp` — send OTP to active registered user
- `POST /api/auth/verify-otp` — verify OTP and receive bearer token
- `GET /api/auth/me`, `POST /api/auth/logout`
- `GET /api/beneficiaries?page=1&limit=25&q=&district=`
- `POST /api/beneficiaries` — create a draft
- `GET /api/beneficiaries/:recordId`
- `POST /api/beneficiaries/:recordId/request-correction` — Verification role; body `{ "fields": ["MemberName"], "remarks": "..." }`
- `POST /api/corrections/:requestId/apply` — Update role; body `{ "values": {"MemberName":"Corrected name"}, "remarks":"..." }`. Worker accepts only fields selected by the verifier.
- `POST /api/beneficiaries/:recordId/verify` — Verification role; action `VERIFIED` or `RETURN`
- `POST /api/beneficiaries/:recordId/approve` — ADMIN only
- `POST /api/documents/upload` — multipart `recordId`, `documentType`, `file`
- `POST /api/data/:table/import-preview` — ADMIN-only CSV/JSON/XLSX validation and duplicate preview
- `GET /api/data/:table/export?format=csv|json|xlsx`
- `POST /api/admin/users` — create user
- `GET /api/admin/districts`, `GET /api/admin/audit`

## 7. Important production hardening before live beneficiary data

This is a deployable starter, not a certified production system. Before loading real personal data:
- Add formal security review, threat modelling, monitoring, backups, retention policy and incident response.
- Encrypt Aadhaar and other sensitive identifiers at application level; do not expose full Aadhaar in list APIs, logs, exports or error messages. Use a keyed HMAC index for duplicate detection rather than plaintext Aadhaar indexing.
- Configure Google OAuth with least-privilege scopes and a dedicated service account/user. Restrict Drive folder permissions; avoid public link sharing.
- Implement district folder provisioning and confirm each user's district-to-folder mapping.
- Add complete admin UI for user/role/district management and complete beneficiary create/edit/detail forms.
- Review import staging/commit limits, add row-level downloadable error reports and stronger retry/rollback handling, and expand the allowlisted tables only after reviewing their unique keys and required fields.
- Add institution-specific scoping and custom permission evaluation if the deployed role model needs more granular grants.
- Add pagination/filtering for exports and protect exports containing personal information.
- Review all role policies and state transitions with the business owner before production.

## 8. Data model

Migration `0001_initial.sql` creates the supplied core tables plus OTP/session, correction request, correction field, import/export, and approval history tables. `Users` is the login directory; `Institution_Users` is retained for institution-specific assignments. The starter uses `Users` for OTP login.
