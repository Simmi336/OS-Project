# 🔐 Secure Auth System

A production-grade authentication system built with Node.js, PostgreSQL, and Redis.  
Implements MFA, RBAC, refresh token rotation, and protection against the OWASP Top 10.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  CLIENT                                                             │
│  Access token → memory only  |  Refresh token → httpOnly cookie    │
└──────────────────────────┬──────────────────────────────────────────┘
                           │ HTTPS / TLS 1.3
┌──────────────────────────▼──────────────────────────────────────────┐
│  NGINX (reverse proxy + rate limiting)                              │
└──────────────────────────┬──────────────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────────────┐
│  NODE.JS / EXPRESS                                                  │
│                                                                     │
│  Middleware stack (in order):                                       │
│  Helmet → CORS → Rate limiter → Body limit → mongoSanitize         │
│  → xss-clean → HPP → JWT verify → Denylist → RBAC → Validate      │
│                                                                     │
│  Controllers: auth · user · session · admin                         │
│  Services:    token · mfa · rbac · email · jobs                    │
│  Models:      user · session · audit (immutable append-only)       │
└──────┬───────────────────────────────────────┬───────────────────────┘
       │ Parameterized SQL                      │ HMAC key lookup
┌──────▼───────────┐                  ┌─────────▼──────────┐
│   PostgreSQL     │                  │      Redis          │
│  users           │                  │  JWT denylist       │
│  refresh_tokens  │                  │  Rate limit buckets │
│  email_tokens    │                  │  Account lockout    │
│  audit_logs      │                  └────────────────────┘
│  roles/perms     │
└──────────────────┘
```

---

## Quick Start

```bash
# 1. Clone and install
git clone <repo>
cd secure-auth
npm install

# 2. Configure environment
cp .env.example .env
# Edit .env — generate secrets with:
node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"

# 3. Start infrastructure
docker-compose up -d postgres redis

# 4. Run (schema auto-created on first start)
npm run dev

# 5. Verify
curl http://localhost:3000/health
```

---

## Project Structure

```
secure-auth/
├── src/
│   ├── config/
│   │   ├── database.js        — PostgreSQL pool, schema init, parameterized query helper
│   │   └── redis.js           — JWT denylist, rate limit helpers, account lockout
│   │
│   ├── utils/
│   │   ├── crypto.js          — bcrypt · AES-256-GCM · HMAC-SHA256 · safeCompare
│   │   └── logger.js          — Winston · structured JSON · sanitized security events
│   │
│   ├── models/
│   │   ├── userModel.js       — All user DB operations (field-whitelisted, SQL-safe)
│   │   ├── sessionModel.js    — Refresh token lifecycle, anomaly detection
│   │   └── auditModel.js      — Immutable audit trail, security event queries
│   │
│   ├── services/
│   │   ├── tokenService.js    — JWT generation/verification · refresh rotation · denylist
│   │   ├── mfaService.js      — TOTP setup/verify · backup codes · AES-encrypted secrets
│   │   ├── rbacService.js     — Permission checks · role hierarchy · privilege escalation prevention
│   │   ├── emailService.js    — Verification · password reset · security alerts
│   │   └── jobService.js      — Scheduled: token cleanup · IP scanner · lockout expiry
│   │
│   ├── middleware/
│   │   ├── auth.js            — authenticate · requireRole · requirePermission · IDOR guard · rate limits
│   │   └── validation.js      — express-validator schemas for every endpoint
│   │
│   ├── controllers/
│   │   ├── authController.js  — register · login · refresh · logout · MFA · password reset
│   │   ├── userController.js  — profile · changePassword · admin user management
│   │   ├── sessionController.js — active sessions · anomaly detection · per-device revoke
│   │   └── adminController.js — security dashboard · suspicious IPs · force-unlock/logout
│   │
│   ├── routes/index.js        — All routes with full middleware chains
│   └── server.js              — Express app, Helmet, CORS, body limits, error handler
│
├── tests/
│   ├── crypto.test.js         — 51 tests: all crypto primitives
│   ├── tokenService.test.js   — 22 tests: JWT, refresh rotation, theft detection
│   ├── rbac.test.js           — 27 tests: permissions, privilege escalation, IDOR, headers
│   ├── auth.test.js           — 50 tests: full auth flows via supertest
│   └── pentest.js             — 13 live security checks (run against staging)
│
├── client/
│   └── authClient.js          — Reference JS SDK (memory-only tokens, silent refresh)
│
├── docs/
│   ├── PAM_INTEGRATION.md     — OS-level auth, buffer overflow prevention, AppArmor
│   └── DEPLOYMENT_HARDENING.md— Nginx, PostgreSQL, Redis, systemd, monitoring, backups
│
├── .github/workflows/
│   └── ci-cd.yml              — lint → test → npm audit → CodeQL → Trivy → deploy
│
├── Dockerfile                 — Multi-stage, non-root user, health check
├── docker-compose.yml         — API + Postgres + Redis with isolated networks
└── .env.example               — All required vars with documentation
```

---

## API Reference

### Authentication — `/api/auth`

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/register` | — | Register + send email verification |
| POST | `/login` | — | Login (returns MFA challenge if needed) |
| POST | `/refresh` | cookie | Rotate refresh token, get new access token |
| GET  | `/verify-email?token=` | — | Consume email verification link |
| POST | `/forgot-password` | — | Send reset email (no user enumeration) |
| POST | `/reset-password` | — | Consume reset token, update password |
| POST | `/logout` | JWT | Revoke current session |
| POST | `/logout-all` | JWT | Revoke all sessions across devices |
| POST | `/mfa/setup` | JWT | Generate TOTP secret + QR code |
| POST | `/mfa/confirm` | JWT | Verify code → enable MFA |
| DELETE | `/mfa` | JWT | Disable MFA (requires password + current code) |

### User — `/api/users`

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/me` | JWT | Own profile |
| PATCH | `/me` | JWT | Update email |
| POST | `/me/change-password` | JWT | Change password (revokes all sessions) |
| GET | `/` | JWT+Admin | Paginated user list |
| GET | `/:id` | JWT+Own/Admin | User by ID (IDOR-safe) |
| PATCH | `/:id/role` | JWT+Admin | Change role (audit-logged) |
| PATCH | `/:id/toggle-active` | JWT+Admin | Activate / deactivate |

### Sessions — `/api/sessions`

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/` | JWT | List active sessions with device info |
| GET | `/count` | JWT | Active session count |
| GET | `/anomalies` | JWT | IP anomaly report + recent security events |
| DELETE | `/` | JWT | Revoke all except current |
| DELETE | `/:id` | JWT | Revoke a specific device session |

### Admin — `/api/admin`

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/stats` | Admin | Security score, user stats, event summary |
| GET | `/security-feed` | Admin | Live security event stream |
| GET | `/suspicious-ips` | Admin | IPs with excessive failures |
| GET | `/users` | Admin | Search/filter users |
| POST | `/users/:id/force-unlock` | Admin | Unlock locked account |
| POST | `/users/:id/force-logout` | Admin | Revoke all user sessions |
| POST | `/maintenance/token-cleanup` | Admin | Run token cleanup on demand |

---

## Security Features

### Password Security
- **bcrypt** (bcryptjs) with configurable rounds (default 12 ≈ 250ms)
- Minimum 12 characters, requires upper + lower + digit + special
- Max 128 characters (prevents DoS via long inputs)
- Password never stored or logged in plaintext, never echoed in responses
- `safeCompare` (crypto.timingSafeEqual) prevents timing-based enumeration

### Token Architecture
- **Access token**: JWT HS256, 15-minute TTL, stored in memory only
- **Refresh token**: 384-bit opaque random, hashed (HMAC-SHA256) before DB storage, httpOnly cookie
- **Token rotation**: every refresh issues a new token, revokes the old one
- **Theft detection**: token family tracking — reuse of a rotated token revokes the entire family
- **Revocation**: Redis denylist for access tokens (TTL matches remaining token lifetime)

### MFA
- TOTP (RFC 6238) compatible with Google Authenticator, Authy, Microsoft Authenticator
- Secrets encrypted at rest with AES-256-GCM before storage
- 10 single-use backup codes (hashed, shown only once)
- Requires password + current TOTP to disable (prevents social engineering)

### Attack Prevention

| Attack | Mitigation |
|--------|-----------|
| SQL Injection | Parameterized queries everywhere; `express-mongo-sanitize` strips operators |
| XSS | `xss-clean` middleware; Helmet CSP (`script-src 'self'`); input sanitization |
| CSRF | `SameSite=strict` cookie; CORS allowlist; no wildcard origins |
| Brute Force | Rate limit 10 req/15min on auth; account lockout after 5 failures |
| User Enumeration | Constant-time bcrypt runs even for non-existent users; identical error messages |
| JWT Attacks | HS256 pinned (rejects alg:none, RS256 confusion); issuer+audience verified; denylist |
| Privilege Escalation | DB role re-fetch on sensitive ops; self-role-change blocked; full audit trail |
| IDOR | `requireOwnershipOrAdmin` middleware on all user-scoped routes |
| Session Hijacking | httpOnly cookies; short-lived access tokens; rotation; revocation |
| DoS | 10kb body limit; HPP duplicate-param stripping; global + per-route rate limits |
| Buffer Overflow | V8 memory-safe; 128-char password cap; input length limits pre-native-code |
| Secrets Leakage | Tokens hashed before storage; `winston` sanitizes sensitive fields in logs |

---

## Running Tests

```bash
# Unit + integration tests (all 150 tests)
npm test

# With coverage report
npm run test -- --coverage

# Individual suites
npx jest tests/crypto.test.js      # 51 cryptographic primitive tests
npx jest tests/tokenService.test.js # 22 JWT + refresh rotation tests
npx jest tests/rbac.test.js        # 27 RBAC + security middleware tests
npx jest tests/auth.test.js        # 50 end-to-end auth flow tests

# Live penetration tests (against running server)
BASE_URL=http://localhost:3000 node tests/pentest.js
```

---

## Docker

```bash
# Development (with hot reload)
docker-compose up

# Production build
docker build --target production -t secure-auth:latest .
docker run -p 3000:3000 --env-file /run/secrets/secure-auth.env secure-auth:latest
```

---

## Environment Variables

See `.env.example` for all variables with documentation.  
**Never commit `.env` files.** Use a secrets manager in production.

Key variables:

| Variable | Description |
|----------|-------------|
| `JWT_ACCESS_SECRET` | 64-byte hex (512-bit) — generate with `crypto.randomBytes(64).toString('hex')` |
| `JWT_REFRESH_SECRET` | 64-byte hex — separate from access secret |
| `ENCRYPTION_KEY` | 32-byte hex (256-bit) — for AES-256-GCM (MFA secrets) |
| `BCRYPT_ROUNDS` | Cost factor (default 12, recalibrate annually) |
| `LOCKOUT_MAX_ATTEMPTS` | Failed login attempts before lockout (default 5) |
| `LOCKOUT_DURATION_MINUTES` | Lockout duration (default 30) |
| `AUTH_RATE_LIMIT_MAX` | Max auth attempts per window (default 10/15min) |

---

## CI/CD Pipeline

```
Push → Lint → Test + Coverage → npm audit → CodeQL SAST
     → Docker build → Trivy scan → Push image → Deploy (main + approval)
```

See `.github/workflows/ci-cd.yml` for full configuration.

---

## OS Integration (PAM)

See `docs/PAM_INTEGRATION.md` for integrating with Linux PAM for:
- Enterprise Active Directory / LDAP authentication
- System account unification (same credentials for SSH + web)
- Buffer overflow prevention at the native layer
- AppArmor confinement profiles

---

## License

MIT — See LICENSE file.
