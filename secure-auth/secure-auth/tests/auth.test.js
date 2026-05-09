/**
 * AUTH CONTROLLER INTEGRATION TESTS
 * ===================================
 * Tests every auth flow end-to-end via supertest.
 * All external deps (DB, Redis, email, bcrypt) are mocked.
 * Each test uses a unique X-Forwarded-For IP so the shared
 * in-memory rate-limit store never fires across tests.
 */

// ── env vars BEFORE any module is loaded ──────────────────────────
process.env.JWT_ACCESS_SECRET   = 'a'.repeat(64);
process.env.JWT_REFRESH_SECRET  = 'b'.repeat(64);
process.env.JWT_ACCESS_EXPIRY   = '15m';
process.env.JWT_REFRESH_EXPIRY  = '7d';
process.env.BCRYPT_ROUNDS       = '4';
process.env.ENCRYPTION_KEY      = 'a'.repeat(64);
process.env.NODE_ENV            = 'test';
// Raise limits so the shared in-memory store never fires during tests
process.env.RATE_LIMIT_MAX_REQUESTS = '10000';
process.env.AUTH_RATE_LIMIT_MAX     = '10000';
process.env.LOCKOUT_MAX_ATTEMPTS    = '5';
process.env.LOCKOUT_DURATION_MINUTES= '30';

// ── mocks (hoisted by jest before imports) ────────────────────────
jest.mock('bcryptjs', () => ({
  hash:    jest.fn(async (pw)   => `$2b$04$mock_${String(pw).slice(0,8)}`),
  compare: jest.fn(async (pw, hash) =>
    !!hash && hash.includes(String(pw).slice(0, 8))),
}));

jest.mock('../src/config/database', () => ({
  query:    jest.fn(),
  getClient: jest.fn(),
  initializeDatabase: jest.fn().mockResolvedValue(undefined),
  pool: { end: jest.fn() },
}));

jest.mock('../src/config/redis', () => ({
  connectRedis:       jest.fn().mockResolvedValue(undefined),
  getRedis:           jest.fn().mockReturnValue(null),
  denylistToken:      jest.fn().mockResolvedValue(undefined),
  isTokenDenylisted:  jest.fn().mockResolvedValue(false),
  incrementRateLimit: jest.fn().mockResolvedValue(1),
  setLockout:         jest.fn().mockResolvedValue(undefined),
  isLockedOut:        jest.fn().mockResolvedValue(false),
  clearLockout:       jest.fn().mockResolvedValue(undefined),
}));

jest.mock('../src/services/emailService', () => ({
  sendVerificationEmail:  jest.fn().mockResolvedValue(undefined),
  sendPasswordResetEmail: jest.fn().mockResolvedValue(undefined),
  sendSecurityAlert:      jest.fn().mockResolvedValue(undefined),
  verifyEmailToken:       jest.fn(),
  createEmailToken:       jest.fn().mockResolvedValue('mockedtoken'),
}));

// ── imports ────────────────────────────────────────────────────────
const request = require('supertest');
const jwt     = require('jsonwebtoken');
const { query, getClient } = require('../src/config/database');
const { isLockedOut }      = require('../src/config/redis');
const { verifyEmailToken } = require('../src/services/emailService');

const app = require('../src/server');

// ── helpers ────────────────────────────────────────────────────────
let ipCounter = 1;
// Each call gets a fresh unique IP so rate-limit counters never overlap
const freshIp = () => {
  const n = ipCounter++;
  return `10.${Math.floor(n/65025) % 256}.${Math.floor(n/255) % 256}.${n % 255 || 1}`;
};

const makeAdminToken = () => jwt.sign(
  { sub: 'admin-id', username: 'admin', role: 'admin',
    email: 'admin@test.com', emailVerified: true,
    jti: `jti-${Date.now()}-${Math.random()}`, type: 'access' },
  process.env.JWT_ACCESS_SECRET,
  { expiresIn: '15m', algorithm: 'HS256',
    issuer: 'secure-auth-system', audience: 'secure-auth-api' }
);

const makeUserToken = (sub = 'user-123') => jwt.sign(
  { sub, username: 'testuser', role: 'user',
    email: 'test@example.com', emailVerified: true,
    jti: `jti-${Date.now()}-${Math.random()}`, type: 'access' },
  process.env.JWT_ACCESS_SECRET,
  { expiresIn: '15m', algorithm: 'HS256',
    issuer: 'secure-auth-system', audience: 'secure-auth-api' }
);

// Valid mock user returned by SELECT queries
const mockUser = {
  id: 'user-123',
  username: 'testuser',
  email: 'test@example.com',
  password_hash: '$2b$04$mock_SecureP@',  // matches bcrypt.compare mock (first 8 chars of password)
  role: 'user',
  is_active: true,
  email_verified: true,
  mfa_enabled: false,
  mfa_secret: null,
  mfa_backup_codes: null,
  failed_login_attempts: 0,
  locked_until: null,
};

// ══════════════════════════════════════════════════════════════════
// REGISTRATION
// ══════════════════════════════════════════════════════════════════
describe('POST /api/auth/register', () => {
  const validPayload = {
    username: 'newuser',
    email:    'newuser@example.com',
    password: 'SecureP@ss123!',
    confirmPassword: 'SecureP@ss123!',
  };

  beforeEach(() => jest.clearAllMocks());

  test('✅ registers a new user', async () => {
    const mockClient = {
      query: jest.fn()
        .mockResolvedValueOnce(undefined)   // BEGIN
        .mockResolvedValueOnce({ rows: [] }) // uniqueness check
        .mockResolvedValueOnce({ rows: [{ id: 'new-uuid', username: 'newuser', email: 'newuser@example.com' }] })
        .mockResolvedValueOnce({ rows: [] }) // audit log
        .mockResolvedValueOnce(undefined),  // COMMIT
      release: jest.fn(),
    };
    getClient.mockResolvedValue(mockClient);

    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send(validPayload);

    expect(res.status).toBe(201);
    expect(res.body.message).toMatch(/verify your email/i);
    expect(JSON.stringify(res.body)).not.toContain(validPayload.password);
  });

  test('❌ rejects password under 12 chars', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, password: 'Short1!', confirmPassword: 'Short1!' });
    expect(res.status).toBe(400);
  });

  test('❌ rejects missing special character', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, password: 'NoSpecial1234', confirmPassword: 'NoSpecial1234' });
    expect(res.status).toBe(400);
  });

  test('❌ rejects mismatched passwords', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, confirmPassword: 'Different1!!' });
    expect(res.status).toBe(400);
    expect(res.body.details[0].message).toMatch(/do not match/i);
  });

  test('❌ rejects invalid email', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, email: 'not-an-email' });
    expect(res.status).toBe(400);
  });

  test('❌ rejects reserved username "admin"', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, username: 'admin' });
    expect(res.status).toBe(400);
    expect(res.body.details[0].message).toMatch(/reserved/i);
  });

  test('❌ returns 409 for duplicate user', async () => {
    const mockClient = {
      query: jest.fn()
        .mockResolvedValueOnce(undefined)   // BEGIN
        .mockResolvedValueOnce({ rows: [{ id: 'existing' }] }) // uniqueness → taken
        .mockResolvedValueOnce(undefined),  // ROLLBACK
      release: jest.fn(),
    };
    getClient.mockResolvedValue(mockClient);

    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send(validPayload);
    expect(res.status).toBe(409);
    expect(res.body.message).toMatch(/username or email/i);
  });

  test('🛡️ rejects XSS in username field', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, username: '<script>alert(1)</script>' });
    expect(res.status).toBe(400);
    expect(res.text).not.toContain('<script>');
  });

  test('🛡️ rejects SQL injection in username', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .set('X-Forwarded-For', freshIp())
      .send({ ...validPayload, username: "'; DROP TABLE users;--" });
    expect(res.status).toBe(400);
  });
});

// ══════════════════════════════════════════════════════════════════
// LOGIN
// ══════════════════════════════════════════════════════════════════
describe('POST /api/auth/login', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    isLockedOut.mockResolvedValue(false);
  });

  test('✅ login with correct credentials returns tokens', async () => {
    query
      .mockResolvedValueOnce({ rows: [mockUser] })  // SELECT user
      .mockResolvedValueOnce({ rows: [] })           // UPDATE last_login
      .mockResolvedValueOnce({ rows: [{ id: 'rt-1' }] }) // INSERT refresh_token
      .mockResolvedValueOnce({ rows: [] });          // INSERT audit_log

    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'testuser', password: 'SecureP@ss123!' });

    expect(res.status).toBe(200);
    expect(res.body.accessToken).toBeDefined();
    expect(res.body.user.username).toBe('testuser');
    // Refresh token must be in an httpOnly cookie, not the body
    const cookies = res.headers['set-cookie'] || [];
    expect(cookies.some(c => c.includes('refreshToken') && c.includes('HttpOnly'))).toBe(true);
    // Sensitive fields must never appear in response
    expect(JSON.stringify(res.body)).not.toContain('password_hash');
    expect(JSON.stringify(res.body)).not.toContain('mfa_secret');
  });

  test('❌ rejects wrong password', async () => {
    query
      .mockResolvedValueOnce({ rows: [mockUser] })  // SELECT user
      .mockResolvedValueOnce({ rows: [{ failed_login_attempts: 1 }] }); // record failure

    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'testuser', password: 'WrongPassword1!' });

    expect(res.status).toBe(401);
    expect(res.body.message).toMatch(/invalid username or password/i);
  });

  test('❌ non-existent user returns same error as wrong password (enumeration prevention)', async () => {
    query.mockResolvedValueOnce({ rows: [] }); // user not found

    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'ghost_user_xyz', password: 'Anything1!!' });

    expect(res.status).toBe(401);
    expect(res.body.message).toMatch(/invalid username or password/i);
  });

  test('❌ rejects locked account with same generic message', async () => {
    isLockedOut.mockResolvedValue(true);
    query.mockResolvedValueOnce({ rows: [mockUser] }); // SELECT user

    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'testuser', password: 'SecureP@ss123!' });

    expect(res.status).toBe(401);
    // Must NOT say "locked" — that reveals account existence
    expect(res.body.message).toMatch(/invalid username or password/i);
  });

  test('❌ rejects deactivated account', async () => {
    query.mockResolvedValueOnce({ rows: [{ ...mockUser, is_active: false }] });

    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'testuser', password: 'SecureP@ss123!' });

    expect(res.status).toBe(401);
  });

  test('🔒 returns mfaRequired:true when MFA enabled and no code sent', async () => {
    query.mockResolvedValueOnce({ rows: [{ ...mockUser, mfa_enabled: true }] });

    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'testuser', password: 'SecureP@ss123!' });

    expect(res.status).toBe(200);
    expect(res.body.mfaRequired).toBe(true);
  });
});

// ══════════════════════════════════════════════════════════════════
// PROTECTED ROUTES — authentication enforcement
// ══════════════════════════════════════════════════════════════════
describe('Protected routes', () => {
  beforeEach(() => jest.clearAllMocks());

  test('❌ no token → 401', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('X-Forwarded-For', freshIp());
    expect(res.status).toBe(401);
  });

  test('❌ malformed token → 401', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', 'Bearer not.a.real.jwt');
    expect(res.status).toBe(401);
  });

  test('❌ expired token → 401 with TOKEN_EXPIRED code', async () => {
    const expired = jwt.sign(
      { sub: 'u', jti: 'j', type: 'access' },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: '-1s', algorithm: 'HS256',
        issuer: 'secure-auth-system', audience: 'secure-auth-api' }
    );
    const res = await request(app)
      .get('/api/users/me')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${expired}`);
    expect(res.status).toBe(401);
    expect(res.body.code).toBe('TOKEN_EXPIRED');
  });

  test('✅ valid token → 200 with profile', async () => {
    query.mockResolvedValueOnce({ rows: [mockUser] });

    const res = await request(app)
      .get('/api/users/me')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${makeUserToken()}`);

    expect(res.status).toBe(200);
    expect(res.body.user.username).toBe('testuser');
  });

  test('🛡️ alg:none JWT attack → 401', async () => {
    const header  = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({
      sub: 'attacker', role: 'admin', jti: 'x',
      iss: 'secure-auth-system', aud: 'secure-auth-api',
      exp: Math.floor(Date.now() / 1000) + 3600,
    })).toString('base64url');

    const res = await request(app)
      .get('/api/users/me')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${header}.${payload}.`);
    expect(res.status).toBe(401);
  });
});

// ══════════════════════════════════════════════════════════════════
// RBAC — role enforcement
// ══════════════════════════════════════════════════════════════════
describe('RBAC enforcement', () => {
  beforeEach(() => jest.clearAllMocks());

  test('❌ user role cannot access admin endpoint', async () => {
    query.mockResolvedValueOnce({ rows: [{ role: 'user' }] }); // DB role verify

    const res = await request(app)
      .get('/api/users')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${makeUserToken()}`);
    expect(res.status).toBe(403);
  });

  test('✅ admin role can access admin endpoint', async () => {
    query
      .mockResolvedValueOnce({ rows: [{ role: 'admin' }] }) // DB role verify (requireRole)
      .mockResolvedValueOnce({ rows: [] })                   // audit_logs INSERT (requirePermission)
      .mockResolvedValueOnce({ rows: [] });                  // list users SELECT

    const res = await request(app)
      .get('/api/users')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${makeAdminToken()}`);
    expect(res.status).toBe(200);
  });

  test('❌ IDOR — user cannot access different user\'s profile', async () => {
    const token = makeUserToken('aaaaaaaa-0000-4000-a000-000000000001');

    const res = await request(app)
      .get('/api/users/bbbbbbbb-0000-4000-a000-000000000002')
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${token}`);
    expect(res.status).toBe(403);
  });

  test('✅ user can access their own profile by UUID', async () => {
    const UUID = '550e8400-e29b-41d4-a716-446655440000';
    query.mockResolvedValueOnce({ rows: [{ ...mockUser, id: UUID }] });

    const res = await request(app)
      .get(`/api/users/${UUID}`)
      .set('X-Forwarded-For', freshIp())
      .set('Authorization', `Bearer ${makeUserToken(UUID)}`);
    expect(res.status).toBe(200);
  });
});

// ══════════════════════════════════════════════════════════════════
// PASSWORD RESET
// ══════════════════════════════════════════════════════════════════
describe('Password reset flow', () => {
  beforeEach(() => jest.clearAllMocks());

  test('✅ forgot-password returns same message whether email exists or not', async () => {
    // email exists
    query.mockResolvedValueOnce({ rows: [{ id: 'u1', email: 'real@example.com' }] });
    const r1 = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', freshIp())
      .send({ email: 'real@example.com' });

    // email not found
    query.mockResolvedValueOnce({ rows: [] });
    const r2 = await request(app)
      .post('/api/auth/forgot-password')
      .set('X-Forwarded-For', freshIp())
      .send({ email: 'nobody@nowhere.example' });

    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    expect(r1.body.message).toBe(r2.body.message);
  });

  test('❌ invalid reset token returns 400', async () => {
    verifyEmailToken.mockResolvedValueOnce(null);

    const res = await request(app)
      .post('/api/auth/reset-password')
      .set('X-Forwarded-For', freshIp())
      .send({
        token: 'a'.repeat(64),
        password: 'NewSecureP@ss123!',
        confirmPassword: 'NewSecureP@ss123!',
      });
    expect(res.status).toBe(400);
    expect(res.body.error).toMatch(/invalid or expired/i);
  });
});

// ══════════════════════════════════════════════════════════════════
// SECURITY HEADERS & INPUT GUARDS
// ══════════════════════════════════════════════════════════════════
describe('Security hardening', () => {
  test('🛡️ Helmet sets X-Content-Type-Options: nosniff', async () => {
    const res = await request(app)
      .get('/health')
      .set('X-Forwarded-For', freshIp());
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  test('🛡️ Content-Security-Policy header present', async () => {
    const res = await request(app)
      .get('/health')
      .set('X-Forwarded-For', freshIp());
    expect(res.headers['content-security-policy']).toBeDefined();
  });

  test('🛡️ X-Powered-By header removed', async () => {
    const res = await request(app)
      .get('/health')
      .set('X-Forwarded-For', freshIp());
    expect(res.headers['x-powered-by']).toBeUndefined();
  });

  test('🛡️ oversized payload rejected (DoS prevention)', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .set('Content-Type', 'application/json')
      .send('{"username":"a","password":"' + 'x'.repeat(20000) + '"}');
    expect([400, 413, 500]).toContain(res.status);
  });

  test('🛡️ password never echoed in any error response', async () => {
    query.mockResolvedValueOnce({ rows: [] });
    const secret = 'MyVerySecr3tP@ss!';
    const res = await request(app)
      .post('/api/auth/login')
      .set('X-Forwarded-For', freshIp())
      .send({ username: 'nobody', password: secret });
    expect(res.text).not.toContain(secret);
  });

  test('🛡️ CORS rejects untrusted origin', async () => {
    const res = await request(app)
      .get('/health')
      .set('Origin', 'https://evil-attacker.com')
      .set('X-Forwarded-For', freshIp());
    const allowOrigin = res.headers['access-control-allow-origin'];
    expect(allowOrigin).not.toBe('*');
    expect(allowOrigin).not.toBe('https://evil-attacker.com');
  });
});
