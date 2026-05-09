/**
 * TOKEN SERVICE TESTS
 * ===================
 * Tests the dual-token (access + refresh) system including:
 *  - JWT generation and verification
 *  - Refresh token rotation
 *  - Theft detection via token family invalidation
 *  - Denylist enforcement on logout
 *  - Expiry handling
 */

process.env.JWT_ACCESS_SECRET  = 'a'.repeat(64);
process.env.JWT_REFRESH_SECRET = 'b'.repeat(64);
process.env.JWT_ACCESS_EXPIRY  = '15m';
process.env.JWT_REFRESH_EXPIRY = '7d';
process.env.ENCRYPTION_KEY     = 'a'.repeat(64);
process.env.BCRYPT_ROUNDS      = '4';
process.env.NODE_ENV           = 'test';

// ── Mocks ────────────────────────────────────────────────────────────────────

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
  setLockout:         jest.fn(),
  isLockedOut:        jest.fn().mockResolvedValue(false),
  clearLockout:       jest.fn(),
}));

const jwt = require('jsonwebtoken');
const { query } = require('../src/config/database');
const { isTokenDenylisted, denylistToken } = require('../src/config/redis');

const {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  rotateRefreshToken,
  revokeAllUserTokens,
  revokeAccessToken,
} = require('../src/services/tokenService');

// ── Helpers ───────────────────────────────────────────────────────────────────

const makeUser = (overrides = {}) => ({
  id: 'user-123',
  username: 'testuser',
  email: 'test@example.com',
  role: 'user',
  email_verified: true,
  is_active: true,
  mfa_enabled: false,
  ...overrides,
});

// ══════════════════════════════════════════════════════════════════
// ACCESS TOKEN GENERATION
// ══════════════════════════════════════════════════════════════════

describe('generateAccessToken', () => {
  test('returns a valid signed JWT string', () => {
    const token = generateAccessToken(makeUser());
    expect(typeof token).toBe('string');
    expect(token.split('.')).toHaveLength(3); // header.payload.signature
  });

  test('payload contains expected claims', () => {
    const user = makeUser();
    const token = generateAccessToken(user);
    const decoded = jwt.decode(token);

    expect(decoded.sub).toBe(user.id);
    expect(decoded.username).toBe(user.username);
    expect(decoded.role).toBe(user.role);
    expect(decoded.type).toBe('access');
    expect(decoded.jti).toBeTruthy(); // Unique token ID for denylist
    expect(decoded.iss).toBe('secure-auth-system');
    expect(decoded.aud).toBe('secure-auth-api');
  });

  test('each token has a unique jti', () => {
    const user = makeUser();
    const t1 = generateAccessToken(user);
    const t2 = generateAccessToken(user);
    const jti1 = jwt.decode(t1).jti;
    const jti2 = jwt.decode(t2).jti;
    expect(jti1).not.toBe(jti2);
  });

  test('token expires in ~15 minutes', () => {
    const token = generateAccessToken(makeUser());
    const { exp, iat } = jwt.decode(token);
    expect(exp - iat).toBe(900); // 15 min = 900 seconds
  });

  test('password_hash and mfa_secret never appear in payload', () => {
    const user = { ...makeUser(), password_hash: 'SECRET_HASH', mfa_secret: 'TOTP_SECRET' };
    const token = generateAccessToken(user);
    expect(token).not.toContain('SECRET_HASH');
    expect(token).not.toContain('TOTP_SECRET');
    const decoded = jwt.decode(token);
    expect(decoded.password_hash).toBeUndefined();
    expect(decoded.mfa_secret).toBeUndefined();
  });
});

// ══════════════════════════════════════════════════════════════════
// ACCESS TOKEN VERIFICATION
// ══════════════════════════════════════════════════════════════════

describe('verifyAccessToken', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    isTokenDenylisted.mockResolvedValue(false);
  });

  test('verifies a valid token and returns payload', async () => {
    const token = generateAccessToken(makeUser());
    const payload = await verifyAccessToken(token);
    expect(payload.sub).toBe('user-123');
    expect(payload.role).toBe('user');
  });

  test('throws TOKEN_EXPIRED for expired token', async () => {
    const token = jwt.sign(
      { sub: 'u', jti: 'j', type: 'access' },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: '-1s', algorithm: 'HS256', issuer: 'secure-auth-system', audience: 'secure-auth-api' }
    );
    await expect(verifyAccessToken(token)).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' });
  });

  test('throws TOKEN_INVALID for tampered signature', async () => {
    const token = generateAccessToken(makeUser());
    const tampered = token.slice(0, -5) + 'xxxxx';
    await expect(verifyAccessToken(tampered)).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
  });

  test('throws TOKEN_INVALID for token signed with wrong secret', async () => {
    const token = jwt.sign(
      { sub: 'u', jti: 'j', type: 'access' },
      'wrong_secret_entirely',
      { expiresIn: '15m', algorithm: 'HS256', issuer: 'secure-auth-system', audience: 'secure-auth-api' }
    );
    await expect(verifyAccessToken(token)).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
  });

  test('throws TOKEN_REVOKED for denylisted token', async () => {
    isTokenDenylisted.mockResolvedValue(true);
    const token = generateAccessToken(makeUser());
    await expect(verifyAccessToken(token)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' });
  });

  test('throws TOKEN_INVALID for wrong issuer', async () => {
    const token = jwt.sign(
      { sub: 'u', jti: 'j' },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: '15m', algorithm: 'HS256', issuer: 'evil-issuer', audience: 'secure-auth-api' }
    );
    await expect(verifyAccessToken(token)).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
  });

  test('throws TOKEN_INVALID for wrong audience', async () => {
    const token = jwt.sign(
      { sub: 'u', jti: 'j' },
      process.env.JWT_ACCESS_SECRET,
      { expiresIn: '15m', algorithm: 'HS256', issuer: 'secure-auth-system', audience: 'wrong-audience' }
    );
    await expect(verifyAccessToken(token)).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
  });

  test('rejects none algorithm (alg:none attack)', async () => {
    // Craft a token with alg:none — classic JWT attack
    const header  = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({ sub: 'admin', role: 'admin', jti: 'x' })).toString('base64url');
    const token   = `${header}.${payload}.`;
    await expect(verifyAccessToken(token)).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
  });
});

// ══════════════════════════════════════════════════════════════════
// REFRESH TOKEN ROTATION
// ══════════════════════════════════════════════════════════════════

describe('rotateRefreshToken', () => {
  beforeEach(() => jest.clearAllMocks());

  const futureDate = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000);

  const makeTokenRecord = (overrides = {}) => ({
    token_hash: 'hash123',
    user_id:    'user-123',
    username:   'testuser',
    email:      'test@example.com',
    role:       'user',
    is_active:  true,
    email_verified: true,
    mfa_enabled: false,
    family_id:  'family-abc',
    expires_at: futureDate,
    revoked:    false,
    ...overrides,
  });

  test('returns new access + refresh tokens on valid rotation', async () => {
    query
      .mockResolvedValueOnce({ rows: [makeTokenRecord()] })  // find token
      .mockResolvedValueOnce({ rows: [] })                   // revoke old
      .mockResolvedValueOnce({ rows: [{ id: 'new-token' }] }); // insert new

    const result = await rotateRefreshToken('raw_token_value', { ip: '1.2.3.4' });

    expect(result.accessToken).toBeTruthy();
    expect(result.refreshToken.token).toBeTruthy();
    expect(result.user.id).toBe('user-123');
  });

  test('throws TOKEN_INVALID when token not found in DB', async () => {
    query.mockResolvedValueOnce({ rows: [] }); // not found

    await expect(
      rotateRefreshToken('nonexistent_token')
    ).rejects.toMatchObject({ code: 'TOKEN_INVALID' });
  });

  test('detects token reuse — revokes entire family (theft detection)', async () => {
    // Token already revoked = someone is reusing a used token
    query
      .mockResolvedValueOnce({ rows: [makeTokenRecord({ revoked: true, family_id: 'fam-xyz' })] })
      .mockResolvedValueOnce({ rows: [] }); // revoke family

    await expect(
      rotateRefreshToken('reused_raw_token')
    ).rejects.toMatchObject({ code: 'TOKEN_REUSE_DETECTED' });

    // Verify the entire family was revoked
    const familyRevokeCall = query.mock.calls.find(
      (args) => args[0].includes('family_id')
    );
    expect(familyRevokeCall).toBeTruthy();
    expect(familyRevokeCall[1]).toContain('fam-xyz');
  });

  test('throws TOKEN_EXPIRED for past-expiry token', async () => {
    query.mockResolvedValueOnce({
      rows: [makeTokenRecord({ expires_at: new Date('2020-01-01') })],
    });

    await expect(
      rotateRefreshToken('expired_token')
    ).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' });
  });

  test('throws ACCOUNT_INACTIVE for deactivated user', async () => {
    query.mockResolvedValueOnce({
      rows: [makeTokenRecord({ is_active: false })],
    });

    await expect(
      rotateRefreshToken('any_token')
    ).rejects.toMatchObject({ code: 'ACCOUNT_INACTIVE' });
  });
});

// ══════════════════════════════════════════════════════════════════
// TOKEN REVOCATION
// ══════════════════════════════════════════════════════════════════

describe('revokeAccessToken', () => {
  beforeEach(() => jest.clearAllMocks());

  test('adds valid token jti to denylist with correct TTL', async () => {
    const token = generateAccessToken(makeUser());
    await revokeAccessToken(token);

    expect(denylistToken).toHaveBeenCalledTimes(1);
    const [jti, ttl] = denylistToken.mock.calls[0];
    expect(typeof jti).toBe('string');
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(900); // ≤ 15 min
  });

  test('does not throw for invalid/garbage token', async () => {
    await expect(revokeAccessToken('not.a.jwt')).resolves.not.toThrow();
  });

  test('does not throw for null/undefined', async () => {
    await expect(revokeAccessToken(null)).resolves.not.toThrow();
    await expect(revokeAccessToken(undefined)).resolves.not.toThrow();
  });
});

describe('revokeAllUserTokens', () => {
  test('issues UPDATE query for user refresh tokens', async () => {
    query.mockResolvedValueOnce({ rowCount: 3 });
    await revokeAllUserTokens('user-123');

    expect(query).toHaveBeenCalledWith(
      expect.stringMatching(/UPDATE refresh_tokens/i),
      expect.arrayContaining(['user-123'])
    );
  });
});
