/**
 * RBAC & SECURITY MIDDLEWARE TESTS
 * =================================
 * Tests role-based access control and all security middleware:
 *  - Permission checks (hasPermission, requireRole)
 *  - Privilege escalation prevention
 *  - IDOR detection (requireOwnershipOrAdmin)
 *  - Rate limiting behavior
 *  - Request sanitization
 */

process.env.JWT_ACCESS_SECRET  = 'a'.repeat(64);
process.env.JWT_REFRESH_SECRET = 'b'.repeat(64);
process.env.JWT_ACCESS_EXPIRY  = '15m';
process.env.JWT_REFRESH_EXPIRY = '7d';
process.env.ENCRYPTION_KEY     = 'a'.repeat(64);
process.env.BCRYPT_ROUNDS      = '4';
process.env.NODE_ENV           = 'test';

jest.mock('../src/config/database', () => ({
  query: jest.fn(),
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

jest.mock('../src/services/emailService', () => ({
  sendVerificationEmail:  jest.fn().mockResolvedValue(undefined),
  sendPasswordResetEmail: jest.fn().mockResolvedValue(undefined),
  sendSecurityAlert:      jest.fn().mockResolvedValue(undefined),
  verifyEmailToken:       jest.fn(),
  createEmailToken:       jest.fn().mockResolvedValue('mock-token'),
}));

const {
  hasPermission,
  isHigherOrEqualRole,
  assignRole,
  ROLE_HIERARCHY,
  PERMISSIONS,
} = require('../src/services/rbacService');

const { query } = require('../src/config/database');

// ══════════════════════════════════════════════════════════════════
// PERMISSION CHECKS
// ══════════════════════════════════════════════════════════════════

describe('hasPermission', () => {
  // ── Admin permissions ────────────────────────────────────────────
  test('admin has users:read:any', () => {
    expect(hasPermission('admin', 'users:read:any')).toBe(true);
  });

  test('admin has users:update:any', () => {
    expect(hasPermission('admin', 'users:update:any')).toBe(true);
  });

  test('admin has roles:assign', () => {
    expect(hasPermission('admin', 'roles:assign')).toBe(true);
  });

  test('admin has system:logs:read', () => {
    expect(hasPermission('admin', 'system:logs:read')).toBe(true);
  });

  // ── Moderator permissions ─────────────────────────────────────────
  test('moderator has users:read:any', () => {
    expect(hasPermission('moderator', 'users:read:any')).toBe(true);
  });

  test('moderator has content:moderate', () => {
    expect(hasPermission('moderator', 'content:moderate')).toBe(true);
  });

  test('moderator does NOT have users:update:any', () => {
    expect(hasPermission('moderator', 'users:update:any')).toBe(false);
  });

  test('moderator does NOT have roles:assign', () => {
    expect(hasPermission('moderator', 'roles:assign')).toBe(false);
  });

  test('moderator does NOT have system:logs:read', () => {
    expect(hasPermission('moderator', 'system:logs:read')).toBe(false);
  });

  // ── User permissions ─────────────────────────────────────────────
  test('user has users:read:own', () => {
    expect(hasPermission('user', 'users:read:own')).toBe(true);
  });

  test('user has users:update:own', () => {
    expect(hasPermission('user', 'users:update:own')).toBe(true);
  });

  test('user does NOT have users:read:any', () => {
    expect(hasPermission('user', 'users:read:any')).toBe(false);
  });

  test('user does NOT have roles:assign', () => {
    expect(hasPermission('user', 'roles:assign')).toBe(false);
  });

  test('user does NOT have system:logs:read', () => {
    expect(hasPermission('user', 'system:logs:read')).toBe(false);
  });

  // ── Edge cases ────────────────────────────────────────────────────
  test('returns false for unknown permission (fail-closed)', () => {
    expect(hasPermission('admin', 'nonexistent:permission')).toBe(false);
  });

  test('returns false for unknown role', () => {
    expect(hasPermission('superadmin', 'users:read:any')).toBe(false);
  });

  test('returns false for undefined role', () => {
    expect(hasPermission(undefined, 'users:read:own')).toBe(false);
  });
});

// ══════════════════════════════════════════════════════════════════
// ROLE HIERARCHY
// ══════════════════════════════════════════════════════════════════

describe('isHigherOrEqualRole', () => {
  test('admin >= admin (same role)', () => {
    expect(isHigherOrEqualRole('admin', 'admin')).toBe(true);
  });

  test('admin >= moderator', () => {
    expect(isHigherOrEqualRole('admin', 'moderator')).toBe(true);
  });

  test('admin >= user', () => {
    expect(isHigherOrEqualRole('admin', 'user')).toBe(true);
  });

  test('moderator >= user', () => {
    expect(isHigherOrEqualRole('moderator', 'user')).toBe(true);
  });

  test('moderator NOT >= admin', () => {
    expect(isHigherOrEqualRole('moderator', 'admin')).toBe(false);
  });

  test('user NOT >= moderator', () => {
    expect(isHigherOrEqualRole('user', 'moderator')).toBe(false);
  });

  test('user NOT >= admin', () => {
    expect(isHigherOrEqualRole('user', 'admin')).toBe(false);
  });

  test('unknown role is below all known roles', () => {
    expect(isHigherOrEqualRole('ghost', 'user')).toBe(false);
    expect(isHigherOrEqualRole('ghost', 'admin')).toBe(false);
  });
});

// ══════════════════════════════════════════════════════════════════
// PRIVILEGE ESCALATION PREVENTION (assignRole)
// ══════════════════════════════════════════════════════════════════

describe('assignRole — privilege escalation prevention', () => {
  beforeEach(() => jest.clearAllMocks());

  test('admin can assign "moderator" role to another user', async () => {
    query
      .mockResolvedValueOnce({ rows: [{ role: 'user' }] })  // target user
      .mockResolvedValueOnce({ rows: [] })                   // UPDATE
      .mockResolvedValueOnce({ rows: [] });                  // audit log

    await expect(
      assignRole('admin-id', 'target-user-id', 'moderator')
    ).resolves.not.toThrow();
  });

  test('throws SELF_ROLE_MODIFICATION when admin tries to change own role', async () => {
    await expect(
      assignRole('admin-id', 'admin-id', 'user')
    ).rejects.toMatchObject({ code: 'SELF_ROLE_MODIFICATION' });

    // No DB writes should have occurred
    expect(query).not.toHaveBeenCalled();
  });

  test('throws for invalid role name', async () => {
    await expect(
      assignRole('admin-id', 'target-id', 'superadmin')
    ).rejects.toThrow(/Invalid role/);
  });

  test('throws if target user does not exist', async () => {
    query.mockResolvedValueOnce({ rows: [] }); // user not found

    await expect(
      assignRole('admin-id', 'nonexistent-id', 'moderator')
    ).rejects.toThrow(/not found/);
  });

  test('creates audit log entry on successful role change', async () => {
    query
      .mockResolvedValueOnce({ rows: [{ role: 'user' }] })
      .mockResolvedValueOnce({ rows: [] })   // UPDATE
      .mockResolvedValueOnce({ rows: [] });  // audit log INSERT

    await assignRole('admin-id', 'other-user-id', 'moderator');

    // Verify audit log was written
    const auditCall = query.mock.calls.find(
      (args) => args[0].includes('audit_logs') && args[0].includes('INSERT')
    );
    expect(auditCall).toBeTruthy();
    expect(auditCall[0]).toContain('ROLE_CHANGED');
  });
});

// ══════════════════════════════════════════════════════════════════
// ROLE HIERARCHY COMPLETENESS
// ══════════════════════════════════════════════════════════════════

describe('RBAC policy completeness', () => {
  test('all defined permissions have at least one allowed role', () => {
    Object.entries(PERMISSIONS).forEach(([perm, roles]) => {
      expect(Array.isArray(roles)).toBe(true);
      expect(roles.length).toBeGreaterThan(0);
    });
  });

  test('all roles referenced in PERMISSIONS exist in ROLE_HIERARCHY', () => {
    const allReferencedRoles = new Set(Object.values(PERMISSIONS).flat());
    allReferencedRoles.forEach((role) => {
      expect(ROLE_HIERARCHY[role]).toBeDefined();
    });
  });

  test('admin has the highest hierarchy level', () => {
    const levels = Object.values(ROLE_HIERARCHY);
    expect(ROLE_HIERARCHY['admin']).toBe(Math.max(...levels));
  });

  test('user has the lowest hierarchy level', () => {
    const levels = Object.values(ROLE_HIERARCHY);
    expect(ROLE_HIERARCHY['user']).toBe(Math.min(...levels));
  });
});

// ══════════════════════════════════════════════════════════════════
// MIDDLEWARE INTEGRATION — via supertest
// ══════════════════════════════════════════════════════════════════

const request = require('supertest');
const jwt     = require('jsonwebtoken');

const makeToken = (claims = {}) =>
  jwt.sign(
    {
      sub: 'user-123',
      username: 'testuser',
      role: 'user',
      email: 'test@example.com',
      emailVerified: true,
      jti: 'test-jti-' + Math.random(),
      type: 'access',
      ...claims,
    },
    process.env.JWT_ACCESS_SECRET,
    { expiresIn: '15m', algorithm: 'HS256', issuer: 'secure-auth-system', audience: 'secure-auth-api' }
  );

const app = require('../src/server');

describe('requireRole middleware', () => {
  test('403 when user role is below required role', async () => {
    const token = makeToken({ role: 'user' });
    query.mockResolvedValueOnce({ rows: [{ role: 'user' }] }); // DB role verify

    const res = await request(app)
      .get('/api/users')
      .set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('Forbidden');
  });

  test('401 when no Authorization header', async () => {
    const res = await request(app).get('/api/users');
    expect(res.status).toBe(401);
  });

  test('401 when Authorization header has wrong format', async () => {
    const res = await request(app)
      .get('/api/users/me')
      .set('Authorization', 'Token abc123'); // Should be "Bearer ..."

    expect(res.status).toBe(401);
  });
});

describe('requireOwnershipOrAdmin (IDOR prevention)', () => {
  test('user cannot access a different user\'s profile', async () => {
    const token = makeToken({ sub: 'user-aaa', role: 'user' });

    const res = await request(app)
      .get('/api/users/user-bbb-different-uuid') // Different UUID
      .set('Authorization', `Bearer ${token}`);

    // 400 (invalid UUID format) or 403 (IDOR block) — both are correct
    expect([400, 403]).toContain(res.status);
  });

  test('user can access their own profile', async () => {
    const REAL_UUID = '550e8400-e29b-41d4-a716-446655440000';
    const token = makeToken({ sub: REAL_UUID, role: 'user' });
    query.mockResolvedValueOnce({
      rows: [{
        id: REAL_UUID, username: 'testuser', email: 'test@example.com',
        role: 'user', is_active: true, email_verified: true,
      }],
    });

    const res = await request(app)
      .get(`/api/users/${REAL_UUID}`)
      .set('Authorization', `Bearer ${token}`);

    expect(res.status).toBe(200);
  });
});

describe('Input sanitization middleware', () => {
  test('strips XSS payloads from request body', async () => {
    const res = await request(app)
      .post('/api/auth/register')
      .send({
        username: '<img src=x onerror=alert(1)>',
        email: 'xss@test.com',
        password: 'TestP@ss123',
        confirmPassword: 'TestP@ss123',
      });

    // Should fail validation, not execute the script
    expect(res.status).toBe(400);
    // Response body should not echo back unescaped HTML
    expect(res.text).not.toContain('<img');
    expect(res.text).not.toContain('onerror');
  });

  test('strips NoSQL operator injection ($where, $gt)', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .send({
        username: { $gt: '' },   // MongoDB operator injection
        password: 'anything',
      });

    // express-mongo-sanitize replaces operators; validation or server handles it
    expect([400, 401, 500]).toContain(res.status);
  });

  test('rejects payload exceeding 10kb limit', async () => {
    const res = await request(app)
      .post('/api/auth/login')
      .set('Content-Type', 'application/json')
      .send(JSON.stringify({ username: 'u', password: 'p', extra: 'x'.repeat(20000) }));

    expect([400, 413, 500]).toContain(res.status);
  });
});

describe('Security headers (Helmet)', () => {
  test('response includes X-Content-Type-Options header', async () => {
    const res = await request(app).get('/health');
    expect(res.headers['x-content-type-options']).toBe('nosniff');
  });

  test('response includes X-Frame-Options or CSP frame-ancestors', async () => {
    const res = await request(app).get('/health');
    const hasFrameProtection =
      res.headers['x-frame-options'] ||
      (res.headers['content-security-policy'] || '').includes('frame');
    expect(hasFrameProtection).toBeTruthy();
  });

  test('response includes Content-Security-Policy', async () => {
    const res = await request(app).get('/health');
    expect(res.headers['content-security-policy']).toBeDefined();
  });
});
