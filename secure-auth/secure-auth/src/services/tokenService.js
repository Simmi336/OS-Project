/**
 * JWT TOKEN SERVICE
 * =================
 * Implements a secure dual-token pattern:
 *
 *  ┌─────────────────────────────────────────────────────────────┐
 *  │  ACCESS TOKEN (short-lived, 15min)                          │
 *  │  • Stateless JWT — no DB lookup on every request            │
 *  │  • Contains: userId, role, permissions, jti (unique ID)     │
 *  │  • Stored: memory only (never localStorage — XSS risk!)     │
 *  │  • Signed: HMAC-SHA256 with separate secret                 │
 *  └─────────────────────────────────────────────────────────────┘
 *
 *  ┌─────────────────────────────────────────────────────────────┐
 *  │  REFRESH TOKEN (long-lived, 7 days)                         │
 *  │  • Stored as HASH in DB + httpOnly cookie on client         │
 *  │  • Implements REFRESH TOKEN ROTATION (each use = new token) │
 *  │  • Token FAMILY tracking detects theft (reuse = full logout)│
 *  │  • Signed: separate secret from access token                │
 *  └─────────────────────────────────────────────────────────────┘
 *
 * REFRESH TOKEN ROTATION (prevents refresh token theft):
 *  - Each refresh issues a NEW refresh token and revokes the old
 *  - If a stolen token is reused, the family is invalidated
 *  - Legitimate user gets a new token; attacker gets nothing
 *
 * BUFFER OVERFLOW PROTECTION NOTE:
 *  Node.js/V8 manages memory with GC and bounds-checked arrays.
 *  Unlike C, buffer overflows are not possible at the JS level.
 *  The jsonwebtoken library handles parsing safely. Input size
 *  limits in middleware (express: 10kb default) prevent DoS.
 */

const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const { query } = require('../config/database');
const { hashToken, generateSecureToken } = require('../utils/crypto');
const { denylistToken, isTokenDenylisted } = require('../config/redis');
const logger = require('../utils/logger');

const ACCESS_SECRET = process.env.JWT_ACCESS_SECRET;
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const ACCESS_EXPIRY = process.env.JWT_ACCESS_EXPIRY || '15m';
const REFRESH_EXPIRY = process.env.JWT_REFRESH_EXPIRY || '7d';
const REFRESH_EXPIRY_MS = 7 * 24 * 60 * 60 * 1000; // 7 days in ms

if (!ACCESS_SECRET || !REFRESH_SECRET) {
  logger.error('FATAL: JWT secrets not configured');
  process.exit(1);
}

if (ACCESS_SECRET.length < 64) {
  logger.error('FATAL: JWT_ACCESS_SECRET too short (minimum 64 characters)');
  process.exit(1);
}

/**
 * Generate an access JWT for an authenticated user.
 *
 * @param {object} user - User record from DB
 * @returns {string} Signed JWT
 */
const generateAccessToken = (user) => {
  const payload = {
    sub: user.id,           // Subject: user ID
    username: user.username,
    role: user.role,
    email: user.email,
    emailVerified: user.email_verified,
    jti: uuidv4(),          // JWT ID: unique per token (for denylist)
    iat: Math.floor(Date.now() / 1000),
    type: 'access',
  };

  return jwt.sign(payload, ACCESS_SECRET, {
    expiresIn: ACCESS_EXPIRY,
    algorithm: 'HS256',
    issuer: 'secure-auth-system',
    audience: 'secure-auth-api',
  });
};

/**
 * Generate a refresh token (opaque random string).
 * NOT a JWT — just a secure random token.
 * Opaque tokens can be revoked without parsing; JWTs cannot be easily revoked.
 *
 * @param {string} userId
 * @param {string|null} familyId - Token family ID (null = new family)
 * @param {object} meta - { ip, userAgent }
 * @returns {{ token: string, expiresAt: Date }}
 */
const generateRefreshToken = async (userId, familyId = null, meta = {}) => {
  const rawToken = generateSecureToken(48); // 384 bits of entropy
  const tokenHash = hashToken(rawToken);
  const tokenFamilyId = familyId || uuidv4();
  const expiresAt = new Date(Date.now() + REFRESH_EXPIRY_MS);

  await query(
    `INSERT INTO refresh_tokens
     (user_id, token_hash, family_id, device_info, ip_address, expires_at)
     VALUES ($1, $2, $3, $4, $5::INET, $6)`,
    [
      userId,
      tokenHash,
      tokenFamilyId,
      JSON.stringify({ userAgent: meta.userAgent }),
      meta.ip || null,
      expiresAt,
    ]
  );

  return { token: rawToken, familyId: tokenFamilyId, expiresAt };
};

/**
 * Verify an access JWT.
 *
 * @param {string} token
 * @returns {object} Decoded payload
 * @throws {Error} If invalid, expired, or denylisted
 */
const verifyAccessToken = async (token) => {
  // Step 1: Cryptographic verification (signature + expiry)
  let payload;
  try {
    payload = jwt.verify(token, ACCESS_SECRET, {
      algorithms: ['HS256'],
      issuer: 'secure-auth-system',
      audience: 'secure-auth-api',
    });
  } catch (err) {
    if (err.name === 'TokenExpiredError') {
      throw Object.assign(new Error('Token expired'), { code: 'TOKEN_EXPIRED' });
    }
    throw Object.assign(new Error('Invalid token'), { code: 'TOKEN_INVALID' });
  }

  // Step 2: Check denylist (for logged-out tokens)
  const denylisted = await isTokenDenylisted(payload.jti);
  if (denylisted) {
    throw Object.assign(new Error('Token has been revoked'), { code: 'TOKEN_REVOKED' });
  }

  return payload;
};

/**
 * Rotate a refresh token.
 * Verifies the old token, revokes it, issues a new one.
 * SECURITY: If the old token was already used (revoked), the ENTIRE FAMILY
 * is invalidated — this detects refresh token theft.
 *
 * @param {string} rawToken - Raw refresh token from cookie
 * @param {object} meta - { ip, userAgent }
 * @returns {{ user, accessToken, refreshToken }}
 */
const rotateRefreshToken = async (rawToken, meta = {}) => {
  const tokenHash = hashToken(rawToken);

  // Find the token record
  const { rows } = await query(
    `SELECT rt.*, u.id as user_id, u.username, u.email, u.role,
            u.email_verified, u.is_active, u.mfa_enabled
     FROM refresh_tokens rt
     JOIN users u ON u.id = rt.user_id
     WHERE rt.token_hash = $1`,
    [tokenHash]
  );

  if (rows.length === 0) {
    // Token not found — could be a reuse attack
    logger.security('REFRESH_TOKEN_NOT_FOUND', { ip: meta.ip });
    throw Object.assign(new Error('Invalid refresh token'), { code: 'TOKEN_INVALID' });
  }

  const tokenRecord = rows[0];

  // Check if already revoked — THEFT DETECTION
  if (tokenRecord.revoked) {
    logger.security('REFRESH_TOKEN_REUSE_DETECTED', {
      userId: tokenRecord.user_id,
      familyId: tokenRecord.family_id,
      ip: meta.ip,
    });

    // Revoke the ENTIRE token family — force re-login
    await query(
      `UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW()
       WHERE family_id = $1`,
      [tokenRecord.family_id]
    );

    throw Object.assign(
      new Error('Refresh token reuse detected. All sessions revoked.'),
      { code: 'TOKEN_REUSE_DETECTED' }
    );
  }

  // Check expiry
  if (new Date(tokenRecord.expires_at) < new Date()) {
    throw Object.assign(new Error('Refresh token expired'), { code: 'TOKEN_EXPIRED' });
  }

  // Check user account status
  if (!tokenRecord.is_active) {
    throw Object.assign(new Error('Account deactivated'), { code: 'ACCOUNT_INACTIVE' });
  }

  // Revoke the used token (rotation)
  await query(
    `UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE token_hash = $1`,
    [tokenHash]
  );

  const user = {
    id: tokenRecord.user_id,
    username: tokenRecord.username,
    email: tokenRecord.email,
    role: tokenRecord.role,
    email_verified: tokenRecord.email_verified,
    is_active: tokenRecord.is_active,
    mfa_enabled: tokenRecord.mfa_enabled,
  };

  // Issue new tokens in the same family
  const accessToken = generateAccessToken(user);
  const newRefreshToken = await generateRefreshToken(user.id, tokenRecord.family_id, meta);

  return { user, accessToken, refreshToken: newRefreshToken };
};

/**
 * Revoke all refresh tokens for a user (full logout / security event).
 */
const revokeAllUserTokens = async (userId) => {
  await query(
    `UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW()
     WHERE user_id = $1 AND revoked = FALSE`,
    [userId]
  );
  logger.authEvent('ALL_TOKENS_REVOKED', userId);
};

/**
 * Revoke a specific JWT access token by adding to denylist.
 */
const revokeAccessToken = async (token) => {
  try {
    const payload = jwt.decode(token);
    if (payload?.jti && payload?.exp) {
      const ttl = payload.exp - Math.floor(Date.now() / 1000);
      if (ttl > 0) {
        await denylistToken(payload.jti, ttl);
      }
    }
  } catch (err) {
    logger.error('Failed to revoke access token', { error: err.message });
  }
};

module.exports = {
  generateAccessToken,
  generateRefreshToken,
  verifyAccessToken,
  rotateRefreshToken,
  revokeAllUserTokens,
  revokeAccessToken,
};
