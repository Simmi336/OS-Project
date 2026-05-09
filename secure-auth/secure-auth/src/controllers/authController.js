/**
 * AUTHENTICATION CONTROLLER
 * =========================
 * Handles all authentication flows:
 *  1. Registration with email verification
 *  2. Login with account lockout + MFA
 *  3. Token refresh (rotation)
 *  4. Logout (token revocation)
 *  5. MFA setup and verification
 *  6. Password reset flow
 *
 * BRUTE FORCE PROTECTION STRATEGY:
 *  Layer 1: IP-based rate limiting (middleware) — 10 req/15min
 *  Layer 2: Account lockout after N failures (this controller)
 *  Layer 3: Progressive delays (could add)
 *  Layer 4: CAPTCHA after 3 failures (production recommendation)
 *
 * ACCOUNT LOCKOUT:
 *  - 5 failed attempts → 30-minute lockout
 *  - Lockout stored in Redis (fast) + DB (persistent)
 *  - Successful login resets counter
 *  - Lockout info NOT disclosed to prevent user enumeration
 *    (return same error as bad credentials)
 *
 * USER ENUMERATION PREVENTION:
 *  - Same error message for "user not found" vs "wrong password"
 *  - Same response time (bcrypt prevents timing attacks)
 *  - Same response for "forgot password" whether email exists or not
 */

const { query, getClient } = require('../config/database');
const { hashPassword, verifyPassword, generateSecureToken } = require('../utils/crypto');
const {
  generateAccessToken,
  generateRefreshToken,
  rotateRefreshToken,
  revokeAllUserTokens,
  revokeAccessToken,
} = require('../services/tokenService');
const { generateMfaSecret, verifyAndEnableMfa, verifyMfaLogin, disableMfa } = require('../services/mfaService');
const {
  sendVerificationEmail,
  sendPasswordResetEmail,
  verifyEmailToken,
  sendSecurityAlert,
} = require('../services/emailService');
const { hashToken } = require('../utils/crypto');
const { setLockout, isLockedOut, clearLockout } = require('../config/redis');
const { validatePasswordStrength } = require('../utils/crypto');
const logger = require('../utils/logger');

const LOCKOUT_MAX_ATTEMPTS = parseInt(process.env.LOCKOUT_MAX_ATTEMPTS, 10) || 5;
const LOCKOUT_DURATION_MIN = parseInt(process.env.LOCKOUT_DURATION_MINUTES, 10) || 30;
const COOKIE_OPTIONS = {
  httpOnly: true,       // Not accessible via JS — prevents XSS token theft
  secure: process.env.NODE_ENV === 'production',  // HTTPS only in prod
  sameSite: 'strict',   // CSRF protection
  path: '/api/auth/refresh',  // Scoped to refresh endpoint only
  maxAge: 7 * 24 * 60 * 60 * 1000,
};

// ── HELPER: Get client IP ─────────────────────────────────────────────────────

const getClientIp = (req) => {
  // Trust proxy header only if behind a known reverse proxy
  return req.ip || req.headers['x-forwarded-for']?.split(',')[0];
};

// ── HELPER: Record failed login attempt ───────────────────────────────────────

const recordFailedAttempt = async (userId, ip) => {
  const { rows } = await query(
    `UPDATE users
     SET failed_login_attempts = failed_login_attempts + 1
     WHERE id = $1
     RETURNING failed_login_attempts`,
    [userId]
  );

  const attempts = rows[0]?.failed_login_attempts || 0;

  logger.security('LOGIN_FAILED', { userId, ip, attempts });

  if (attempts >= LOCKOUT_MAX_ATTEMPTS) {
    const lockoutUntil = new Date(Date.now() + LOCKOUT_DURATION_MIN * 60 * 1000);

    await query(
      'UPDATE users SET locked_until = $1 WHERE id = $2',
      [lockoutUntil, userId]
    );

    await setLockout(userId, LOCKOUT_DURATION_MIN * 60);

    logger.security('ACCOUNT_LOCKED', { userId, ip, lockoutUntil });

    // Alert user about lockout
    const { rows: userRows } = await query('SELECT email FROM users WHERE id = $1', [userId]);
    if (userRows[0]) {
      await sendSecurityAlert(
        userRows[0].email,
        'Account Locked',
        `Your account was locked after ${LOCKOUT_MAX_ATTEMPTS} failed login attempts. IP: ${ip}`
      ).catch(() => {}); // Don't throw if email fails
    }
  }

  return attempts;
};

// ── REGISTER ──────────────────────────────────────────────────────────────────

const register = async (req, res) => {
  const { username, email, password } = req.body;
  const ip = getClientIp(req);

  const client = await getClient();
  try {
    await client.query('BEGIN');

    // Check uniqueness atomically (prevent race condition)
    const { rows: existing } = await client.query(
      'SELECT id FROM users WHERE email = $1 OR username = $2 FOR UPDATE',
      [email, username]
    );

    if (existing.length > 0) {
      await client.query('ROLLBACK');
      // Generic message — don't reveal which field exists (user enumeration)
      return res.status(409).json({
        error: 'Registration failed',
        message: 'Username or email already in use',
      });
    }

    const passwordHash = await hashPassword(password);

    const { rows } = await client.query(
      `INSERT INTO users (username, email, password_hash, role)
       VALUES ($1, $2, $3, 'user')
       RETURNING id, username, email`,
      [username, email, passwordHash]
    );

    const newUser = rows[0];

    // Audit log
    await client.query(
      `INSERT INTO audit_logs (user_id, event, ip_address, metadata, severity)
       VALUES ($1, 'USER_REGISTERED', $2::INET, $3, 'info')`,
      [newUser.id, ip, JSON.stringify({ username, email })]
    );

    await client.query('COMMIT');

    // Send verification email AFTER commit
    try {
      await sendVerificationEmail(newUser.id, email, username);
    } catch (emailErr) {
      logger.error('Failed to send verification email', { error: emailErr.message, userId: newUser.id });
      // Don't fail registration if email fails — user can request resend
    }

    logger.authEvent('USER_REGISTERED', newUser.id, ip);

    res.status(201).json({
      message: 'Registration successful. Please verify your email.',
      userId: newUser.id,
    });
  } catch (err) {
    await client.query('ROLLBACK');
    logger.error('Registration error', { error: err.message });
    res.status(500).json({ error: 'Registration failed' });
  } finally {
    client.release();
  }
};

// ── LOGIN ─────────────────────────────────────────────────────────────────────

const login = async (req, res) => {
  const { username, password, totpCode } = req.body;
  const ip = getClientIp(req);
  const userAgent = req.headers['user-agent'];

  // Generic error for all auth failures — prevents user enumeration
  const AUTH_ERROR = {
    error: 'Authentication failed',
    message: 'Invalid username or password',
  };

  try {
    // Fetch user — also get MFA fields
    const { rows } = await query(
      `SELECT id, username, email, password_hash, role, is_active,
              email_verified, mfa_enabled, mfa_secret, mfa_backup_codes,
              failed_login_attempts, locked_until
       FROM users
       WHERE username = $1 OR email = $1`,
      [username.toLowerCase()]
    );

    // CRITICAL: Always run bcrypt even if user not found
    // This prevents timing-based user enumeration
    const user = rows[0];
    const hashToCompare = user?.password_hash || '$2b$12$invalidhashfortimingnormalization.';

    const passwordValid = await verifyPassword(password, hashToCompare);

    if (!user || !passwordValid) {
      if (user) await recordFailedAttempt(user.id, ip);
      return res.status(401).json(AUTH_ERROR);
    }

    // Check account status AFTER password verification (timing normalization)
    if (!user.is_active) {
      return res.status(401).json({ error: 'Account deactivated' });
    }

    // Check lockout
    const lockedInRedis = await isLockedOut(user.id);
    const lockedInDb = user.locked_until && new Date(user.locked_until) > new Date();

    if (lockedInRedis || lockedInDb) {
      logger.security('LOGIN_ATTEMPT_LOCKED_ACCOUNT', { userId: user.id, ip });
      // Return same error — don't reveal lockout to attacker
      return res.status(401).json(AUTH_ERROR);
    }

    // Check MFA if enabled
    if (user.mfa_enabled) {
      if (!totpCode) {
        // Signal client to prompt for MFA (don't reveal which user is valid!)
        return res.status(200).json({
          mfaRequired: true,
          // Issue a short-lived MFA challenge token (not full access)
          // In production: issue a "partial auth" token
          message: 'MFA code required',
        });
      }

      const { valid } = await verifyMfaLogin(user, totpCode);
      if (!valid) {
        await recordFailedAttempt(user.id, ip);
        return res.status(401).json({ error: 'Invalid MFA code' });
      }
    }

    // Successful authentication — reset lockout
    await query(
      `UPDATE users
       SET failed_login_attempts = 0, locked_until = NULL,
           last_login = NOW(), last_login_ip = $1::INET
       WHERE id = $2`,
      [ip, user.id]
    );
    await clearLockout(user.id);

    // Generate tokens
    const accessToken = generateAccessToken(user);
    const { token: refreshToken, expiresAt } = await generateRefreshToken(
      user.id, null, { ip, userAgent }
    );

    // Audit log
    await query(
      `INSERT INTO audit_logs (user_id, event, ip_address, metadata, severity)
       VALUES ($1, 'LOGIN_SUCCESS', $2::INET, $3, 'info')`,
      [user.id, ip, JSON.stringify({ userAgent })]
    );

    logger.authEvent('LOGIN_SUCCESS', user.id, ip);

    // Refresh token in httpOnly cookie (XSS-safe)
    res.cookie('refreshToken', refreshToken, COOKIE_OPTIONS);

    res.json({
      message: 'Login successful',
      accessToken,
      expiresIn: 900, // 15 minutes in seconds
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        emailVerified: user.email_verified,
        mfaEnabled: user.mfa_enabled,
      },
    });
  } catch (err) {
    logger.error('Login error', { error: err.message });
    res.status(500).json({ error: 'Login failed' });
  }
};

// ── REFRESH TOKEN ─────────────────────────────────────────────────────────────

const refresh = async (req, res) => {
  const rawToken = req.cookies?.refreshToken;
  const ip = getClientIp(req);
  const userAgent = req.headers['user-agent'];

  if (!rawToken) {
    return res.status(401).json({ error: 'No refresh token provided' });
  }

  try {
    const { user, accessToken, refreshToken } = await rotateRefreshToken(
      rawToken, { ip, userAgent }
    );

    res.cookie('refreshToken', refreshToken.token, COOKIE_OPTIONS);

    res.json({
      accessToken,
      expiresIn: 900,
      user: {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
      },
    });
  } catch (err) {
    const code = err.code || 'REFRESH_FAILED';

    // Clear the cookie on any refresh failure
    res.clearCookie('refreshToken', { path: '/api/auth/refresh' });

    if (code === 'TOKEN_REUSE_DETECTED') {
      logger.security('REFRESH_TOKEN_THEFT_DETECTED', { ip });
      return res.status(401).json({
        error: 'Security violation',
        message: 'All sessions have been revoked. Please log in again.',
      });
    }

    res.status(401).json({ error: 'Session expired', message: 'Please log in again' });
  }
};

// ── LOGOUT ────────────────────────────────────────────────────────────────────

const logout = async (req, res) => {
  try {
    // Revoke access token (add to denylist)
    if (req.accessToken) {
      await revokeAccessToken(req.accessToken);
    }

    // Revoke the specific refresh token
    const rawRefreshToken = req.cookies?.refreshToken;
    if (rawRefreshToken) {
      const tokenHash = hashToken(rawRefreshToken);
      await query(
        'UPDATE refresh_tokens SET revoked = TRUE, revoked_at = NOW() WHERE token_hash = $1',
        [tokenHash]
      );
    }

    res.clearCookie('refreshToken', { path: '/api/auth/refresh' });

    logger.authEvent('LOGOUT', req.user?.id, getClientIp(req));

    res.json({ message: 'Logged out successfully' });
  } catch (err) {
    logger.error('Logout error', { error: err.message });
    res.status(500).json({ error: 'Logout failed' });
  }
};

/**
 * Logout from ALL devices — revokes all refresh tokens.
 */
const logoutAll = async (req, res) => {
  try {
    await revokeAllUserTokens(req.user.id);

    if (req.accessToken) await revokeAccessToken(req.accessToken);

    res.clearCookie('refreshToken', { path: '/api/auth/refresh' });

    logger.authEvent('LOGOUT_ALL_DEVICES', req.user.id, getClientIp(req));

    res.json({ message: 'Logged out from all devices' });
  } catch (err) {
    logger.error('Logout-all error', { error: err.message });
    res.status(500).json({ error: 'Logout failed' });
  }
};

// ── EMAIL VERIFICATION ────────────────────────────────────────────────────────

const verifyEmail = async (req, res) => {
  const { token } = req.query;

  if (!token || !/^[0-9a-f]{64}$/.test(token)) {
    return res.status(400).json({ error: 'Invalid verification token' });
  }

  try {
    const userId = await verifyEmailToken(token, 'email_verify');

    if (!userId) {
      return res.status(400).json({ error: 'Invalid or expired verification token' });
    }

    await query(
      'UPDATE users SET email_verified = TRUE WHERE id = $1',
      [userId]
    );

    logger.authEvent('EMAIL_VERIFIED', userId);

    res.json({ message: 'Email verified successfully' });
  } catch (err) {
    logger.error('Email verification error', { error: err.message });
    res.status(500).json({ error: 'Verification failed' });
  }
};

// ── PASSWORD RESET ────────────────────────────────────────────────────────────

const forgotPassword = async (req, res) => {
  const { email } = req.body;

  // ALWAYS return success — prevents user enumeration
  const SUCCESS_RESPONSE = {
    message: 'If an account with that email exists, a reset link has been sent.',
  };

  try {
    const { rows } = await query(
      'SELECT id, email FROM users WHERE email = $1 AND is_active = TRUE',
      [email]
    );

    if (rows.length > 0) {
      await sendPasswordResetEmail(rows[0].id, rows[0].email);
    }

    // Identical response whether user exists or not
    res.json(SUCCESS_RESPONSE);
  } catch (err) {
    logger.error('Forgot password error', { error: err.message });
    // Still return success to prevent enumeration
    res.json(SUCCESS_RESPONSE);
  }
};

const resetPassword = async (req, res) => {
  const { token, password } = req.body;

  try {
    const userId = await verifyEmailToken(token, 'password_reset');

    if (!userId) {
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }

    const passwordHash = await hashPassword(password);

    await query(
      `UPDATE users
       SET password_hash = $1, last_password_change = NOW(),
           failed_login_attempts = 0, locked_until = NULL
       WHERE id = $2`,
      [passwordHash, userId]
    );

    // Revoke all sessions after password reset — security best practice
    await revokeAllUserTokens(userId);

    const { rows } = await query('SELECT email FROM users WHERE id = $1', [userId]);
    if (rows[0]) {
      await sendSecurityAlert(rows[0].email, 'Password Reset', 'Your password was successfully reset.');
    }

    logger.security('PASSWORD_RESET_COMPLETED', { userId });

    res.json({ message: 'Password reset successfully. Please log in with your new password.' });
  } catch (err) {
    logger.error('Password reset error', { error: err.message });
    res.status(500).json({ error: 'Password reset failed' });
  }
};

// ── MFA MANAGEMENT ────────────────────────────────────────────────────────────

const setupMfa = async (req, res) => {
  try {
    const { secret, qrCodeDataUrl, backupCodes } = await generateMfaSecret(
      req.user.id,
      req.user.email
    );

    res.json({
      message: 'Scan the QR code with your authenticator app, then verify with a code.',
      qrCode: qrCodeDataUrl,
      manualEntry: secret, // For users who can't scan QR
      backupCodes,        // Show ONCE — user must save these
      warning: 'Save your backup codes in a secure location. They will not be shown again.',
    });
  } catch (err) {
    logger.error('MFA setup error', { error: err.message });
    res.status(500).json({ error: 'MFA setup failed' });
  }
};

const confirmMfa = async (req, res) => {
  const { token } = req.body;

  try {
    const success = await verifyAndEnableMfa(req.user.id, token);

    if (!success) {
      return res.status(400).json({ error: 'Invalid MFA code. Please try again.' });
    }

    res.json({ message: 'MFA enabled successfully' });
  } catch (err) {
    logger.error('MFA confirm error', { error: err.message });
    res.status(500).json({ error: 'MFA confirmation failed' });
  }
};

const removeMfa = async (req, res) => {
  const { password, token } = req.body;

  try {
    // Require password + current TOTP to disable MFA (security gate)
    const { rows } = await query(
      'SELECT password_hash, mfa_secret FROM users WHERE id = $1',
      [req.user.id]
    );

    const passwordValid = await verifyPassword(password, rows[0].password_hash);
    if (!passwordValid) {
      return res.status(401).json({ error: 'Invalid password' });
    }

    const { verifyTotpToken } = require('../services/mfaService');
    const { decrypt } = require('../utils/crypto');
    const secret = decrypt(rows[0].mfa_secret);
    const totpValid = verifyTotpToken(secret, token);

    if (!totpValid) {
      return res.status(401).json({ error: 'Invalid MFA code' });
    }

    await disableMfa(req.user.id);

    res.json({ message: 'MFA disabled successfully' });
  } catch (err) {
    logger.error('MFA removal error', { error: err.message });
    res.status(500).json({ error: 'MFA removal failed' });
  }
};

module.exports = {
  register,
  login,
  refresh,
  logout,
  logoutAll,
  verifyEmail,
  forgotPassword,
  resetPassword,
  setupMfa,
  confirmMfa,
  removeMfa,
};
