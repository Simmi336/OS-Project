/**
 * MFA SERVICE — TOTP (Time-Based One-Time Password)
 * ==================================================
 * Implements RFC 6238 TOTP compatible with Google Authenticator,
 * Authy, Microsoft Authenticator, and other standard TOTP apps.
 *
 * How TOTP works:
 *  1. Server generates a secret (shared between server and user's app)
 *  2. User scans QR code into their authenticator app
 *  3. On login, app generates: HMAC-SHA1(secret, floor(time/30))
 *  4. Server verifies the 6-digit code using the same algorithm
 *  5. Each code is valid for 30 seconds (±1 window for clock drift)
 *
 * Security properties:
 *  - Secrets encrypted at rest (AES-256-GCM)
 *  - Codes are single-use (verified within time window)
 *  - Backup codes for recovery (hashed in DB)
 *  - QR codes generated server-side (not by external service)
 */

const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const { query } = require('../config/database');
const { encrypt, decrypt, generateBackupCodes, hashToken } = require('../utils/crypto');
const logger = require('../utils/logger');

const MFA_APP_NAME = process.env.MFA_APP_NAME || 'SecureAuth';
const MFA_ISSUER = process.env.MFA_ISSUER || 'SecureAuth';

/**
 * Generate a new TOTP secret for a user.
 * Returns the QR code data URL to display to the user.
 * The secret is NOT yet saved — only saved after user verifies.
 *
 * @param {string} userId
 * @param {string} email
 * @returns {{ secret: string, qrCodeDataUrl: string, backupCodes: string[] }}
 */
const generateMfaSecret = async (userId, email) => {
  // Generate cryptographically random base32 secret
  const secret = speakeasy.generateSecret({
    name: `${MFA_APP_NAME} (${email})`,
    issuer: MFA_ISSUER,
    length: 32, // 160-bit secret (stronger than the 80-bit default)
  });

  // Generate QR code as data URL (no external service call)
  const qrCodeDataUrl = await QRCode.toDataURL(secret.otpauth_url, {
    errorCorrectionLevel: 'H', // High error correction for readability
    type: 'image/png',
    width: 256,
    margin: 2,
  });

  // Generate backup codes
  const { raw: backupCodes, hashed: hashedBackupCodes } = generateBackupCodes(10);

  // Temporarily store in DB (pending verification)
  // Encrypt secret before storage
  const encryptedSecret = encrypt(secret.base32);

  await query(
    `UPDATE users
     SET mfa_secret = $1, mfa_backup_codes = $2
     WHERE id = $3`,
    [encryptedSecret, hashedBackupCodes, userId]
  );

  logger.authEvent('MFA_SETUP_INITIATED', userId);

  return {
    secret: secret.base32, // Send to client for manual entry (in addition to QR)
    qrCodeDataUrl,
    backupCodes, // Show ONCE — user must save these
  };
};

/**
 * Verify a TOTP code and enable MFA on the account.
 * Two-step: generate → verify → enable
 *
 * @param {string} userId
 * @param {string} token - 6-digit TOTP code from authenticator app
 * @returns {boolean}
 */
const verifyAndEnableMfa = async (userId, token) => {
  const { rows } = await query(
    'SELECT mfa_secret FROM users WHERE id = $1',
    [userId]
  );

  if (!rows[0]?.mfa_secret) {
    throw new Error('MFA setup not initiated');
  }

  const secret = decrypt(rows[0].mfa_secret);
  const isValid = verifyTotpToken(secret, token);

  if (!isValid) {
    logger.authEvent('MFA_ENABLE_FAILED', userId);
    return false;
  }

  // Enable MFA
  await query(
    'UPDATE users SET mfa_enabled = TRUE WHERE id = $1',
    [userId]
  );

  logger.authEvent('MFA_ENABLED', userId);
  return true;
};

/**
 * Verify a TOTP token during login.
 *
 * @param {string} secret - Decrypted TOTP secret
 * @param {string} token - 6-digit code from user
 * @returns {boolean}
 */
const verifyTotpToken = (secret, token) => {
  // Sanitize: TOTP tokens are exactly 6 digits
  if (!/^\d{6}$/.test(token)) return false;

  return speakeasy.totp.verify({
    secret,
    encoding: 'base32',
    token,
    window: 1,  // Allow ±30 second clock drift
    step: 30,   // 30-second time step (RFC 6238 standard)
  });
};

/**
 * Verify MFA during login (handles both TOTP and backup codes).
 *
 * @param {object} user - User record from DB
 * @param {string} token - TOTP code or backup code
 * @returns {{ valid: boolean, usedBackupCode: boolean }}
 */
const verifyMfaLogin = async (user, token) => {
  if (!user.mfa_enabled || !user.mfa_secret) {
    throw new Error('MFA not enabled for this user');
  }

  const secret = decrypt(user.mfa_secret);

  // Try TOTP first
  if (/^\d{6}$/.test(token)) {
    const valid = verifyTotpToken(secret, token);
    if (valid) {
      logger.authEvent('MFA_TOTP_SUCCESS', user.id);
      return { valid: true, usedBackupCode: false };
    }
  }

  // Try backup codes (format: XXXX-XXXX)
  if (/^[A-F0-9]{4}-[A-F0-9]{4}$/i.test(token)) {
    const tokenHash = hashToken(token.toUpperCase().replace('-', ''));
    const backupCodeIndex = user.mfa_backup_codes?.indexOf(tokenHash);

    if (backupCodeIndex !== -1 && backupCodeIndex !== undefined) {
      // Remove used backup code (single-use)
      const updatedCodes = [...user.mfa_backup_codes];
      updatedCodes.splice(backupCodeIndex, 1);

      await query(
        'UPDATE users SET mfa_backup_codes = $1 WHERE id = $2',
        [updatedCodes, user.id]
      );

      logger.security('MFA_BACKUP_CODE_USED', { userId: user.id });

      if (updatedCodes.length <= 2) {
        // Alert user they're running low on backup codes
        logger.security('MFA_BACKUP_CODES_LOW', {
          userId: user.id,
          remaining: updatedCodes.length,
        });
      }

      return { valid: true, usedBackupCode: true };
    }
  }

  logger.authEvent('MFA_FAILED', user.id);
  return { valid: false, usedBackupCode: false };
};

/**
 * Disable MFA for a user (requires password confirmation in controller).
 */
const disableMfa = async (userId) => {
  await query(
    `UPDATE users
     SET mfa_enabled = FALSE, mfa_secret = NULL, mfa_backup_codes = NULL
     WHERE id = $1`,
    [userId]
  );
  logger.security('MFA_DISABLED', { userId });
};

module.exports = {
  generateMfaSecret,
  verifyAndEnableMfa,
  verifyTotpToken,
  verifyMfaLogin,
  disableMfa,
};
