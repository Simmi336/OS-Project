/**
 * EMAIL SERVICE
 * =============
 * Handles transactional security emails:
 *  - Email verification (prevents fake accounts)
 *  - Password reset (secure token-based flow)
 *  - Security alerts (new device login, password changed)
 *
 * Security:
 *  - Tokens expire quickly (15min for reset, 24h for verify)
 *  - Only hashes stored in DB (same as passwords)
 *  - Generic error messages prevent user enumeration
 *  - Emails don't confirm whether account exists
 */

const nodemailer = require('nodemailer');
const { query } = require('../config/database');
const { generateSecureToken, hashToken } = require('../utils/crypto');
const logger = require('../utils/logger');

const transporter = nodemailer.createTransport({
  host: process.env.SMTP_HOST,
  port: parseInt(process.env.SMTP_PORT, 10) || 587,
  secure: process.env.SMTP_SECURE === 'true',
  auth: {
    user: process.env.SMTP_USER,
    pass: process.env.SMTP_PASSWORD,
  },
  // TLS verification — never disable in production
  tls: {
    rejectUnauthorized: process.env.NODE_ENV === 'production',
  },
});

const BASE_URL = process.env.APP_BASE_URL || 'http://localhost:3000';
const FROM = process.env.EMAIL_FROM || 'SecureAuth <noreply@example.com>';

/**
 * Create and store an email token (verification or reset).
 *
 * @param {string} userId
 * @param {'email_verify'|'password_reset'} type
 * @returns {string} Raw token (to be sent via email)
 */
const createEmailToken = async (userId, type) => {
  // Invalidate previous tokens of this type
  await query(
    `UPDATE email_tokens SET used = TRUE
     WHERE user_id = $1 AND type = $2 AND used = FALSE`,
    [userId, type]
  );

  const rawToken = generateSecureToken(32);
  const tokenHash = hashToken(rawToken);

  // Short expiry for security: 15min reset, 24h verification
  const expiresMinutes = type === 'password_reset' ? 15 : 60 * 24;
  const expiresAt = new Date(Date.now() + expiresMinutes * 60 * 1000);

  await query(
    `INSERT INTO email_tokens (user_id, token_hash, type, expires_at)
     VALUES ($1, $2, $3, $4)`,
    [userId, tokenHash, type, expiresAt]
  );

  return rawToken;
};

/**
 * Verify and consume an email token.
 *
 * @param {string} rawToken
 * @param {'email_verify'|'password_reset'} type
 * @returns {string|null} userId if valid, null otherwise
 */
const verifyEmailToken = async (rawToken, type) => {
  const tokenHash = hashToken(rawToken);

  const { rows } = await query(
    `SELECT * FROM email_tokens
     WHERE token_hash = $1 AND type = $2 AND used = FALSE AND expires_at > NOW()`,
    [tokenHash, type]
  );

  if (rows.length === 0) return null;

  // Mark as used (single-use tokens)
  await query(
    'UPDATE email_tokens SET used = TRUE WHERE id = $1',
    [rows[0].id]
  );

  return rows[0].user_id;
};

/**
 * Send email verification link.
 */
const sendVerificationEmail = async (userId, email, username) => {
  const token = await createEmailToken(userId, 'email_verify');
  const link = `${BASE_URL}/api/auth/verify-email?token=${token}`;

  await transporter.sendMail({
    from: FROM,
    to: email,
    subject: 'Verify your email address',
    text: `Hi ${username},\n\nVerify your email:\n${link}\n\nExpires in 24 hours.\n\nIf you didn't create an account, ignore this email.`,
    html: `
      <h2>Verify your email address</h2>
      <p>Hi <strong>${username}</strong>,</p>
      <p>Click the button below to verify your email address.</p>
      <a href="${link}" style="display:inline-block;padding:12px 24px;background:#2563eb;color:#fff;text-decoration:none;border-radius:6px;font-weight:bold;">
        Verify Email
      </a>
      <p style="color:#666;margin-top:16px;font-size:14px;">Link expires in 24 hours. If you didn't create an account, ignore this email.</p>
    `,
  });

  logger.authEvent('EMAIL_VERIFICATION_SENT', userId, null, { email });
};

/**
 * Send password reset email.
 * IMPORTANT: Always return the same response whether user exists or not
 * to prevent user enumeration attacks.
 */
const sendPasswordResetEmail = async (userId, email) => {
  const token = await createEmailToken(userId, 'password_reset');
  const link = `${BASE_URL}/reset-password?token=${token}`;

  await transporter.sendMail({
    from: FROM,
    to: email,
    subject: 'Reset your password',
    text: `Reset your password:\n${link}\n\nExpires in 15 minutes.\n\nIf you didn't request this, your account may be compromised. Change your password immediately.`,
    html: `
      <h2>Reset your password</h2>
      <p>A password reset was requested for this account.</p>
      <a href="${link}" style="display:inline-block;padding:12px 24px;background:#dc2626;color:#fff;text-decoration:none;border-radius:6px;font-weight:bold;">
        Reset Password
      </a>
      <p style="color:#666;margin-top:16px;font-size:14px;">
        ⏰ Expires in <strong>15 minutes</strong>.<br>
        If you didn't request this, your account may be at risk.
      </p>
    `,
  });

  logger.authEvent('PASSWORD_RESET_EMAIL_SENT', userId, null, { email });
};

/**
 * Send security alert for suspicious activity.
 */
const sendSecurityAlert = async (email, event, details) => {
  await transporter.sendMail({
    from: FROM,
    to: email,
    subject: `⚠️ Security Alert: ${event}`,
    html: `
      <h2>⚠️ Security Alert</h2>
      <p><strong>Event:</strong> ${event}</p>
      <p><strong>Time:</strong> ${new Date().toUTCString()}</p>
      <p><strong>Details:</strong> ${details}</p>
      <p>If this wasn't you, <a href="${BASE_URL}/reset-password">reset your password immediately</a>.</p>
    `,
  });
};

module.exports = {
  createEmailToken,
  verifyEmailToken,
  sendVerificationEmail,
  sendPasswordResetEmail,
  sendSecurityAlert,
};
