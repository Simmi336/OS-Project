/**
 * CRYPTOGRAPHIC UTILITIES
 * =======================
 * Central module for all cryptographic operations.
 * Centralizing here prevents ad-hoc, insecure implementations elsewhere.
 *
 * Key decisions:
 *  - bcrypt with cost factor 12 (recalibrate annually as hardware improves)
 *  - Crypto-safe random bytes for all tokens (not Math.random()!)
 *  - HMAC-SHA256 for token hashing (one-way, non-reversible)
 *  - Constant-time comparison to prevent timing attacks
 */

const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const logger = require('./logger');

// Cost factor for bcrypt: 12 means ~250ms on modern hardware.
// This is intentionally slow to make brute force impractical.
// Benchmark annually and increase as hardware improves.
const BCRYPT_ROUNDS = parseInt(process.env.BCRYPT_ROUNDS, 10) || 12;

// Minimum acceptable cost factor — lower in test env for speed
const MIN_BCRYPT_ROUNDS = process.env.NODE_ENV === 'test' ? 4 : 10;

if (BCRYPT_ROUNDS < MIN_BCRYPT_ROUNDS) {
  logger.error(`SECURITY: bcrypt rounds (${BCRYPT_ROUNDS}) below minimum (${MIN_BCRYPT_ROUNDS})`);
  process.exit(1); // Hard fail — refuse to start with weak crypto
}

/**
 * Hash a password using bcrypt.
 * bcrypt automatically:
 *  - Generates a cryptographically random salt (prevents rainbow tables)
 *  - Embeds salt in the output hash (no separate storage needed)
 *  - Applies work factor (slow by design)
 *
 * @param {string} password - Plain-text password
 * @returns {string} Bcrypt hash string
 */
const hashPassword = async (password) => {
  if (!password || typeof password !== 'string') {
    throw new Error('Password must be a non-empty string');
  }

  // bcrypt has a 72-byte limit. Longer passwords are silently truncated.
  // Pre-hashing with SHA-512 allows arbitrarily long passwords.
  // However, this adds complexity. Here we enforce a max length instead.
  if (password.length > 128) {
    throw new Error('Password exceeds maximum length');
  }

  return bcrypt.hash(password, BCRYPT_ROUNDS);
};

/**
 * Verify a password against a bcrypt hash.
 * bcrypt.compare is timing-safe by design.
 *
 * @param {string} password - Plain-text candidate password
 * @param {string} hash - Stored bcrypt hash
 * @returns {boolean}
 */
const verifyPassword = async (password, hash) => {
  if (!password || !hash) return false;
  return bcrypt.compare(password, hash);
};

/**
 * Generate a cryptographically secure random token.
 * Used for: email verification, password reset, MFA backup codes.
 *
 * crypto.randomBytes uses the OS CSPRNG (e.g., /dev/urandom on Linux).
 * NEVER use Math.random() for security tokens.
 *
 * @param {number} bytes - Entropy in bytes (32 = 256-bit security)
 * @returns {string} Hex-encoded token
 */
const generateSecureToken = (bytes = 32) => {
  return crypto.randomBytes(bytes).toString('hex');
};

/**
 * Hash a token for storage using HMAC-SHA256.
 * Raw tokens are given to users; only hashes are stored in DB.
 * This way, a DB breach doesn't expose valid tokens.
 *
 * @param {string} token - Raw token string
 * @returns {string} HMAC-SHA256 hex digest
 */
const hashToken = (token) => {
  const secret = process.env.ENCRYPTION_KEY;
  if (!secret) throw new Error('ENCRYPTION_KEY not configured');

  return crypto
    .createHmac('sha256', secret)
    .update(token)
    .digest('hex');
};

/**
 * Constant-time string comparison.
 * Prevents timing attacks where attacker infers token validity
 * from response time differences.
 *
 * @param {string} a - First string
 * @param {string} b - Second string
 * @returns {boolean}
 */
const safeCompare = (a, b) => {
  if (typeof a !== 'string' || typeof b !== 'string') return false;

  // Must be same length for timingSafeEqual
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');

  if (bufA.length !== bufB.length) {
    // Still do a comparison to maintain constant time, then return false
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }

  return crypto.timingSafeEqual(bufA, bufB);
};

/**
 * Generate MFA backup codes.
 * Each code is 8 uppercase alphanumeric characters, formatted as XXXX-XXXX.
 * Codes are hashed for storage.
 *
 * @param {number} count - Number of backup codes to generate
 * @returns {{ raw: string[], hashed: string[] }}
 */
const generateBackupCodes = (count = 10) => {
  const raw = [];
  const hashed = [];

  for (let i = 0; i < count; i++) {
    const code = crypto.randomBytes(4).toString('hex').toUpperCase();
    const formatted = `${code.slice(0, 4)}-${code.slice(4)}`;
    raw.push(formatted);
    hashed.push(hashToken(formatted.replace('-', '')));
  }

  return { raw, hashed };
};

/**
 * Encrypt sensitive data at rest (e.g., MFA secrets).
 * Uses AES-256-GCM: authenticated encryption prevents tampering.
 *
 * @param {string} plaintext
 * @returns {string} base64(iv:authTag:ciphertext)
 */
const encrypt = (plaintext) => {
  const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);

  let encrypted = cipher.update(plaintext, 'utf8', 'hex');
  encrypted += cipher.final('hex');
  const authTag = cipher.getAuthTag().toString('hex');

  return `${iv.toString('hex')}:${authTag}:${encrypted}`;
};

/**
 * Decrypt AES-256-GCM encrypted data.
 *
 * @param {string} ciphertext - base64(iv:authTag:ciphertext)
 * @returns {string} plaintext
 */
const decrypt = (ciphertext) => {
  const key = Buffer.from(process.env.ENCRYPTION_KEY, 'hex');
  const [ivHex, authTagHex, encryptedHex] = ciphertext.split(':');

  const iv = Buffer.from(ivHex, 'hex');
  const authTag = Buffer.from(authTagHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(authTag);

  let decrypted = decipher.update(encryptedHex, 'hex', 'utf8');
  decrypted += decipher.final('utf8');
  return decrypted;
};

/**
 * Password strength validator.
 * NIST SP 800-63B guidelines: check length + breach lists, not complexity rules.
 * We add complexity as a secondary check for enterprise requirements.
 */
const validatePasswordStrength = (password) => {
  const errors = [];

  if (password.length < 12) errors.push('Password must be at least 12 characters');
  if (password.length > 128) errors.push('Password must be at most 128 characters');
  if (!/[A-Z]/.test(password)) errors.push('Must contain at least one uppercase letter');
  if (!/[a-z]/.test(password)) errors.push('Must contain at least one lowercase letter');
  if (!/[0-9]/.test(password)) errors.push('Must contain at least one number');
  if (!/[^A-Za-z0-9]/.test(password)) errors.push('Must contain at least one special character');

  // Common password check (in production, use HaveIBeenPwned API)
  const COMMON_PASSWORDS = ['Password1!', 'Admin123!', 'Welcome1!', 'Qwerty123!'];
  if (COMMON_PASSWORDS.includes(password)) {
    errors.push('Password is too common');
  }

  return { valid: errors.length === 0, errors };
};

module.exports = {
  hashPassword,
  verifyPassword,
  generateSecureToken,
  hashToken,
  safeCompare,
  generateBackupCodes,
  encrypt,
  decrypt,
  validatePasswordStrength,
};
