/**
 * INPUT VALIDATION & SANITIZATION
 * ================================
 * Defense against:
 *  - SQL Injection: parameterized queries in DB layer + input type validation
 *  - XSS: input sanitization + output encoding headers via Helmet
 *  - Buffer Overflow: strict length limits on all fields
 *  - NoSQL Injection: type checking (strings only, no objects)
 *  - Mass Assignment: explicit field whitelisting
 *
 * BUFFER OVERFLOW NOTE (for OS integration context):
 *  Node.js itself is memory-safe (V8 GC handles allocation).
 *  However, native addons and certain Buffer operations can be vulnerable.
 *  We mitigate by:
 *   1. Strict length limits before processing
 *   2. Avoiding unsafe Buffer constructors (Buffer.from vs new Buffer)
 *   3. Rejecting oversized payloads at middleware level
 *   4. Not using eval() or Function() with user input
 *
 * APPROACH: Validate → Sanitize → Transform
 *  Validate: ensure data meets expected format
 *  Sanitize: strip dangerous characters
 *  Transform: normalize to consistent format
 */

const { body, param, query: queryValidator, validationResult } = require('express-validator');

/**
 * Handle validation errors — returns structured error response.
 * Centralized to ensure consistent error format everywhere.
 */
const handleValidationErrors = (req, res, next) => {
  const errors = validationResult(req);

  if (!errors.isEmpty()) {
    const formatted = errors.array().map((err) => ({
      field: err.path,
      message: err.msg,
      // Never echo back the value — it may contain malicious content
    }));

    return res.status(400).json({
      error: 'Validation failed',
      details: formatted,
    });
  }

  next();
};

// ── REGISTRATION VALIDATION ───────────────────────────────────────────────────

const validateRegistration = [
  body('username')
    .trim()
    .isLength({ min: 3, max: 30 })
    .withMessage('Username must be 3-30 characters')
    .matches(/^[a-zA-Z0-9_-]+$/)
    .withMessage('Username can only contain letters, numbers, underscores, and hyphens')
    .toLowerCase()
    // Blacklist reserved names to prevent impersonation
    .custom((value) => {
      const RESERVED = ['admin', 'root', 'system', 'administrator', 'superuser', 'null', 'undefined'];
      if (RESERVED.includes(value.toLowerCase())) {
        throw new Error('Username is reserved');
      }
      return true;
    }),

  body('email')
    .trim()
    .isEmail()
    .withMessage('Invalid email address')
    .normalizeEmail()
    .isLength({ max: 255 })
    .withMessage('Email too long'),

  body('password')
    .isLength({ min: 12, max: 128 })
    .withMessage('Password must be 12-128 characters')
    // Validate complexity — could also be done in crypto.js
    .custom((value) => {
      const { validatePasswordStrength } = require('../utils/crypto');
      const { valid, errors } = validatePasswordStrength(value);
      if (!valid) throw new Error(errors[0]);
      return true;
    }),

  body('confirmPassword')
    .custom((value, { req }) => {
      if (value !== req.body.password) {
        throw new Error('Passwords do not match');
      }
      return true;
    }),

  handleValidationErrors,
];

// ── LOGIN VALIDATION ──────────────────────────────────────────────────────────

const validateLogin = [
  body('username')
    .trim()
    .notEmpty()
    .withMessage('Username is required')
    .isLength({ max: 50 })
    .withMessage('Username too long')
    // Strip any HTML/script tags
    .escape(),

  body('password')
    .notEmpty()
    .withMessage('Password is required')
    .isLength({ max: 128 })
    .withMessage('Password too long'),

  // Optional TOTP code
  body('totpCode')
    .optional()
    .trim()
    .custom((value) => {
      // Allow 6-digit TOTP or XXXX-XXXX backup code
      if (!/^\d{6}$/.test(value) && !/^[A-F0-9]{4}-[A-F0-9]{4}$/i.test(value)) {
        throw new Error('Invalid MFA code format');
      }
      return true;
    }),

  handleValidationErrors,
];

// ── PASSWORD RESET VALIDATION ─────────────────────────────────────────────────

const validateForgotPassword = [
  body('email')
    .trim()
    .isEmail()
    .withMessage('Invalid email address')
    .normalizeEmail(),

  handleValidationErrors,
];

const validateResetPassword = [
  body('token')
    .trim()
    .notEmpty()
    .withMessage('Reset token is required')
    .isHexadecimal()
    .withMessage('Invalid token format')
    .isLength({ min: 64, max: 64 })
    .withMessage('Invalid token length'),

  body('password')
    .isLength({ min: 12, max: 128 })
    .withMessage('Password must be 12-128 characters')
    .custom((value) => {
      const { validatePasswordStrength } = require('../utils/crypto');
      const { valid, errors } = validatePasswordStrength(value);
      if (!valid) throw new Error(errors[0]);
      return true;
    }),

  body('confirmPassword')
    .custom((value, { req }) => {
      if (value !== req.body.password) throw new Error('Passwords do not match');
      return true;
    }),

  handleValidationErrors,
];

// ── CHANGE PASSWORD VALIDATION ────────────────────────────────────────────────

const validateChangePassword = [
  body('currentPassword')
    .notEmpty()
    .withMessage('Current password is required')
    .isLength({ max: 128 }),

  body('newPassword')
    .isLength({ min: 12, max: 128 })
    .withMessage('Password must be 12-128 characters')
    .custom((value, { req }) => {
      if (value === req.body.currentPassword) {
        throw new Error('New password must differ from current password');
      }
      const { validatePasswordStrength } = require('../utils/crypto');
      const { valid, errors } = validatePasswordStrength(value);
      if (!valid) throw new Error(errors[0]);
      return true;
    }),

  handleValidationErrors,
];

// ── MFA VALIDATION ────────────────────────────────────────────────────────────

const validateMfaToken = [
  body('token')
    .trim()
    .notEmpty()
    .withMessage('MFA token is required')
    .custom((value) => {
      if (!/^\d{6}$/.test(value) && !/^[A-F0-9]{4}-[A-F0-9]{4}$/i.test(value)) {
        throw new Error('Invalid MFA token format');
      }
      return true;
    }),

  handleValidationErrors,
];

// ── PROFILE UPDATE VALIDATION ─────────────────────────────────────────────────

const validateProfileUpdate = [
  body('email')
    .optional()
    .trim()
    .isEmail()
    .withMessage('Invalid email address')
    .normalizeEmail(),

  // Only allow specific fields — prevent mass assignment
  body().custom((body) => {
    const ALLOWED_FIELDS = ['email'];
    const providedFields = Object.keys(body);
    const disallowed = providedFields.filter((f) => !ALLOWED_FIELDS.includes(f));
    if (disallowed.length > 0) {
      throw new Error(`Fields not allowed: ${disallowed.join(', ')}`);
    }
    return true;
  }),

  handleValidationErrors,
];

// ── UUID PARAM VALIDATION ─────────────────────────────────────────────────────

const validateUuidParam = (paramName = 'id') => [
  param(paramName)
    .isUUID()
    .withMessage('Invalid ID format'),

  handleValidationErrors,
];

module.exports = {
  validateRegistration,
  validateLogin,
  validateForgotPassword,
  validateResetPassword,
  validateChangePassword,
  validateMfaToken,
  validateProfileUpdate,
  validateUuidParam,
  handleValidationErrors,
};
