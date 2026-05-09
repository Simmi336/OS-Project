/**
 * SECURITY LOGGER
 * ===============
 * Structured JSON logging for:
 *  - Security event auditing (login, logout, MFA, lockout)
 *  - Anomaly detection (rate limit hits, repeated failures)
 *  - Compliance (GDPR audit trail)
 *
 * Security principles:
 *  - NEVER log passwords, tokens, or PII in plaintext
 *  - Log IP addresses for forensic analysis
 *  - Separate security events into dedicated log file
 *  - Log rotation to prevent disk exhaustion
 */

const winston = require('winston');
const path = require('path');
const fs = require('fs');

// Ensure log directory exists
const logDir = process.env.LOG_DIR || './logs';
if (!fs.existsSync(logDir)) {
  fs.mkdirSync(logDir, { recursive: true, mode: 0o750 }); // Restricted permissions
}

// Custom format: sanitize sensitive fields before writing
const sanitizeFormat = winston.format((info) => {
  const SENSITIVE_FIELDS = ['password', 'token', 'secret', 'authorization', 'cookie', 'creditCard'];
  if (info.metadata) {
    SENSITIVE_FIELDS.forEach((field) => {
      if (info.metadata[field]) {
        info.metadata[field] = '[REDACTED]';
      }
    });
  }
  return info;
});

const logger = winston.createLogger({
  level: process.env.LOG_LEVEL || 'info',
  format: winston.format.combine(
    sanitizeFormat(),
    winston.format.timestamp({ format: 'YYYY-MM-DD HH:mm:ss.SSS' }),
    winston.format.errors({ stack: true }),
    winston.format.json()
  ),
  defaultMeta: {
    service: 'secure-auth',
    environment: process.env.NODE_ENV,
  },
  transports: [
    // All logs
    new winston.transports.File({
      filename: path.join(logDir, 'app.log'),
      maxsize: 10 * 1024 * 1024, // 10MB rotation
      maxFiles: 10,
      tailable: true,
    }),

    // Error-only log
    new winston.transports.File({
      filename: path.join(logDir, 'error.log'),
      level: 'error',
      maxsize: 10 * 1024 * 1024,
      maxFiles: 10,
    }),

    // Security events — separate file for SIEM integration
    new winston.transports.File({
      filename: path.join(logDir, 'security.log'),
      level: 'warn',
      maxsize: 50 * 1024 * 1024, // 50MB for security events
      maxFiles: 30,
    }),
  ],
});

// In development, also log to console with colors
if (process.env.NODE_ENV !== 'production') {
  logger.add(new winston.transports.Console({
    format: winston.format.combine(
      winston.format.colorize(),
      winston.format.simple()
    ),
  }));
}

/**
 * Log a security event — always includes structured metadata.
 * Use this for auth events that need auditing.
 */
logger.security = (event, metadata = {}) => {
  logger.warn(`SECURITY_EVENT:${event}`, { securityEvent: event, metadata });
};

/**
 * Log authentication success/failure with context.
 */
logger.authEvent = (event, userId, ip, metadata = {}) => {
  logger.info(`AUTH:${event}`, {
    securityEvent: event,
    userId,
    ip,
    timestamp: new Date().toISOString(),
    ...metadata,
  });
};

module.exports = logger;
