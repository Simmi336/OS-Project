/**
 * AUTHENTICATION & SECURITY MIDDLEWARE
 * =====================================
 * Express middleware chain for request security:
 *
 *  Request → [rateLimiter] → [authenticate] → [requireRole] → Controller
 *
 * Each middleware has a single responsibility and fails-closed (deny by default).
 */

const rateLimit = require('express-rate-limit');
const { verifyAccessToken } = require('../services/tokenService');
const { hasPermission, getUserRoleFromDb, auditPermissionCheck } = require('../services/rbacService');
const { query } = require('../config/database');
const { isLockedOut } = require('../config/redis');
const logger = require('../utils/logger');

// ── RATE LIMITERS ────────────────────────────────────────────────────────────

/**
 * Global rate limiter — applied to all routes.
 * Prevents DoS and general abuse.
 */
const globalRateLimiter = rateLimit({
  windowMs: parseInt(process.env.RATE_LIMIT_WINDOW_MS, 10) || 15 * 60 * 1000,
  max: parseInt(process.env.RATE_LIMIT_MAX_REQUESTS, 10) || 100,
  standardHeaders: true,  // Return rate limit info in X-RateLimit-* headers
  legacyHeaders: false,
  keyGenerator: (req) => req.ip,  // Rate limit by IP
  handler: (req, res) => {
    logger.security('RATE_LIMIT_HIT', { ip: req.ip, path: req.path });
    res.status(429).json({
      error: 'Too many requests',
      message: 'Rate limit exceeded. Please try again later.',
      retryAfter: res.getHeader('Retry-After'),
    });
  },
});

/**
 * Strict rate limiter for authentication endpoints.
 * Much tighter limits to prevent brute force attacks.
 */
const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: parseInt(process.env.AUTH_RATE_LIMIT_MAX, 10) || 10,
  keyGenerator: (req) => req.ip,
  skip: (req) => {
    // Skip for health checks (don't want to rate limit monitoring)
    return req.path === '/health';
  },
  handler: (req, res) => {
    logger.security('AUTH_RATE_LIMIT_HIT', {
      ip: req.ip,
      path: req.path,
      // Log attempted username for investigation (not password!)
      username: req.body?.username,
    });
    res.status(429).json({
      error: 'Too many authentication attempts',
      message: 'Account temporarily locked due to excessive failed attempts.',
    });
  },
});

// ── AUTHENTICATION MIDDLEWARE ─────────────────────────────────────────────────

/**
 * Verify JWT access token from Authorization header.
 * Attaches decoded user to req.user on success.
 *
 * Expects: Authorization: Bearer <token>
 * NEVER from: URL params, localStorage (XSS risk), non-httpOnly cookies
 */
const authenticate = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'Unauthorized',
        message: 'Authentication required',
      });
    }

    // Extract token — strict format check
    const token = authHeader.slice(7); // Remove "Bearer "

    // Basic sanity check before expensive verification
    if (!token || token.length > 2048) {
      return res.status(401).json({ error: 'Invalid token format' });
    }

    const payload = await verifyAccessToken(token);

    // Attach user info to request
    req.user = {
      id: payload.sub,
      username: payload.username,
      role: payload.role,
      email: payload.email,
      emailVerified: payload.emailVerified,
      jti: payload.jti,
    };

    // Store raw token for potential revocation
    req.accessToken = token;

    next();
  } catch (err) {
    const code = err.code || 'AUTH_FAILED';

    if (code === 'TOKEN_EXPIRED') {
      return res.status(401).json({ error: 'Token expired', code: 'TOKEN_EXPIRED' });
    }

    logger.warn('Authentication failed', { error: err.message, ip: req.ip });
    return res.status(401).json({ error: 'Unauthorized', message: 'Invalid authentication token' });
  }
};

/**
 * Optional authentication — attaches user if token present, continues if not.
 * Used for endpoints that behave differently for authenticated users.
 */
const optionalAuthenticate = async (req, res, next) => {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return next();

  try {
    const token = authHeader.slice(7);
    const payload = await verifyAccessToken(token);
    req.user = { id: payload.sub, username: payload.username, role: payload.role };
  } catch {
    // Ignore auth failures for optional endpoints
  }
  next();
};

// ── AUTHORIZATION MIDDLEWARE ──────────────────────────────────────────────────

/**
 * Require a specific role or higher.
 * SECURITY: For sensitive operations, fetches role from DB (not just JWT)
 * to prevent privilege escalation via stale JWT claims.
 *
 * @param {string} minRole - Minimum required role
 * @param {object} options - { verifyFromDb: true } for sensitive ops
 */
const requireRole = (minRole, options = {}) => {
  const { ROLE_HIERARCHY } = require('../services/rbacService');

  return async (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    let userRole = req.user.role;

    // For sensitive operations, re-fetch role from DB
    // This prevents privilege escalation via stale JWT
    if (options.verifyFromDb) {
      try {
        userRole = await getUserRoleFromDb(req.user.id);
        req.user.role = userRole; // Update with fresh value
      } catch (err) {
        logger.error('Failed to verify role from DB', { userId: req.user.id });
        return res.status(403).json({ error: 'Authorization failed' });
      }
    }

    const userLevel = ROLE_HIERARCHY[userRole] || 0;
    const requiredLevel = ROLE_HIERARCHY[minRole] || 999;

    if (userLevel < requiredLevel) {
      logger.security('AUTHORIZATION_DENIED', {
        userId: req.user.id,
        userRole,
        requiredRole: minRole,
        path: req.path,
        ip: req.ip,
      });

      return res.status(403).json({
        error: 'Forbidden',
        message: 'Insufficient privileges',
      });
    }

    next();
  };
};

/**
 * Require a specific permission.
 * More granular than requireRole — checks specific resource:action.
 *
 * @param {string} permission - e.g., 'users:read:any'
 * @param {boolean} audit - Whether to log permission checks
 */
const requirePermission = (permission, audit = false) => {
  return async (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ error: 'Authentication required' });
    }

    const granted = hasPermission(req.user.role, permission);

    if (audit) {
      await auditPermissionCheck(
        req.user.id,
        permission,
        granted,
        req.params.id
      );
    }

    if (!granted) {
      logger.security('PERMISSION_DENIED', {
        userId: req.user.id,
        permission,
        role: req.user.role,
        path: req.path,
      });
      return res.status(403).json({ error: 'Forbidden', message: 'Permission denied' });
    }

    next();
  };
};

/**
 * Require email verification for sensitive operations.
 */
const requireEmailVerified = (req, res, next) => {
  if (!req.user?.emailVerified) {
    return res.status(403).json({
      error: 'Email verification required',
      code: 'EMAIL_NOT_VERIFIED',
    });
  }
  next();
};

/**
 * Check if user owns the resource being accessed (for self-service endpoints).
 * Prevents IDOR (Insecure Direct Object Reference) attacks.
 *
 * @param {string} paramName - URL param containing resource ID
 */
const requireOwnershipOrAdmin = (paramName = 'id') => {
  return (req, res, next) => {
    const resourceId = req.params[paramName];
    const isOwner = req.user.id === resourceId;
    const isAdmin = req.user.role === 'admin';

    if (!isOwner && !isAdmin) {
      logger.security('IDOR_ATTEMPT', {
        userId: req.user.id,
        resourceId,
        path: req.path,
        ip: req.ip,
      });
      return res.status(403).json({ error: 'Forbidden', message: 'Access denied' });
    }

    next();
  };
};

/**
 * Request logging middleware — logs all requests for audit trail.
 * Strips sensitive data before logging.
 */
const requestLogger = (req, res, next) => {
  const start = Date.now();

  // Log on response finish
  res.on('finish', () => {
    const duration = Date.now() - start;
    const level = res.statusCode >= 400 ? 'warn' : 'info';

    logger[level]('HTTP Request', {
      method: req.method,
      path: req.path,
      statusCode: res.statusCode,
      duration,
      ip: req.ip,
      userId: req.user?.id,
      userAgent: req.headers['user-agent'],
    });
  });

  next();
};

module.exports = {
  globalRateLimiter,
  authRateLimiter,
  authenticate,
  optionalAuthenticate,
  requireRole,
  requirePermission,
  requireEmailVerified,
  requireOwnershipOrAdmin,
  requestLogger,
};
