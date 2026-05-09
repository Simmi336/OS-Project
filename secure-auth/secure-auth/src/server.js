/**
 * MAIN SERVER — SECURE AUTH SYSTEM
 * =================================
 * Security middleware stack (ORDER MATTERS):
 *
 *  1. Helmet      — HTTP security headers (XSS, clickjacking, MIME sniffing)
 *  2. CORS        — Cross-origin policy
 *  3. Rate limiter — Global request throttling
 *  4. Cookie parser — Parse cookies (for refresh tokens)
 *  5. Body parser  — JSON body with size limit (DoS prevention)
 *  6. Sanitizers   — Strip XSS, NoSQL injection from body
 *  7. HPP          — HTTP Parameter Pollution prevention
 *  8. Routes       — Application routes
 *  9. Error handler — Centralized error handling
 *
 * WHAT EACH SECURITY HEADER (HELMET) DOES:
 *  Content-Security-Policy: Prevents XSS by controlling allowed sources
 *  X-Frame-Options: Prevents clickjacking (DENY by default)
 *  X-Content-Type-Options: Prevents MIME sniffing attacks
 *  Strict-Transport-Security: Forces HTTPS (HSTS)
 *  X-XSS-Protection: Legacy XSS filter for older browsers
 *  Referrer-Policy: Controls what referrer info is sent
 *  Permissions-Policy: Disables dangerous browser features
 */

require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const mongoSanitize = require('express-mongo-sanitize');
const xssClean = require('xss-clean');
const hpp = require('hpp');

const { initializeDatabase } = require('./config/database');
const { connectRedis } = require('./config/redis');
const { globalRateLimiter, requestLogger } = require('./middleware/auth');
const { authRouter, userRouter, sessionRouter, adminRouter } = require('./routes/index');
const { startJobs } = require('./services/jobService');
const logger = require('./utils/logger');

const app = express();
const PORT = process.env.PORT || 3000;

// ── SECURITY HEADERS (HELMET) ─────────────────────────────────────────────────
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],          // No inline scripts, no external scripts
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:'],    // Allow base64 QR codes
      connectSrc: ["'self'"],
      fontSrc: ["'self'"],
      objectSrc: ["'none'"],          // Disable plugins (Flash, etc.)
      frameSrc: ["'none'"],           // Prevent embedding in iframes
      upgradeInsecureRequests: [],
    },
  },
  crossOriginEmbedderPolicy: true,
  crossOriginOpenerPolicy: { policy: 'same-origin' },
  crossOriginResourcePolicy: { policy: 'same-origin' },
  hsts: {
    maxAge: 31536000,           // 1 year
    includeSubDomains: true,
    preload: true,
  },
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
}));

// ── CORS ──────────────────────────────────────────────────────────────────────
// Explicit allowlist — never use '*' for authenticated APIs
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000')
  .split(',')
  .map((o) => o.trim());

app.use(cors({
  origin: (origin, callback) => {
    // Allow requests with no origin (server-to-server, curl, mobile apps)
    if (!origin || ALLOWED_ORIGINS.includes(origin)) {
      callback(null, true);
    } else {
      logger.security('CORS_REJECTED', { origin });
      callback(new Error('Not allowed by CORS'));
    }
  },
  credentials: true,              // Allow cookies (for refresh token)
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-CSRF-Token'],
  exposedHeaders: ['X-RateLimit-Limit', 'X-RateLimit-Remaining'],
  maxAge: 86400,                  // Cache preflight for 24h
}));

// ── GLOBAL RATE LIMITER ───────────────────────────────────────────────────────
app.use(globalRateLimiter);

// ── COOKIE PARSER ─────────────────────────────────────────────────────────────
// Secret signs cookies to detect tampering
app.use(cookieParser(process.env.SESSION_SECRET));

// ── BODY PARSER ───────────────────────────────────────────────────────────────
// Size limits prevent: DoS attacks, buffer over-read, memory exhaustion
app.use(express.json({
  limit: '10kb',                  // Reject payloads > 10KB
  strict: true,                   // Only accept arrays and objects
}));

app.use(express.urlencoded({
  extended: false,                // Don't allow nested objects (NoSQL injection)
  limit: '10kb',
}));

// ── INPUT SANITIZATION ────────────────────────────────────────────────────────
// Strip MongoDB operators from body/query/params (NoSQL injection)
app.use(mongoSanitize({
  replaceWith: '_',               // Replace $ and . with _
}));

// Strip XSS patterns from request body
app.use(xssClean());

// HTTP Parameter Pollution — prevent ?role=user&role=admin attacks
app.use(hpp({
  whitelist: [],                  // No params allowed to be duplicated
}));

// ── REQUEST LOGGING ───────────────────────────────────────────────────────────
app.use(requestLogger);

// ── HEALTH CHECK ──────────────────────────────────────────────────────────────
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    timestamp: new Date().toISOString(),
    environment: process.env.NODE_ENV,
  });
});

// ── API ROUTES ────────────────────────────────────────────────────────────────
app.use('/api/auth', authRouter);
app.use('/api/users', userRouter);
app.use('/api/sessions', sessionRouter);
app.use('/api/admin', adminRouter);

// ── 404 HANDLER ───────────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// ── GLOBAL ERROR HANDLER ──────────────────────────────────────────────────────
// SECURITY: Never expose internal error details to client
app.use((err, req, res, next) => {
  logger.error('Unhandled error', {
    error: err.message,
    stack: process.env.NODE_ENV !== 'production' ? err.stack : undefined,
    path: req.path,
    method: req.method,
    userId: req.user?.id,
  });

  // Determine if this is a known/safe error
  if (err.name === 'ValidationError') {
    return res.status(400).json({ error: 'Validation error', message: err.message });
  }

  if (err.message === 'Not allowed by CORS') {
    return res.status(403).json({ error: 'CORS policy violation' });
  }

  // Default: generic 500 (never leak stack traces or internal details)
  res.status(500).json({
    error: 'Internal server error',
    // In development, expose message for debugging
    ...(process.env.NODE_ENV !== 'production' && { message: err.message }),
  });
});

// ── STARTUP ───────────────────────────────────────────────────────────────────

const start = async () => {
  try {
    // Initialize database schema
    await initializeDatabase();
    logger.info('Database initialized');

    // Connect to Redis (optional — graceful degradation if unavailable)
    try {
      await connectRedis();
      logger.info('Redis connected');
    } catch (redisErr) {
      logger.warn('Redis unavailable — rate limiting will use memory store', {
        error: redisErr.message,
      });
    }

    app.listen(PORT, () => {
      logger.info(`🔐 Secure Auth Server running`, {
        port: PORT,
        environment: process.env.NODE_ENV,
        pid: process.pid,
      });

      // Start background security jobs
      if (process.env.NODE_ENV !== 'test') {
        const stopJobs = startJobs();
        process.on('SIGTERM', stopJobs);
        process.on('SIGINT',  stopJobs);
      }
    });
  } catch (err) {
    logger.error('Fatal startup error', { error: err.message });
    process.exit(1);
  }
};

// Graceful shutdown
const shutdown = async (signal) => {
  logger.info(`Received ${signal}, shutting down gracefully...`);
  const { pool } = require('./config/database');
  await pool.end();
  process.exit(0);
};

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));

// Catch unhandled promise rejections — log and exit
process.on('unhandledRejection', (reason) => {
  logger.error('Unhandled rejection', { reason });
  process.exit(1);
});

// Only auto-start when run directly (not when required by tests)
if (require.main === module || process.env.NODE_ENV !== "test") {
  start();
}

module.exports = app; // For testing
