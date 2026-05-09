/**
 * DATABASE CONFIGURATION
 * ======================
 * Uses connection pooling for performance and security.
 * SSL enforced in production to prevent MITM attacks on DB traffic.
 * Parameterized queries enforced via pg library to prevent SQL injection.
 */

const { Pool } = require('pg');
const logger = require('../utils/logger');

// Security: SSL required in production to encrypt data in transit
const sslConfig = process.env.DB_SSL === 'true'
  ? {
      ssl: {
        rejectUnauthorized: true,  // Never set to false in production!
        ca: process.env.DB_SSL_CERT,
      }
    }
  : {};

const pool = new Pool({
  host: process.env.DB_HOST,
  port: parseInt(process.env.DB_PORT, 10),
  database: process.env.DB_NAME,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  max: parseInt(process.env.DB_POOL_MAX, 10) || 20,
  idleTimeoutMillis: parseInt(process.env.DB_POOL_IDLE_TIMEOUT, 10) || 30000,
  connectionTimeoutMillis: 5000,
  ...sslConfig,
});

// Monitor pool for connection issues
pool.on('error', (err) => {
  logger.error('Unexpected DB pool error', { error: err.message });
});

pool.on('connect', () => {
  logger.debug('New DB connection established from pool');
});

/**
 * Execute a parameterized query — always use this, NEVER string interpolation.
 * This is the CORE defense against SQL Injection.
 *
 * Usage: await query('SELECT * FROM users WHERE id = $1', [userId])
 */
const query = async (text, params) => {
  const start = Date.now();
  try {
    const result = await pool.query(text, params);
    const duration = Date.now() - start;

    // Log slow queries for performance monitoring
    if (duration > 1000) {
      logger.warn('Slow query detected', { duration, query: text });
    }

    return result;
  } catch (err) {
    logger.error('Database query error', {
      error: err.message,
      query: text,
      // Never log params — they may contain sensitive data
    });
    throw err;
  }
};

/**
 * Get a client for transactions.
 * Always call client.release() in a finally block!
 */
const getClient = async () => {
  const client = await pool.connect();
  return client;
};

/**
 * Initialize database schema on startup.
 * Uses IF NOT EXISTS for idempotency.
 */
const initializeDatabase = async () => {
  const client = await getClient();
  try {
    await client.query('BEGIN');

    // Enable UUID extension
    await client.query('CREATE EXTENSION IF NOT EXISTS "uuid-ossp"');
    await client.query('CREATE EXTENSION IF NOT EXISTS "pgcrypto"');

    // ── USERS TABLE ──────────────────────────────────────────────────────────
    // password_hash: Argon2/bcrypt hash, NEVER plaintext
    // failed_login_attempts: tracks brute force
    // locked_until: account lockout timestamp
    // email_verified: prevents login without verification
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id                    UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
        username              VARCHAR(50)  UNIQUE NOT NULL,
        email                 VARCHAR(255) UNIQUE NOT NULL,
        password_hash         VARCHAR(255) NOT NULL,
        role                  VARCHAR(50)  NOT NULL DEFAULT 'user',
        is_active             BOOLEAN      NOT NULL DEFAULT TRUE,
        email_verified        BOOLEAN      NOT NULL DEFAULT FALSE,
        mfa_enabled           BOOLEAN      NOT NULL DEFAULT FALSE,
        mfa_secret            TEXT,
        mfa_backup_codes      TEXT[],
        failed_login_attempts INTEGER      NOT NULL DEFAULT 0,
        locked_until          TIMESTAMPTZ,
        last_login            TIMESTAMPTZ,
        last_login_ip         INET,
        last_password_change  TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        created_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
        updated_at            TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      )
    `);

    // ── ROLES & PERMISSIONS TABLE ─────────────────────────────────────────────
    await client.query(`
      CREATE TABLE IF NOT EXISTS roles (
        id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
        name        VARCHAR(50) UNIQUE NOT NULL,
        description TEXT,
        created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS permissions (
        id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
        name        VARCHAR(100) UNIQUE NOT NULL,
        resource    VARCHAR(100) NOT NULL,
        action      VARCHAR(50)  NOT NULL,
        description TEXT,
        created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await client.query(`
      CREATE TABLE IF NOT EXISTS role_permissions (
        role_id       UUID REFERENCES roles(id) ON DELETE CASCADE,
        permission_id UUID REFERENCES permissions(id) ON DELETE CASCADE,
        PRIMARY KEY (role_id, permission_id)
      )
    `);

    // ── REFRESH TOKENS TABLE ─────────────────────────────────────────────────
    // Tokens are hashed — raw token never stored (same principle as passwords)
    await client.query(`
      CREATE TABLE IF NOT EXISTS refresh_tokens (
        id           UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
        user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash   VARCHAR(255) UNIQUE NOT NULL,
        family_id    UUID NOT NULL,
        device_info  JSONB,
        ip_address   INET,
        expires_at   TIMESTAMPTZ NOT NULL,
        revoked      BOOLEAN     NOT NULL DEFAULT FALSE,
        revoked_at   TIMESTAMPTZ,
        created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    // ── EMAIL VERIFICATION TOKENS TABLE ──────────────────────────────────────
    await client.query(`
      CREATE TABLE IF NOT EXISTS email_tokens (
        id         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
        user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash VARCHAR(255) UNIQUE NOT NULL,
        type       VARCHAR(50)  NOT NULL, -- 'email_verify' | 'password_reset'
        expires_at TIMESTAMPTZ  NOT NULL,
        used       BOOLEAN      NOT NULL DEFAULT FALSE,
        created_at TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      )
    `);

    // ── AUDIT LOG TABLE ───────────────────────────────────────────────────────
    // Immutable audit trail — never update/delete rows
    await client.query(`
      CREATE TABLE IF NOT EXISTS audit_logs (
        id          UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
        user_id     UUID REFERENCES users(id) ON DELETE SET NULL,
        event       VARCHAR(100) NOT NULL,
        resource    VARCHAR(100),
        ip_address  INET,
        user_agent  TEXT,
        metadata    JSONB,
        severity    VARCHAR(20)  NOT NULL DEFAULT 'info',
        created_at  TIMESTAMPTZ  NOT NULL DEFAULT NOW()
      )
    `);

    // ── INDEXES ───────────────────────────────────────────────────────────────
    await client.query('CREATE INDEX IF NOT EXISTS idx_users_email ON users(email)');
    await client.query('CREATE INDEX IF NOT EXISTS idx_users_username ON users(username)');
    await client.query('CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id)');
    await client.query('CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id)');
    await client.query('CREATE INDEX IF NOT EXISTS idx_audit_logs_user ON audit_logs(user_id)');
    await client.query('CREATE INDEX IF NOT EXISTS idx_audit_logs_event ON audit_logs(event)');
    await client.query('CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC)');

    // ── AUTO-UPDATE updated_at TRIGGER ───────────────────────────────────────
    await client.query(`
      CREATE OR REPLACE FUNCTION update_updated_at_column()
      RETURNS TRIGGER AS $$
      BEGIN NEW.updated_at = NOW(); RETURN NEW; END;
      $$ language 'plpgsql'
    `);

    await client.query(`
      DROP TRIGGER IF EXISTS update_users_updated_at ON users;
      CREATE TRIGGER update_users_updated_at
        BEFORE UPDATE ON users
        FOR EACH ROW EXECUTE FUNCTION update_updated_at_column()
    `);

    // ── SEED DEFAULT ROLES ────────────────────────────────────────────────────
    await client.query(`
      INSERT INTO roles (name, description) VALUES
        ('admin',     'Full system access'),
        ('moderator', 'Content moderation access'),
        ('user',      'Standard user access')
      ON CONFLICT (name) DO NOTHING
    `);

    await client.query('COMMIT');
    logger.info('Database schema initialized successfully');
  } catch (err) {
    await client.query('ROLLBACK');
    logger.error('Failed to initialize database schema', { error: err.message });
    throw err;
  } finally {
    client.release();
  }
};

module.exports = { query, getClient, initializeDatabase, pool };
