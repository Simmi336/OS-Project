/**
 * USER MODEL
 * ==========
 * Data-access layer for the users table.
 * All SQL lives here — controllers never write raw queries.
 *
 * Benefits for security:
 *  - Single place to audit all DB interactions
 *  - Parameterized queries enforced by convention
 *  - Field whitelisting on updates (prevents mass assignment)
 *  - Sensitive fields (password_hash, mfa_secret) never returned
 *    from public-facing methods
 */

const { query, getClient } = require('../config/database');

// Fields safe to return to the client (no secrets)
const PUBLIC_FIELDS = `
  id, username, email, role, is_active, email_verified,
  mfa_enabled, last_login, last_login_ip, created_at, updated_at
`;

// Fields needed for auth operations (internal only)
const AUTH_FIELDS = `
  id, username, email, password_hash, role, is_active,
  email_verified, mfa_enabled, mfa_secret, mfa_backup_codes,
  failed_login_attempts, locked_until, last_login, last_login_ip
`;

const UserModel = {
  // ── FIND ────────────────────────────────────────────────────────────────────

  async findById(id) {
    const { rows } = await query(
      `SELECT ${PUBLIC_FIELDS} FROM users WHERE id = $1`,
      [id]
    );
    return rows[0] || null;
  },

  async findByIdForAuth(id) {
    const { rows } = await query(
      `SELECT ${AUTH_FIELDS} FROM users WHERE id = $1`,
      [id]
    );
    return rows[0] || null;
  },

  /**
   * Find by username OR email (for login — user may enter either).
   * Case-insensitive match on both fields.
   */
  async findByUsernameOrEmail(identifier) {
    const normalized = identifier.toLowerCase().trim();
    const { rows } = await query(
      `SELECT ${AUTH_FIELDS}
       FROM users
       WHERE LOWER(username) = $1 OR LOWER(email) = $1`,
      [normalized]
    );
    return rows[0] || null;
  },

  async findByEmail(email) {
    const { rows } = await query(
      `SELECT ${AUTH_FIELDS} FROM users WHERE LOWER(email) = LOWER($1)`,
      [email]
    );
    return rows[0] || null;
  },

  async findByUsername(username) {
    const { rows } = await query(
      `SELECT ${PUBLIC_FIELDS} FROM users WHERE LOWER(username) = LOWER($1)`,
      [username]
    );
    return rows[0] || null;
  },

  /**
   * Paginated user list for admin panel.
   * Uses window function for total count in single query.
   */
  async findAll({ page = 1, limit = 20, search = null, role = null } = {}) {
    const offset = (page - 1) * limit;
    const conditions = [];
    const params = [limit, offset];
    let idx = 3;

    if (search) {
      conditions.push(`(LOWER(username) LIKE $${idx} OR LOWER(email) LIKE $${idx})`);
      params.push(`%${search.toLowerCase()}%`);
      idx++;
    }
    if (role) {
      conditions.push(`role = $${idx}`);
      params.push(role);
      idx++;
    }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const { rows } = await query(
      `SELECT ${PUBLIC_FIELDS}, COUNT(*) OVER() AS total_count
       FROM users ${where}
       ORDER BY created_at DESC
       LIMIT $1 OFFSET $2`,
      params
    );

    return {
      users: rows.map(({ total_count, ...u }) => u),
      total: parseInt(rows[0]?.total_count || 0, 10),
    };
  },

  // ── CREATE ───────────────────────────────────────────────────────────────────

  /**
   * Create a new user inside an existing DB transaction client.
   * Caller is responsible for BEGIN/COMMIT/ROLLBACK.
   */
  async createWithClient(client, { username, email, passwordHash, role = 'user' }) {
    const { rows } = await client.query(
      `INSERT INTO users (username, email, password_hash, role)
       VALUES ($1, $2, $3, $4)
       RETURNING id, username, email, role, created_at`,
      [username.toLowerCase(), email.toLowerCase(), passwordHash, role]
    );
    return rows[0];
  },

  // ── UPDATE ───────────────────────────────────────────────────────────────────

  async updateEmail(id, email) {
    const { rows } = await query(
      `UPDATE users
       SET email = $1, email_verified = FALSE, updated_at = NOW()
       WHERE id = $2
       RETURNING ${PUBLIC_FIELDS}`,
      [email.toLowerCase(), id]
    );
    return rows[0] || null;
  },

  async updatePassword(id, passwordHash) {
    await query(
      `UPDATE users
       SET password_hash = $1, last_password_change = NOW(), updated_at = NOW()
       WHERE id = $2`,
      [passwordHash, id]
    );
  },

  async updateRole(id, role) {
    const { rows } = await query(
      `UPDATE users SET role = $1, updated_at = NOW()
       WHERE id = $2 RETURNING id, role`,
      [role, id]
    );
    return rows[0] || null;
  },

  async setEmailVerified(id, verified = true) {
    await query(
      'UPDATE users SET email_verified = $1, updated_at = NOW() WHERE id = $2',
      [verified, id]
    );
  },

  async setActive(id, isActive) {
    const { rows } = await query(
      `UPDATE users SET is_active = $1, updated_at = NOW()
       WHERE id = $2 RETURNING id, is_active`,
      [isActive, id]
    );
    return rows[0] || null;
  },

  // ── LOGIN STATE ───────────────────────────────────────────────────────────────

  async recordSuccessfulLogin(id, ip) {
    await query(
      `UPDATE users
       SET last_login = NOW(), last_login_ip = $1::INET,
           failed_login_attempts = 0, locked_until = NULL,
           updated_at = NOW()
       WHERE id = $2`,
      [ip, id]
    );
  },

  async incrementFailedAttempts(id) {
    const { rows } = await query(
      `UPDATE users
       SET failed_login_attempts = failed_login_attempts + 1, updated_at = NOW()
       WHERE id = $1
       RETURNING failed_login_attempts`,
      [id]
    );
    return rows[0]?.failed_login_attempts || 0;
  },

  async lockAccount(id, lockedUntil) {
    await query(
      `UPDATE users SET locked_until = $1, updated_at = NOW() WHERE id = $2`,
      [lockedUntil, id]
    );
  },

  async unlockAccount(id) {
    await query(
      `UPDATE users
       SET locked_until = NULL, failed_login_attempts = 0, updated_at = NOW()
       WHERE id = $1`,
      [id]
    );
  },

  // ── MFA ────────────────────────────────────────────────────────────────────

  async setMfaSecret(id, encryptedSecret, hashedBackupCodes) {
    await query(
      `UPDATE users
       SET mfa_secret = $1, mfa_backup_codes = $2, updated_at = NOW()
       WHERE id = $3`,
      [encryptedSecret, hashedBackupCodes, id]
    );
  },

  async enableMfa(id) {
    await query(
      'UPDATE users SET mfa_enabled = TRUE, updated_at = NOW() WHERE id = $1',
      [id]
    );
  },

  async disableMfa(id) {
    await query(
      `UPDATE users
       SET mfa_enabled = FALSE, mfa_secret = NULL, mfa_backup_codes = NULL,
           updated_at = NOW()
       WHERE id = $1`,
      [id]
    );
  },

  async updateBackupCodes(id, hashedCodes) {
    await query(
      'UPDATE users SET mfa_backup_codes = $1, updated_at = NOW() WHERE id = $2',
      [hashedCodes, id]
    );
  },

  // ── EXISTENCE CHECKS ─────────────────────────────────────────────────────────

  async existsByEmail(email) {
    const { rows } = await query(
      'SELECT 1 FROM users WHERE LOWER(email) = LOWER($1)',
      [email]
    );
    return rows.length > 0;
  },

  async existsByUsername(username) {
    const { rows } = await query(
      'SELECT 1 FROM users WHERE LOWER(username) = LOWER($1)',
      [username]
    );
    return rows.length > 0;
  },

  /**
   * Atomic uniqueness check for registration race conditions.
   * Returns which field(s) are taken.
   */
  async checkUniqueness(username, email) {
    const { rows } = await query(
      `SELECT
         MAX(CASE WHEN LOWER(username) = LOWER($1) THEN 1 ELSE 0 END) AS username_taken,
         MAX(CASE WHEN LOWER(email)    = LOWER($2) THEN 1 ELSE 0 END) AS email_taken
       FROM users`,
      [username, email]
    );
    return {
      usernameTaken: rows[0]?.username_taken === 1,
      emailTaken: rows[0]?.email_taken === 1,
    };
  },

  // ── STATS (admin dashboard) ──────────────────────────────────────────────────

  async getStats() {
    const { rows } = await query(`
      SELECT
        COUNT(*)                                         AS total_users,
        COUNT(*) FILTER (WHERE is_active = TRUE)         AS active_users,
        COUNT(*) FILTER (WHERE email_verified = TRUE)    AS verified_users,
        COUNT(*) FILTER (WHERE mfa_enabled = TRUE)       AS mfa_users,
        COUNT(*) FILTER (WHERE role = 'admin')           AS admin_count,
        COUNT(*) FILTER (WHERE created_at > NOW() - INTERVAL '7 days')  AS new_last_7d,
        COUNT(*) FILTER (WHERE last_login  > NOW() - INTERVAL '30 days') AS active_last_30d
      FROM users
    `);
    return rows[0];
  },
};

module.exports = UserModel;
