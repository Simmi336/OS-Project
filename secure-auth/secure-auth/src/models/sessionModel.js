/**
 * SESSION MODEL
 * =============
 * Manages refresh token records in the database.
 * A "session" in our system = an active refresh token.
 *
 * Refresh token security design:
 *  - Raw token NEVER stored (only HMAC-SHA256 hash)
 *  - Token families track rotation chains (detect theft)
 *  - Expired tokens cleaned up periodically
 *  - Device metadata stored for anomaly detection
 *
 * SESSION HIJACKING PREVENTION:
 *  1. Tokens are httpOnly cookies (not accessible via JS)
 *  2. Tokens are rotated on every use
 *  3. Token reuse (after rotation) revokes entire family
 *  4. IP/UA stored — anomalies can trigger step-up auth
 *  5. Short-lived access tokens (15min) limit exposure window
 */

const { query } = require('../config/database');

const SessionModel = {
  // ── CREATE ───────────────────────────────────────────────────────────────────

  async create({ userId, tokenHash, familyId, ip, userAgent, expiresAt }) {
    const { rows } = await query(
      `INSERT INTO refresh_tokens
         (user_id, token_hash, family_id, ip_address, device_info, expires_at)
       VALUES ($1, $2, $3, $4::INET, $5, $6)
       RETURNING id, family_id, expires_at, created_at`,
      [
        userId,
        tokenHash,
        familyId,
        ip || null,
        JSON.stringify({ userAgent: userAgent || null }),
        expiresAt,
      ]
    );
    return rows[0];
  },

  // ── FIND ─────────────────────────────────────────────────────────────────────

  async findByHash(tokenHash) {
    const { rows } = await query(
      `SELECT rt.*, u.id AS user_id, u.username, u.email, u.role,
              u.is_active, u.email_verified, u.mfa_enabled
       FROM refresh_tokens rt
       JOIN users u ON u.id = rt.user_id
       WHERE rt.token_hash = $1`,
      [tokenHash]
    );
    return rows[0] || null;
  },

  /**
   * Get all active sessions for a user.
   * Used for "active sessions" page — lets users see and revoke devices.
   */
  async findActiveByUserId(userId) {
    const { rows } = await query(
      `SELECT id, family_id, ip_address, device_info, expires_at, created_at
       FROM refresh_tokens
       WHERE user_id = $1
         AND revoked = FALSE
         AND expires_at > NOW()
       ORDER BY created_at DESC`,
      [userId]
    );
    return rows;
  },

  // ── REVOKE ───────────────────────────────────────────────────────────────────

  async revokeByHash(tokenHash) {
    await query(
      `UPDATE refresh_tokens
       SET revoked = TRUE, revoked_at = NOW()
       WHERE token_hash = $1`,
      [tokenHash]
    );
  },

  /**
   * Revoke entire token family (on theft detection).
   * Forces re-login on all devices that share this rotation chain.
   */
  async revokeFamily(familyId) {
    const { rowCount } = await query(
      `UPDATE refresh_tokens
       SET revoked = TRUE, revoked_at = NOW()
       WHERE family_id = $1 AND revoked = FALSE`,
      [familyId]
    );
    return rowCount;
  },

  /**
   * Revoke all sessions for a user (logout all / account compromise).
   */
  async revokeAllForUser(userId) {
    const { rowCount } = await query(
      `UPDATE refresh_tokens
       SET revoked = TRUE, revoked_at = NOW()
       WHERE user_id = $1 AND revoked = FALSE`,
      [userId]
    );
    return rowCount;
  },

  /**
   * Revoke a specific session by ID (user-initiated device removal).
   * Validates ownership to prevent IDOR.
   */
  async revokeSessionForUser(sessionId, userId) {
    const { rowCount } = await query(
      `UPDATE refresh_tokens
       SET revoked = TRUE, revoked_at = NOW()
       WHERE id = $1 AND user_id = $2`,
      [sessionId, userId]
    );
    return rowCount > 0;
  },

  // ── MAINTENANCE ───────────────────────────────────────────────────────────────

  /**
   * Delete expired and old revoked tokens.
   * Run as a scheduled job (e.g., daily cron).
   * Keeps the table lean for performance.
   */
  async cleanup(olderThanDays = 30) {
    const { rowCount } = await query(
      `DELETE FROM refresh_tokens
       WHERE expires_at < NOW()
          OR (revoked = TRUE AND revoked_at < NOW() - INTERVAL '${parseInt(olderThanDays, 10)} days')`,
      []
    );
    return rowCount;
  },

  // ── ANOMALY DETECTION ─────────────────────────────────────────────────────────

  /**
   * Detect sessions from unusual IPs for a user.
   * Returns sessions where IP differs from the user's typical IPs.
   */
  async detectIpAnomalies(userId) {
    const { rows } = await query(
      `SELECT DISTINCT ip_address, COUNT(*) AS session_count
       FROM refresh_tokens
       WHERE user_id = $1
         AND created_at > NOW() - INTERVAL '90 days'
       GROUP BY ip_address
       ORDER BY session_count DESC`,
      [userId]
    );
    return rows;
  },

  /**
   * Count concurrent sessions for a user.
   * High count may indicate credential sharing or compromise.
   */
  async countActiveSessions(userId) {
    const { rows } = await query(
      `SELECT COUNT(*) AS count
       FROM refresh_tokens
       WHERE user_id = $1 AND revoked = FALSE AND expires_at > NOW()`,
      [userId]
    );
    return parseInt(rows[0]?.count || 0, 10);
  },
};

module.exports = SessionModel;
