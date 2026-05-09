/**
 * USER CONTROLLER
 * ===============
 * Handles user profile management and admin operations.
 *
 * IDOR PREVENTION (Insecure Direct Object Reference):
 *  - Users can only access their own profile
 *  - Admin can access any profile
 *  - Enforced via requireOwnershipOrAdmin middleware
 *
 * PRIVILEGE ESCALATION PREVENTION:
 *  - Role changes are admin-only (enforced in middleware)
 *  - Role is re-fetched from DB on sensitive operations
 *  - Admins cannot change their own role
 *  - All role changes are audit-logged
 */

const { query } = require('../config/database');
const { hashPassword, verifyPassword } = require('../utils/crypto');
const { revokeAllUserTokens } = require('../services/tokenService');
const { assignRole } = require('../services/rbacService');
const { sendVerificationEmail, sendSecurityAlert } = require('../services/emailService');
const logger = require('../utils/logger');

// ── GET OWN PROFILE ───────────────────────────────────────────────────────────

const getProfile = async (req, res) => {
  try {
    const { rows } = await query(
      `SELECT id, username, email, role, is_active, email_verified,
              mfa_enabled, last_login, last_login_ip, created_at
       FROM users WHERE id = $1`,
      [req.user.id]
    );

    if (!rows[0]) return res.status(404).json({ error: 'User not found' });

    res.json({ user: rows[0] });
  } catch (err) {
    logger.error('Get profile error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch profile' });
  }
};

// ── CHANGE PASSWORD ───────────────────────────────────────────────────────────

const changePassword = async (req, res) => {
  const { currentPassword, newPassword } = req.body;
  const ip = req.ip;

  try {
    const { rows } = await query(
      'SELECT password_hash FROM users WHERE id = $1',
      [req.user.id]
    );

    const valid = await verifyPassword(currentPassword, rows[0].password_hash);
    if (!valid) {
      logger.security('PASSWORD_CHANGE_WRONG_CURRENT', { userId: req.user.id, ip });
      return res.status(401).json({ error: 'Current password is incorrect' });
    }

    const newHash = await hashPassword(newPassword);

    await query(
      `UPDATE users
       SET password_hash = $1, last_password_change = NOW()
       WHERE id = $2`,
      [newHash, req.user.id]
    );

    // Revoke all OTHER sessions (not current — user stays logged in)
    // In higher-security contexts, revoke ALL sessions and require re-login
    await revokeAllUserTokens(req.user.id);

    const { rows: userRows } = await query('SELECT email FROM users WHERE id = $1', [req.user.id]);
    await sendSecurityAlert(userRows[0].email, 'Password Changed', `Your password was changed from IP: ${ip}`);

    logger.security('PASSWORD_CHANGED', { userId: req.user.id, ip });

    res.json({ message: 'Password changed successfully. Please log in again.' });
  } catch (err) {
    logger.error('Change password error', { error: err.message });
    res.status(500).json({ error: 'Password change failed' });
  }
};

// ── UPDATE PROFILE ────────────────────────────────────────────────────────────

const updateProfile = async (req, res) => {
  const { email } = req.body;

  try {
    if (email) {
      // Check if email is taken
      const { rows: existing } = await query(
        'SELECT id FROM users WHERE email = $1 AND id != $2',
        [email, req.user.id]
      );
      if (existing.length > 0) {
        return res.status(409).json({ error: 'Email already in use' });
      }

      await query(
        `UPDATE users SET email = $1, email_verified = FALSE WHERE id = $2`,
        [email, req.user.id]
      );

      // Re-send verification for new email
      await sendVerificationEmail(req.user.id, email, req.user.username);
    }

    const { rows } = await query(
      'SELECT id, username, email, role, email_verified FROM users WHERE id = $1',
      [req.user.id]
    );

    res.json({ message: 'Profile updated', user: rows[0] });
  } catch (err) {
    logger.error('Update profile error', { error: err.message });
    res.status(500).json({ error: 'Profile update failed' });
  }
};

// ── ADMIN: LIST USERS ─────────────────────────────────────────────────────────

const listUsers = async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit, 10) || 20));
  const offset = (page - 1) * limit;

  try {
    const { rows } = await query(
      `SELECT id, username, email, role, is_active, email_verified,
              mfa_enabled, last_login, created_at,
              COUNT(*) OVER() as total_count
       FROM users
       ORDER BY created_at DESC
       LIMIT $1 OFFSET $2`,
      [limit, offset]
    );

    const total = rows[0]?.total_count || 0;

    res.json({
      users: rows.map(({ total_count, ...user }) => user),
      pagination: {
        page,
        limit,
        total: parseInt(total, 10),
        pages: Math.ceil(total / limit),
      },
    });
  } catch (err) {
    logger.error('List users error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch users' });
  }
};

// ── ADMIN: GET ANY USER ────────────────────────────────────────────────────────

const getUserById = async (req, res) => {
  try {
    const { rows } = await query(
      `SELECT id, username, email, role, is_active, email_verified,
              mfa_enabled, failed_login_attempts, locked_until,
              last_login, last_login_ip, created_at
       FROM users WHERE id = $1`,
      [req.params.id]
    );

    if (!rows[0]) return res.status(404).json({ error: 'User not found' });

    res.json({ user: rows[0] });
  } catch (err) {
    logger.error('Get user error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch user' });
  }
};

// ── ADMIN: CHANGE USER ROLE ────────────────────────────────────────────────────

const changeUserRole = async (req, res) => {
  const { role } = req.body;
  const targetUserId = req.params.id;

  try {
    await assignRole(req.user.id, targetUserId, role);

    // Force re-login after role change
    await revokeAllUserTokens(targetUserId);

    res.json({ message: `Role updated to ${role}. User must log in again.` });
  } catch (err) {
    if (err.code === 'SELF_ROLE_MODIFICATION') {
      return res.status(400).json({ error: err.message });
    }
    logger.error('Change role error', { error: err.message });
    res.status(500).json({ error: 'Role change failed' });
  }
};

// ── ADMIN: TOGGLE USER ACTIVE STATUS ─────────────────────────────────────────

const toggleUserActive = async (req, res) => {
  const targetUserId = req.params.id;

  if (targetUserId === req.user.id) {
    return res.status(400).json({ error: 'Cannot deactivate your own account' });
  }

  try {
    const { rows } = await query(
      'UPDATE users SET is_active = NOT is_active WHERE id = $1 RETURNING is_active',
      [targetUserId]
    );

    if (!rows[0]) return res.status(404).json({ error: 'User not found' });

    if (!rows[0].is_active) {
      // Revoke all sessions when deactivating
      await revokeAllUserTokens(targetUserId);
    }

    logger.security('USER_ACTIVE_TOGGLED', {
      adminId: req.user.id,
      targetUserId,
      newStatus: rows[0].is_active,
    });

    res.json({
      message: `User ${rows[0].is_active ? 'activated' : 'deactivated'}`,
      isActive: rows[0].is_active,
    });
  } catch (err) {
    logger.error('Toggle user error', { error: err.message });
    res.status(500).json({ error: 'Operation failed' });
  }
};

// ── ADMIN: VIEW AUDIT LOGS ────────────────────────────────────────────────────

const getAuditLogs = async (req, res) => {
  const page = Math.max(1, parseInt(req.query.page, 10) || 1);
  const limit = Math.min(100, parseInt(req.query.limit, 10) || 50);
  const offset = (page - 1) * limit;
  const userId = req.query.userId;
  const event = req.query.event;

  try {
    const conditions = [];
    const params = [limit, offset];
    let paramIndex = 3;

    if (userId) {
      conditions.push(`user_id = $${paramIndex++}`);
      params.push(userId);
    }
    if (event) {
      conditions.push(`event ILIKE $${paramIndex++}`);
      params.push(`%${event}%`);
    }

    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';

    const { rows } = await query(
      `SELECT id, user_id, event, resource, ip_address, metadata, severity, created_at,
              COUNT(*) OVER() as total_count
       FROM audit_logs
       ${whereClause}
       ORDER BY created_at DESC
       LIMIT $1 OFFSET $2`,
      params
    );

    const total = rows[0]?.total_count || 0;

    res.json({
      logs: rows.map(({ total_count, ...log }) => log),
      pagination: { page, limit, total: parseInt(total, 10) },
    });
  } catch (err) {
    logger.error('Audit logs error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch audit logs' });
  }
};

module.exports = {
  getProfile,
  changePassword,
  updateProfile,
  listUsers,
  getUserById,
  changeUserRole,
  toggleUserActive,
  getAuditLogs,
};
