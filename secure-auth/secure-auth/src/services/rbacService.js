/**
 * ROLE-BASED ACCESS CONTROL (RBAC) SERVICE
 * =========================================
 * Implements the principle of least privilege:
 *  - Every user has the minimum permissions needed
 *  - Permissions are checked server-side on EVERY request
 *  - Role hierarchy: admin > moderator > user
 *  - Roles cannot be self-assigned (privilege escalation prevention)
 *
 * PRIVILEGE ESCALATION PREVENTION:
 *  1. Roles are stored server-side in DB (not in JWT claims alone)
 *  2. JWT role claims are validated against DB on sensitive operations
 *  3. Role changes require admin privileges + audit trail
 *  4. Users cannot modify their own role
 *  5. Admin operations require re-authentication (step-up auth)
 *
 * Defense against JWT claim tampering:
 *  - JWT is signed — tampering breaks signature verification
 *  - For sensitive endpoints, role is re-fetched from DB
 */

const { query } = require('../config/database');
const logger = require('../utils/logger');

// Role hierarchy — higher number = more privileges
const ROLE_HIERARCHY = {
  user: 1,
  moderator: 2,
  admin: 3,
};

// Permission definitions: resource:action
const PERMISSIONS = {
  // User management
  'users:read:own': ['user', 'moderator', 'admin'],
  'users:update:own': ['user', 'moderator', 'admin'],
  'users:delete:own': ['user', 'moderator', 'admin'],
  'users:read:any': ['moderator', 'admin'],
  'users:update:any': ['admin'],
  'users:delete:any': ['admin'],

  // Role management — admin only
  'roles:assign': ['admin'],
  'roles:read': ['moderator', 'admin'],

  // Content moderation
  'content:moderate': ['moderator', 'admin'],

  // System administration
  'system:logs:read': ['admin'],
  'system:config:read': ['admin'],
  'system:config:write': ['admin'],
};

/**
 * Check if a role has a specific permission.
 *
 * @param {string} role - User's role
 * @param {string} permission - Permission to check (e.g., 'users:read:any')
 * @returns {boolean}
 */
const hasPermission = (role, permission) => {
  const allowedRoles = PERMISSIONS[permission];
  if (!allowedRoles) {
    logger.warn(`Permission "${permission}" not defined in RBAC policy`);
    return false; // Deny by default (fail-closed)
  }
  return allowedRoles.includes(role);
};

/**
 * Check if requester has equal or higher role than target.
 * Prevents privilege escalation (e.g., user promoting self to admin).
 *
 * @param {string} requesterRole
 * @param {string} targetRole
 * @returns {boolean}
 */
const isHigherOrEqualRole = (requesterRole, targetRole) => {
  return (ROLE_HIERARCHY[requesterRole] || 0) >= (ROLE_HIERARCHY[targetRole] || 0);
};

/**
 * Get user permissions from DB (used for sensitive operations).
 * Bypasses JWT cache to get current server-side truth.
 *
 * @param {string} userId
 * @returns {string} Current role from DB
 */
const getUserRoleFromDb = async (userId) => {
  const { rows } = await query(
    'SELECT role FROM users WHERE id = $1 AND is_active = TRUE',
    [userId]
  );

  if (!rows[0]) {
    throw new Error('User not found or inactive');
  }

  return rows[0].role;
};

/**
 * Log RBAC decision for audit trail.
 * All permission checks on sensitive resources should be logged.
 */
const auditPermissionCheck = async (userId, permission, granted, resourceId = null) => {
  await query(
    `INSERT INTO audit_logs (user_id, event, resource, metadata, severity)
     VALUES ($1, $2, $3, $4, $5)`,
    [
      userId,
      granted ? 'PERMISSION_GRANTED' : 'PERMISSION_DENIED',
      permission,
      JSON.stringify({ resourceId }),
      granted ? 'info' : 'warn',
    ]
  );
};

/**
 * Assign a role to a user.
 * Requires admin privileges — enforced at middleware level.
 *
 * @param {string} adminId - ID of admin making the change
 * @param {string} targetUserId - User being modified
 * @param {string} newRole - New role to assign
 */
const assignRole = async (adminId, targetUserId, newRole) => {
  if (!ROLE_HIERARCHY[newRole]) {
    throw new Error(`Invalid role: ${newRole}`);
  }

  // Prevent self-modification of role
  if (adminId === targetUserId) {
    throw Object.assign(
      new Error('Administrators cannot modify their own role'),
      { code: 'SELF_ROLE_MODIFICATION' }
    );
  }

  const { rows } = await query(
    'SELECT role FROM users WHERE id = $1',
    [targetUserId]
  );

  if (!rows[0]) throw new Error('Target user not found');

  const previousRole = rows[0].role;

  await query(
    'UPDATE users SET role = $1 WHERE id = $2',
    [newRole, targetUserId]
  );

  // Audit log for role changes
  await query(
    `INSERT INTO audit_logs (user_id, event, resource, metadata, severity)
     VALUES ($1, 'ROLE_CHANGED', 'users', $2, 'warn')`,
    [
      adminId,
      JSON.stringify({ targetUserId, previousRole, newRole }),
    ]
  );

  logger.security('ROLE_CHANGED', {
    adminId,
    targetUserId,
    previousRole,
    newRole,
  });
};

module.exports = {
  hasPermission,
  isHigherOrEqualRole,
  getUserRoleFromDb,
  auditPermissionCheck,
  assignRole,
  PERMISSIONS,
  ROLE_HIERARCHY,
};
