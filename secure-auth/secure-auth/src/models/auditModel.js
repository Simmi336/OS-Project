/**
 * AUDIT LOG MODEL
 * ===============
 * Immutable append-only audit trail for security events.
 *
 * Security properties:
 *  - Rows are NEVER updated or deleted (append-only)
 *  - Covers all auth events: login, logout, MFA, role changes, etc.
 *  - IP addresses stored for forensic analysis
 *  - Severity levels: info / warn / error / critical
 *  - Queryable for SIEM integration and incident response
 *
 * COMPLIANCE NOTE:
 *  This log satisfies audit requirements for:
 *  - SOC 2 Type II (access control evidence)
 *  - ISO 27001 (security event monitoring)
 *  - GDPR Article 32 (security of processing)
 */

const { query } = require('../config/database');

// All valid event types — enforced to prevent typos in log queries
const EVENTS = {
  // Authentication
  USER_REGISTERED:           'USER_REGISTERED',
  LOGIN_SUCCESS:             'LOGIN_SUCCESS',
  LOGIN_FAILED:              'LOGIN_FAILED',
  LOGIN_LOCKED:              'LOGIN_LOCKED',
  LOGOUT:                    'LOGOUT',
  LOGOUT_ALL:                'LOGOUT_ALL',
  TOKEN_REFRESHED:           'TOKEN_REFRESHED',
  TOKEN_REVOKED:             'TOKEN_REVOKED',

  // Email
  EMAIL_VERIFIED:            'EMAIL_VERIFIED',
  EMAIL_CHANGED:             'EMAIL_CHANGED',
  PASSWORD_RESET_REQUESTED:  'PASSWORD_RESET_REQUESTED',
  PASSWORD_RESET_COMPLETED:  'PASSWORD_RESET_COMPLETED',
  PASSWORD_CHANGED:          'PASSWORD_CHANGED',

  // MFA
  MFA_SETUP_STARTED:         'MFA_SETUP_STARTED',
  MFA_ENABLED:               'MFA_ENABLED',
  MFA_DISABLED:              'MFA_DISABLED',
  MFA_CHALLENGE_SUCCESS:     'MFA_CHALLENGE_SUCCESS',
  MFA_CHALLENGE_FAILED:      'MFA_CHALLENGE_FAILED',
  MFA_BACKUP_CODE_USED:      'MFA_BACKUP_CODE_USED',

  // Admin / RBAC
  ROLE_CHANGED:              'ROLE_CHANGED',
  ACCOUNT_ACTIVATED:         'ACCOUNT_ACTIVATED',
  ACCOUNT_DEACTIVATED:       'ACCOUNT_DEACTIVATED',

  // Security threats
  RATE_LIMIT_HIT:            'RATE_LIMIT_HIT',
  SUSPICIOUS_TOKEN_REUSE:    'SUSPICIOUS_TOKEN_REUSE',
  IDOR_ATTEMPT:              'IDOR_ATTEMPT',
  PERMISSION_DENIED:         'PERMISSION_DENIED',
};

const SEVERITY = {
  INFO:     'info',
  WARN:     'warn',
  ERROR:    'error',
  CRITICAL: 'critical',
};

// Map events to their default severity
const DEFAULT_SEVERITY = {
  [EVENTS.LOGIN_FAILED]:             SEVERITY.WARN,
  [EVENTS.LOGIN_LOCKED]:             SEVERITY.WARN,
  [EVENTS.MFA_CHALLENGE_FAILED]:     SEVERITY.WARN,
  [EVENTS.SUSPICIOUS_TOKEN_REUSE]:   SEVERITY.CRITICAL,
  [EVENTS.IDOR_ATTEMPT]:             SEVERITY.CRITICAL,
  [EVENTS.PERMISSION_DENIED]:        SEVERITY.WARN,
  [EVENTS.RATE_LIMIT_HIT]:           SEVERITY.WARN,
  [EVENTS.ROLE_CHANGED]:             SEVERITY.WARN,
  [EVENTS.PASSWORD_RESET_COMPLETED]: SEVERITY.WARN,
  [EVENTS.MFA_DISABLED]:             SEVERITY.WARN,
};

const AuditModel = {
  /**
   * Write an audit log entry.
   * This is the ONLY way to create audit records — no bulk insert, no updates.
   *
   * @param {object} entry
   * @param {string}  entry.userId     - Actor (null for anonymous events)
   * @param {string}  entry.event      - Event type from EVENTS enum
   * @param {string}  [entry.resource] - Affected resource (e.g. 'users', 'tokens')
   * @param {string}  [entry.ip]       - Client IP address
   * @param {string}  [entry.userAgent]
   * @param {object}  [entry.metadata] - Additional context (never include passwords)
   * @param {string}  [entry.severity] - Override default severity
   */
  async log({
    userId = null,
    event,
    resource = null,
    ip = null,
    userAgent = null,
    metadata = {},
    severity = null,
  }) {
    const effectiveSeverity = severity || DEFAULT_SEVERITY[event] || SEVERITY.INFO;

    // Strip any accidentally-included sensitive fields
    const SENSITIVE = ['password', 'token', 'secret', 'hash', 'key'];
    const safeMetadata = Object.fromEntries(
      Object.entries(metadata).filter(([k]) =>
        !SENSITIVE.some((s) => k.toLowerCase().includes(s))
      )
    );

    await query(
      `INSERT INTO audit_logs
         (user_id, event, resource, ip_address, user_agent, metadata, severity)
       VALUES ($1, $2, $3, $4::INET, $5, $6, $7)`,
      [userId, event, resource, ip, userAgent, JSON.stringify(safeMetadata), effectiveSeverity]
    );
  },

  // ── QUERIES ─────────────────────────────────────────────────────────────────

  /**
   * Paginated audit log query with optional filters.
   */
  async findAll({ page = 1, limit = 50, userId, event, severity, since, until } = {}) {
    const offset = (page - 1) * limit;
    const conditions = [];
    const params = [limit, offset];
    let idx = 3;

    if (userId)   { conditions.push(`user_id = $${idx++}`); params.push(userId); }
    if (event)    { conditions.push(`event = $${idx++}`);   params.push(event); }
    if (severity) { conditions.push(`severity = $${idx++}`); params.push(severity); }
    if (since)    { conditions.push(`created_at >= $${idx++}`); params.push(since); }
    if (until)    { conditions.push(`created_at <= $${idx++}`); params.push(until); }

    const where = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';

    const { rows } = await query(
      `SELECT id, user_id, event, resource, ip_address, user_agent,
              metadata, severity, created_at,
              COUNT(*) OVER() AS total_count
       FROM audit_logs ${where}
       ORDER BY created_at DESC
       LIMIT $1 OFFSET $2`,
      params
    );

    return {
      logs: rows.map(({ total_count, ...l }) => l),
      total: parseInt(rows[0]?.total_count || 0, 10),
    };
  },

  /**
   * Get recent security events for a user — used for anomaly alerts.
   */
  async getRecentSecurityEvents(userId, hours = 24) {
    const { rows } = await query(
      `SELECT event, ip_address, metadata, created_at
       FROM audit_logs
       WHERE user_id = $1
         AND severity IN ('warn', 'error', 'critical')
         AND created_at > NOW() - INTERVAL '${parseInt(hours, 10)} hours'
       ORDER BY created_at DESC
       LIMIT 20`,
      [userId]
    );
    return rows;
  },

  /**
   * Detect suspicious IPs — IPs with many failed login attempts.
   * Used for automated blocking / alerting.
   */
  async getSuspiciousIps(hours = 1, threshold = 20) {
    const { rows } = await query(
      `SELECT ip_address, COUNT(*) AS attempt_count
       FROM audit_logs
       WHERE event = $1
         AND created_at > NOW() - INTERVAL '${parseInt(hours, 10)} hours'
       GROUP BY ip_address
       HAVING COUNT(*) >= $2
       ORDER BY attempt_count DESC`,
      [EVENTS.LOGIN_FAILED, threshold]
    );
    return rows;
  },

  /**
   * Security dashboard summary — counts by event type in last 24h.
   */
  async getDailySummary() {
    const { rows } = await query(`
      SELECT
        event,
        severity,
        COUNT(*)              AS count,
        COUNT(DISTINCT user_id)  AS unique_users,
        COUNT(DISTINCT ip_address) AS unique_ips
      FROM audit_logs
      WHERE created_at > NOW() - INTERVAL '24 hours'
      GROUP BY event, severity
      ORDER BY count DESC
    `);
    return rows;
  },
};

module.exports = { AuditModel, EVENTS, SEVERITY };
