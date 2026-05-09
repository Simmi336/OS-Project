/**
 * SCHEDULED BACKGROUND JOBS
 * ==========================
 * Security maintenance tasks that run on a schedule:
 *
 *  Job 1 — Token Cleanup       (daily  @ 02:00)
 *    Removes expired & old revoked refresh tokens from DB.
 *    Keeps the refresh_tokens table lean for query performance.
 *
 *  Job 2 — Suspicious IP Scan  (hourly)
 *    Detects IPs with excessive failed login attempts.
 *    Logs findings for SIEM integration or alerting.
 *
 *  Job 3 — Account Lockout Expiry (every 5 min)
 *    Clears DB lockouts that have passed their expiry time.
 *    Redis TTL handles the fast path; this is the fallback.
 *
 *  Job 4 — Stale Session Audit (weekly)
 *    Flags sessions older than 30 days that are still active.
 *    Prompts review — legitimate long-lived sessions should be rare.
 *
 * Implementation note: Uses simple setInterval for single-server deployments.
 * In a multi-server environment, use a distributed job queue (Bull, Agenda)
 * with a Redis lock to prevent duplicate execution.
 */

const SessionModel = require('../models/sessionModel');
const { AuditModel, EVENTS } = require('../models/auditModel');
const { query } = require('../config/database');
const logger = require('../utils/logger');

// ── HELPERS ───────────────────────────────────────────────────────────────────

const runSafely = async (jobName, fn) => {
  try {
    logger.info(`Job started: ${jobName}`);
    const start = Date.now();
    const result = await fn();
    logger.info(`Job completed: ${jobName}`, {
      duration: Date.now() - start,
      result,
    });
    return result;
  } catch (err) {
    logger.error(`Job failed: ${jobName}`, { error: err.message });
  }
};

// ── JOB 1: TOKEN CLEANUP ──────────────────────────────────────────────────────

const tokenCleanupJob = async () => {
  return runSafely('TOKEN_CLEANUP', async () => {
    const deleted = await SessionModel.cleanup(30); // Keep 30 days of history

    await AuditModel.log({
      userId:   null,
      event:    'TOKEN_CLEANUP_JOB',
      resource: 'refresh_tokens',
      metadata: { deleted },
    });

    return { deleted };
  });
};

// ── JOB 2: SUSPICIOUS IP SCANNER ─────────────────────────────────────────────

const suspiciousIpScanJob = async () => {
  return runSafely('SUSPICIOUS_IP_SCAN', async () => {
    // IPs with 20+ failed logins in the last hour
    const suspiciousIps = await AuditModel.getSuspiciousIps(1, 20);

    if (suspiciousIps.length > 0) {
      logger.security('SUSPICIOUS_IPS_DETECTED', {
        count: suspiciousIps.length,
        ips: suspiciousIps.map((r) => ({
          ip: r.ip_address,
          attempts: r.attempt_count,
        })),
      });

      // In production: integrate with firewall API or send to SIEM
      // e.g., await firewallService.blockIps(suspiciousIps.map(r => r.ip_address));
    }

    return { scanned: true, suspicious: suspiciousIps.length };
  });
};

// ── JOB 3: ACCOUNT LOCKOUT EXPIRY ────────────────────────────────────────────

const lockoutExpiryJob = async () => {
  return runSafely('LOCKOUT_EXPIRY_CLEANUP', async () => {
    // Clear expired lockouts from DB (Redis TTL handles the fast path)
    const { rowCount } = await query(
      `UPDATE users
       SET locked_until = NULL, failed_login_attempts = 0
       WHERE locked_until IS NOT NULL AND locked_until < NOW()`,
      []
    );

    return { unlockedAccounts: rowCount };
  });
};

// ── JOB 4: STALE SESSION AUDIT ────────────────────────────────────────────────

const staleSessionAuditJob = async () => {
  return runSafely('STALE_SESSION_AUDIT', async () => {
    // Find sessions older than 30 days (likely forgotten or compromised)
    const { rows } = await query(
      `SELECT user_id, COUNT(*) AS stale_count
       FROM refresh_tokens
       WHERE revoked = FALSE
         AND expires_at > NOW()
         AND created_at < NOW() - INTERVAL '30 days'
       GROUP BY user_id
       HAVING COUNT(*) > 0`,
      []
    );

    if (rows.length > 0) {
      logger.security('STALE_SESSIONS_FOUND', {
        affectedUsers: rows.length,
        totalStaleSessions: rows.reduce((sum, r) => sum + parseInt(r.stale_count, 10), 0),
      });
    }

    return { usersWithStaleSessions: rows.length };
  });
};

// ── JOB 5: INACTIVE USER SCAN ─────────────────────────────────────────────────

const inactiveUserScanJob = async () => {
  return runSafely('INACTIVE_USER_SCAN', async () => {
    // Users who haven't logged in for 90 days and still have active sessions
    const { rows } = await query(
      `SELECT u.id, u.username, u.email, u.last_login,
              COUNT(rt.id) AS active_sessions
       FROM users u
       LEFT JOIN refresh_tokens rt ON rt.user_id = u.id
         AND rt.revoked = FALSE AND rt.expires_at > NOW()
       WHERE u.last_login < NOW() - INTERVAL '90 days'
         OR u.last_login IS NULL
       GROUP BY u.id
       HAVING COUNT(rt.id) > 0`,
      []
    );

    if (rows.length > 0) {
      logger.warn('Inactive users with active sessions', {
        count: rows.length,
        // Don't log PII like emails in bulk — just count
      });
    }

    return { inactiveUsersWithSessions: rows.length };
  });
};

// ── SCHEDULER ─────────────────────────────────────────────────────────────────

const MS = {
  MINUTE:  60 * 1000,
  HOUR:    60 * 60 * 1000,
  DAY:     24 * 60 * 60 * 1000,
  WEEK:    7 * 24 * 60 * 60 * 1000,
};

/**
 * Start all background jobs.
 * Call this from server.js after DB and Redis are connected.
 */
const startJobs = () => {
  logger.info('Starting background security jobs...');

  // Run immediately on startup, then on schedule
  tokenCleanupJob();
  suspiciousIpScanJob();

  // Token cleanup — daily
  const tokenCleanup = setInterval(tokenCleanupJob, MS.DAY);

  // Suspicious IP scan — hourly
  const ipScan = setInterval(suspiciousIpScanJob, MS.HOUR);

  // Lockout expiry — every 5 minutes
  const lockoutExpiry = setInterval(lockoutExpiryJob, 5 * MS.MINUTE);

  // Stale session audit — weekly
  const staleAudit = setInterval(staleSessionAuditJob, MS.WEEK);

  // Inactive user scan — daily
  const inactiveScan = setInterval(inactiveUserScanJob, MS.DAY);

  // Return cleanup function for graceful shutdown
  return () => {
    [tokenCleanup, ipScan, lockoutExpiry, staleAudit, inactiveScan]
      .forEach(clearInterval);
    logger.info('Background jobs stopped');
  };
};

module.exports = {
  startJobs,
  // Export individual jobs for on-demand admin triggers
  tokenCleanupJob,
  suspiciousIpScanJob,
  lockoutExpiryJob,
  staleSessionAuditJob,
  inactiveUserScanJob,
};
