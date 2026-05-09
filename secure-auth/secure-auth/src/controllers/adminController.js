/**
 * ADMIN DASHBOARD CONTROLLER
 * ==========================
 * Security operations centre endpoints for administrators:
 *  - Real-time system stats
 *  - 24-hour security event summary
 *  - Suspicious IP detection
 *  - Token cleanup (maintenance)
 *  - User search & management
 *
 * All endpoints enforce:
 *  - admin role (verified from DB, not JWT cache)
 *  - Full audit trail on every admin action
 */

const UserModel    = require('../models/userModel');
const { AuditModel, EVENTS, SEVERITY } = require('../models/auditModel');
const SessionModel = require('../models/sessionModel');
const { query }    = require('../config/database');
const logger       = require('../utils/logger');

const getClientIp = (req) => req.ip || req.headers['x-forwarded-for']?.split(',')[0];

// ── SYSTEM STATS ──────────────────────────────────────────────────────────────

const getSystemStats = async (req, res) => {
  try {
    const [userStats, securitySummary, suspiciousIps] = await Promise.all([
      UserModel.getStats(),
      AuditModel.getDailySummary(),
      AuditModel.getSuspiciousIps(1, 10), // IPs with 10+ failures in last hour
    ]);

    // Compute security score (0–100) from event counts
    const failedLogins = securitySummary.find((e) => e.event === EVENTS.LOGIN_FAILED);
    const lockedAccounts = securitySummary.find((e) => e.event === EVENTS.LOGIN_LOCKED);
    const rateLimitHits  = securitySummary.find((e) => e.event === EVENTS.RATE_LIMIT_HIT);
    const tokenReuses    = securitySummary.find((e) => e.event === EVENTS.SUSPICIOUS_TOKEN_REUSE);

    let securityScore = 100;
    securityScore -= Math.min(20, parseInt(failedLogins?.count  || 0, 10) / 5);
    securityScore -= Math.min(20, parseInt(lockedAccounts?.count || 0, 10) * 5);
    securityScore -= Math.min(20, parseInt(rateLimitHits?.count  || 0, 10) / 10);
    securityScore -= Math.min(40, parseInt(tokenReuses?.count    || 0, 10) * 20);
    securityScore = Math.max(0, Math.round(securityScore));

    res.json({
      users: {
        total:       parseInt(userStats.total_users,    10),
        active:      parseInt(userStats.active_users,   10),
        verified:    parseInt(userStats.verified_users, 10),
        mfaEnabled:  parseInt(userStats.mfa_users,      10),
        admins:      parseInt(userStats.admin_count,    10),
        newLast7d:   parseInt(userStats.new_last_7d,    10),
        activeLast30d: parseInt(userStats.active_last_30d, 10),
        mfaAdoptionRate: userStats.active_users > 0
          ? Math.round((userStats.mfa_users / userStats.active_users) * 100)
          : 0,
      },
      security: {
        score:         securityScore,
        scoreLabel:    securityScore >= 80 ? 'Good' : securityScore >= 60 ? 'Fair' : 'Poor',
        suspiciousIps: suspiciousIps.length,
        last24h:       securitySummary,
      },
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    logger.error('System stats error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch system stats' });
  }
};

// ── SECURITY EVENT FEED ───────────────────────────────────────────────────────

const getSecurityFeed = async (req, res) => {
  const hours = Math.min(168, Math.max(1, parseInt(req.query.hours, 10) || 24));

  try {
    const since = new Date(Date.now() - hours * 60 * 60 * 1000);

    const { logs, total } = await AuditModel.findAll({
      page:     1,
      limit:    100,
      severity: req.query.severity || undefined,
      since,
    });

    // Group events by hour for trend chart
    const byHour = {};
    logs.forEach((log) => {
      const hour = new Date(log.created_at).toISOString().slice(0, 13);
      byHour[hour] = (byHour[hour] || 0) + 1;
    });

    res.json({
      events: logs,
      total,
      trend: Object.entries(byHour)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([hour, count]) => ({ hour, count })),
      windowHours: hours,
    });
  } catch (err) {
    logger.error('Security feed error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch security feed' });
  }
};

// ── SUSPICIOUS IP REPORT ──────────────────────────────────────────────────────

const getSuspiciousIps = async (req, res) => {
  const hours     = Math.min(24, Math.max(1, parseInt(req.query.hours, 10) || 1));
  const threshold = Math.max(5, parseInt(req.query.threshold, 10) || 10);

  try {
    const ips = await AuditModel.getSuspiciousIps(hours, threshold);

    await AuditModel.log({
      userId:   req.user.id,
      event:    'SUSPICIOUS_IPS_QUERIED',
      resource: 'audit_logs',
      ip:       getClientIp(req),
      metadata: { hours, threshold, found: ips.length },
    });

    res.json({
      suspiciousIps: ips,
      parameters: { hours, threshold },
      message: ips.length === 0
        ? 'No suspicious IPs detected in the specified window'
        : `${ips.length} IP(s) exceed the threshold of ${threshold} failed attempts in ${hours}h`,
    });
  } catch (err) {
    logger.error('Suspicious IPs error', { error: err.message });
    res.status(500).json({ error: 'Failed to analyse IPs' });
  }
};

// ── TOKEN CLEANUP (MAINTENANCE) ───────────────────────────────────────────────

const runTokenCleanup = async (req, res) => {
  const olderThanDays = Math.max(7, parseInt(req.query.olderThanDays, 10) || 30);
  const ip = getClientIp(req);

  try {
    const deleted = await SessionModel.cleanup(olderThanDays);

    await AuditModel.log({
      userId:   req.user.id,
      event:    'TOKEN_CLEANUP_RUN',
      resource: 'refresh_tokens',
      ip,
      severity: SEVERITY.INFO,
      metadata: { deleted, olderThanDays },
    });

    logger.info('Token cleanup completed', { deleted, olderThanDays, adminId: req.user.id });

    res.json({
      message: `Cleanup complete. Removed ${deleted} expired/revoked token record(s).`,
      deleted,
    });
  } catch (err) {
    logger.error('Token cleanup error', { error: err.message });
    res.status(500).json({ error: 'Cleanup failed' });
  }
};

// ── ADMIN: SEARCH USERS ───────────────────────────────────────────────────────

const searchUsers = async (req, res) => {
  const { q: search, role, page = 1, limit = 20 } = req.query;

  try {
    const result = await UserModel.findAll({
      page:   Math.max(1, parseInt(page, 10)),
      limit:  Math.min(100, Math.max(1, parseInt(limit, 10))),
      search: search?.trim() || null,
      role:   role || null,
    });

    res.json({
      ...result,
      pages: Math.ceil(result.total / parseInt(limit, 10)),
    });
  } catch (err) {
    logger.error('Search users error', { error: err.message });
    res.status(500).json({ error: 'Search failed' });
  }
};

// ── ADMIN: FORCE-UNLOCK ACCOUNT ───────────────────────────────────────────────

const forceUnlockAccount = async (req, res) => {
  const { id: targetUserId } = req.params;
  const ip = getClientIp(req);

  try {
    const user = await UserModel.findById(targetUserId);
    if (!user) return res.status(404).json({ error: 'User not found' });

    await UserModel.unlockAccount(targetUserId);
    const { clearLockout } = require('../config/redis');
    await clearLockout(targetUserId);

    await AuditModel.log({
      userId:   req.user.id,
      event:    'ACCOUNT_FORCE_UNLOCKED',
      resource: 'users',
      ip,
      severity: SEVERITY.WARN,
      metadata: { targetUserId, targetUsername: user.username },
    });

    logger.security('ACCOUNT_FORCE_UNLOCKED', {
      adminId: req.user.id, targetUserId, ip,
    });

    res.json({ message: `Account ${user.username} unlocked successfully` });
  } catch (err) {
    logger.error('Force unlock error', { error: err.message });
    res.status(500).json({ error: 'Unlock failed' });
  }
};

// ── ADMIN: FORCE-LOGOUT USER ──────────────────────────────────────────────────

const forceLogoutUser = async (req, res) => {
  const { id: targetUserId } = req.params;
  const ip = getClientIp(req);

  if (targetUserId === req.user.id) {
    return res.status(400).json({ error: 'Use /api/auth/logout to log yourself out' });
  }

  try {
    const user = await UserModel.findById(targetUserId);
    if (!user) return res.status(404).json({ error: 'User not found' });

    const { revokeAllUserTokens } = require('../services/tokenService');
    await revokeAllUserTokens(targetUserId);

    await AuditModel.log({
      userId:   req.user.id,
      event:    EVENTS.LOGOUT_ALL,
      resource: 'users',
      ip,
      severity: SEVERITY.WARN,
      metadata: { targetUserId, targetUsername: user.username, forcedByAdmin: true },
    });

    logger.security('ADMIN_FORCE_LOGOUT', {
      adminId: req.user.id, targetUserId, ip,
    });

    res.json({ message: `All sessions for ${user.username} have been revoked` });
  } catch (err) {
    logger.error('Force logout error', { error: err.message });
    res.status(500).json({ error: 'Force logout failed' });
  }
};

module.exports = {
  getSystemStats,
  getSecurityFeed,
  getSuspiciousIps,
  runTokenCleanup,
  searchUsers,
  forceUnlockAccount,
  forceLogoutUser,
};

// ── ALIAS LAYER — maps route-expected names to existing functions ──────────────

const getSecuritySummary    = getSecurityFeed;
const runCleanup            = runTokenCleanup;
const unlockUser            = forceUnlockAccount;
const forceRevokeUserSessions = forceLogoutUser;

// lockUser — sets locked_until in DB and returns 200
const lockUser = async (req, res) => {
  const { id } = req.params;
  const ip     = getClientIp(req);
  try {
    const lockedUntil = new Date(Date.now() + 30 * 60 * 1000); // 30 min default
    await UserModel.lockAccount(id, lockedUntil);
    await AuditModel.log({
      userId:   req.user.id,
      event:    EVENTS.ACCOUNT_DEACTIVATED,
      resource: 'users',
      ip,
      metadata: { targetUserId: id, action: 'admin_lock', lockedUntil },
      severity: SEVERITY.WARN,
    });
    logger.security('ADMIN_LOCKED_USER', { adminId: req.user.id, targetId: id });
    res.json({ message: 'Account locked', lockedUntil });
  } catch (err) {
    logger.error('Lock user error', { error: err.message });
    res.status(500).json({ error: 'Failed to lock user' });
  }
};

// getAuditLogs — paginated query with optional userId / event filter
const getAuditLogs = async (req, res) => {
  const page     = Math.max(1, parseInt(req.query.page,  10) || 1);
  const limit    = Math.min(100, parseInt(req.query.limit, 10) || 50);
  const { userId, event, severity } = req.query;
  try {
    const result = await AuditModel.findAll({ page, limit, userId, event, severity });
    res.json(result);
  } catch (err) {
    logger.error('Audit logs error', { error: err.message });
    res.status(500).json({ error: 'Failed to fetch audit logs' });
  }
};

// Re-export everything (original names + new aliases)
Object.assign(module.exports, {
  getSecuritySummary,
  getAuditLogs,
  runCleanup,
  lockUser,
  unlockUser,
  forceRevokeUserSessions,
});
