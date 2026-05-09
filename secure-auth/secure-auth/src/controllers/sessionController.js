/**
 * SESSIONS CONTROLLER
 * ===================
 * Lets authenticated users view and revoke their active sessions.
 * This is a critical security feature — it's the user's mechanism
 * to detect and terminate unauthorized access.
 *
 * SESSION HIJACKING DETECTION:
 *  If a user sees a session they don't recognize (unknown device/IP),
 *  they can revoke it here before the attacker causes further damage.
 *
 * Endpoints:
 *  GET  /api/sessions          — List all active sessions
 *  GET  /api/sessions/anomalies — Flag suspicious sessions
 *  DELETE /api/sessions/:id    — Revoke a specific session
 *  DELETE /api/sessions        — Revoke all except current
 */

const SessionModel   = require('../models/sessionModel');
const { AuditModel, EVENTS } = require('../models/auditModel');
const { revokeAllUserTokens } = require('../services/tokenService');
const { hashToken }  = require('../utils/crypto');
const { query }      = require('../config/database');
const logger         = require('../utils/logger');

const getClientIp = (req) => req.ip || req.headers['x-forwarded-for']?.split(',')[0];

// ── LIST ACTIVE SESSIONS ──────────────────────────────────────────────────────

const listSessions = async (req, res) => {
  try {
    const sessions = await SessionModel.findActiveByUserId(req.user.id);

    // Identify the current session by matching refresh token cookie
    const currentRefreshToken = req.cookies?.refreshToken;
    let currentHash = null;
    if (currentRefreshToken) {
      currentHash = hashToken(currentRefreshToken);
    }

    // Enrich sessions with human-readable metadata
    const enriched = sessions.map((s) => {
      const deviceInfo = typeof s.device_info === 'string'
        ? JSON.parse(s.device_info)
        : (s.device_info || {});

      return {
        id: s.id,
        ipAddress:  s.ip_address,
        userAgent:  deviceInfo.userAgent || 'Unknown device',
        createdAt:  s.created_at,
        expiresAt:  s.expires_at,
        isCurrent:  currentHash ? false : false, // Hash comparison done below
        _hash:      s.token_hash, // Internal — stripped before response
      };
    });

    // Mark current session (compare hashes server-side, never expose raw token)
    const { rows: hashRows } = await query(
      `SELECT token_hash FROM refresh_tokens
       WHERE user_id = $1 AND revoked = FALSE AND expires_at > NOW()
       ORDER BY created_at DESC`,
      [req.user.id]
    );

    const responseData = enriched.map(({ _hash, ...s }, i) => ({
      ...s,
      isCurrent: hashRows[i]?.token_hash === currentHash,
    }));

    res.json({
      sessions: responseData,
      total: responseData.length,
    });
  } catch (err) {
    logger.error('List sessions error', { error: err.message, userId: req.user.id });
    res.status(500).json({ error: 'Failed to fetch sessions' });
  }
};

// ── SESSION COUNT ─────────────────────────────────────────────────────────────

const getSessionCount = async (req, res) => {
  try {
    const count = await SessionModel.countActiveSessions(req.user.id);

    // Alert if suspiciously high number of concurrent sessions
    const HIGH_SESSION_THRESHOLD = 10;
    if (count >= HIGH_SESSION_THRESHOLD) {
      logger.security('HIGH_SESSION_COUNT', { userId: req.user.id, count });
    }

    res.json({ activeSessions: count });
  } catch (err) {
    logger.error('Session count error', { error: err.message });
    res.status(500).json({ error: 'Failed to get session count' });
  }
};

// ── ANOMALY DETECTION ─────────────────────────────────────────────────────────

const getSessionAnomalies = async (req, res) => {
  try {
    const ipHistory = await SessionModel.detectIpAnomalies(req.user.id);
    const recentEvents = await AuditModel.getRecentSecurityEvents(req.user.id, 48);

    // Flag IPs that have only appeared once (potentially suspicious)
    const suspiciousIps = ipHistory.filter((r) => parseInt(r.session_count, 10) === 1);

    res.json({
      ipHistory,
      suspiciousIps,
      recentSecurityEvents: recentEvents,
      recommendation: suspiciousIps.length > 0
        ? 'We detected login(s) from unfamiliar IP addresses. If these weren\'t you, revoke all sessions and change your password immediately.'
        : 'No suspicious activity detected.',
    });
  } catch (err) {
    logger.error('Session anomalies error', { error: err.message });
    res.status(500).json({ error: 'Failed to analyse sessions' });
  }
};

// ── REVOKE SPECIFIC SESSION ───────────────────────────────────────────────────

const revokeSession = async (req, res) => {
  const { id: sessionId } = req.params;
  const ip = getClientIp(req);

  try {
    // IDOR check built into model — validates user_id ownership
    const revoked = await SessionModel.revokeSessionForUser(sessionId, req.user.id);

    if (!revoked) {
      return res.status(404).json({
        error: 'Session not found or already revoked',
      });
    }

    await AuditModel.log({
      userId:   req.user.id,
      event:    EVENTS.TOKEN_REVOKED,
      resource: 'sessions',
      ip,
      metadata: { sessionId },
    });

    logger.authEvent('SESSION_REVOKED', req.user.id, ip, { sessionId });

    res.json({ message: 'Session revoked successfully' });
  } catch (err) {
    logger.error('Revoke session error', { error: err.message });
    res.status(500).json({ error: 'Failed to revoke session' });
  }
};

// ── REVOKE ALL OTHER SESSIONS ─────────────────────────────────────────────────

const revokeAllOtherSessions = async (req, res) => {
  const ip = getClientIp(req);

  try {
    // Preserve the current refresh token so the user stays logged in
    const currentRefreshToken = req.cookies?.refreshToken;

    if (currentRefreshToken) {
      // Revoke all, then re-create a token for this session only
      await revokeAllUserTokens(req.user.id);

      // Re-issue a fresh refresh token for the current session
      const { generateRefreshToken } = require('../services/tokenService');
      const { generateAccessToken }  = require('../services/tokenService');
      const { rows } = await query(
        `SELECT id, username, email, role, email_verified, is_active, mfa_enabled
         FROM users WHERE id = $1`,
        [req.user.id]
      );

      if (rows[0]) {
        const newRefresh = await generateRefreshToken(
          req.user.id, null,
          { ip, userAgent: req.headers['user-agent'] }
        );

        const COOKIE_OPTIONS = {
          httpOnly: true,
          secure:   process.env.NODE_ENV === 'production',
          sameSite: 'strict',
          path:     '/api/auth/refresh',
          maxAge:   7 * 24 * 60 * 60 * 1000,
        };

        res.cookie('refreshToken', newRefresh.token, COOKIE_OPTIONS);
      }
    } else {
      await revokeAllUserTokens(req.user.id);
    }

    await AuditModel.log({
      userId:   req.user.id,
      event:    EVENTS.LOGOUT_ALL,
      resource: 'sessions',
      ip,
      metadata: { preservedCurrentSession: !!currentRefreshToken },
    });

    logger.authEvent('ALL_OTHER_SESSIONS_REVOKED', req.user.id, ip);

    res.json({ message: 'All other sessions have been revoked' });
  } catch (err) {
    logger.error('Revoke all sessions error', { error: err.message });
    res.status(500).json({ error: 'Failed to revoke sessions' });
  }
};

module.exports = {
  listSessions,
  getSessionCount,
  getSessionAnomalies,
  revokeSession,
  revokeAllOtherSessions,
};
