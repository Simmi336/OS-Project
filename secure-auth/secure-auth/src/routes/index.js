/**
 * ROUTES — COMPLETE API SURFACE
 * ==============================
 * Middleware chain pattern (order enforced):
 *  Public:    [rateLimiter] → [validate] → controller
 *  Protected: [rateLimiter] → [authenticate] → [validate] → controller
 *  Admin:     [authenticate] → [requireRole('admin',{verifyFromDb})] → controller
 *
 * Route map:
 *   /api/auth/*      — registration, login, tokens, MFA, password reset
 *   /api/users/*     — profile, password change, admin user management
 *   /api/sessions/*  — active session listing and revocation
 *   /api/admin/*     — security dashboard, stats, audit logs
 */

const express = require('express');

const authController    = require('../controllers/authController');
const userController    = require('../controllers/userController');
const sessionController = require('../controllers/sessionController');
const adminController   = require('../controllers/adminController');

const {
  authRateLimiter,
  authenticate,
  requireRole,
  requirePermission,
  requireEmailVerified,
  requireOwnershipOrAdmin,
} = require('../middleware/auth');

const {
  validateRegistration,
  validateLogin,
  validateForgotPassword,
  validateResetPassword,
  validateChangePassword,
  validateMfaToken,
  validateProfileUpdate,
  validateUuidParam,
  handleValidationErrors,
} = require('../middleware/validation');

const { body, param } = require('express-validator');

const authRouter    = express.Router();
const userRouter    = express.Router();
const sessionRouter = express.Router();
const adminRouter   = express.Router();

// =============================================================================
// AUTH ROUTES  /api/auth
// =============================================================================

authRouter.post('/register',   authRateLimiter, validateRegistration,  authController.register);
authRouter.post('/login',      authRateLimiter, validateLogin,          authController.login);
authRouter.post('/refresh',    authRateLimiter,                         authController.refresh);
authRouter.get( '/verify-email',                                        authController.verifyEmail);
authRouter.post('/forgot-password', authRateLimiter, validateForgotPassword, authController.forgotPassword);
authRouter.post('/reset-password',  authRateLimiter, validateResetPassword,  authController.resetPassword);

// Protected auth routes
authRouter.post('/logout',     authenticate, authController.logout);
authRouter.post('/logout-all', authenticate, authController.logoutAll);

// MFA — email must be verified before enabling
authRouter.post('/mfa/setup',   authenticate, requireEmailVerified, authController.setupMfa);
authRouter.post('/mfa/confirm', authenticate, validateMfaToken,     authController.confirmMfa);
authRouter.delete('/mfa', authenticate, [
  body('password').notEmpty().withMessage('Password required'),
  body('token').notEmpty().withMessage('Current MFA token required'),
  handleValidationErrors,
], authController.removeMfa);

// =============================================================================
// USER ROUTES  /api/users
// =============================================================================

userRouter.get( '/me',                  authenticate, userController.getProfile);
userRouter.patch('/me',                 authenticate, validateProfileUpdate, userController.updateProfile);
userRouter.post('/me/change-password',  authenticate, validateChangePassword, userController.changePassword);

// Admin: list all users
userRouter.get('/', authenticate,
  requireRole('admin', { verifyFromDb: true }),
  requirePermission('users:read:any', true),
  userController.listUsers,
);

// Get user by ID — own profile OR admin
userRouter.get('/:id', authenticate,
  validateUuidParam('id'),
  requireOwnershipOrAdmin('id'),
  userController.getUserById,
);

// Admin: assign role (cannot self-assign, enforced in service)
userRouter.patch('/:id/role', authenticate,
  validateUuidParam('id'),
  requireRole('admin', { verifyFromDb: true }),
  requirePermission('roles:assign', true),
  [body('role').isIn(['user','moderator','admin']).withMessage('Invalid role'), handleValidationErrors],
  userController.changeUserRole,
);

// Admin: activate/deactivate account
userRouter.patch('/:id/toggle-active', authenticate,
  validateUuidParam('id'),
  requireRole('admin', { verifyFromDb: true }),
  userController.toggleUserActive,
);

// =============================================================================
// SESSION ROUTES  /api/sessions
// =============================================================================

sessionRouter.get('/',           authenticate, sessionController.listSessions);
sessionRouter.get('/anomalies',  authenticate, sessionController.getSessionAnomalies);
sessionRouter.delete('/',        authenticate, sessionController.revokeAllOtherSessions);
sessionRouter.delete('/:id', authenticate,
  [param('id').isUUID().withMessage('Invalid session ID'), handleValidationErrors],
  sessionController.revokeSession,
);

// =============================================================================
// ADMIN ROUTES  /api/admin   (ALL require admin role, DB-verified)
// =============================================================================

adminRouter.use(authenticate);
adminRouter.use(requireRole('admin', { verifyFromDb: true }));

adminRouter.get( '/stats',            requirePermission('system:config:read', true), adminController.getSystemStats);
adminRouter.get( '/security-summary', requirePermission('system:logs:read',   true), adminController.getSecuritySummary);
adminRouter.get( '/audit-logs',       requirePermission('system:logs:read',   true), adminController.getAuditLogs);
adminRouter.get( '/suspicious-ips',   requirePermission('system:logs:read',   true), adminController.getSuspiciousIps);
adminRouter.post('/maintenance/cleanup', requirePermission('system:config:write', true), adminController.runCleanup);

adminRouter.post('/users/:id/lock',           validateUuidParam('id'), requirePermission('users:update:any', true), adminController.lockUser);
adminRouter.post('/users/:id/unlock',         validateUuidParam('id'), requirePermission('users:update:any', true), adminController.unlockUser);
adminRouter.post('/users/:id/revoke-sessions',validateUuidParam('id'), requirePermission('users:update:any', true), adminController.forceRevokeUserSessions);

module.exports = { authRouter, userRouter, sessionRouter, adminRouter };
