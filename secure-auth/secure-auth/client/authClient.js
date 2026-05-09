/**
 * SECURE AUTH CLIENT SDK
 * ======================
 * Reference implementation showing how to consume the auth API
 * from a frontend application (React, Vue, vanilla JS, React Native).
 *
 * Security properties enforced client-side:
 *  - Access token stored in MEMORY only (never localStorage/sessionStorage)
 *    → Survives page refresh via /refresh endpoint (httpOnly cookie)
 *    → Not accessible to XSS attacks
 *  - Refresh token lives in httpOnly cookie (set by server)
 *    → Zero client-side access — completely opaque
 *  - Automatic silent refresh before access token expiry
 *  - Single-flight refresh (concurrent requests share one refresh call)
 *  - Logout clears memory + revokes server-side token
 */

const BASE_URL = process.env.REACT_APP_API_URL || 'http://localhost:3000';

// ── In-memory token store (NOT localStorage) ──────────────────────────────────
// This object lives only in the JS heap — destroyed on page unload.
// XSS can read this IF an attacker executes code in your page, but:
//   1. That's already game-over for any storage mechanism
//   2. The short 15-min TTL limits the blast radius
//   3. The httpOnly refresh cookie cannot be read by JS at all
const _store = {
  accessToken: null,
  expiresAt: null,        // Unix timestamp (ms)
  user: null,
  refreshPromise: null,   // Singleton to prevent parallel refresh calls
};

// Refresh 60 seconds before expiry to avoid 401 races
const REFRESH_BUFFER_MS = 60_000;

// ── Core fetch wrapper ────────────────────────────────────────────────────────

/**
 * Authenticated fetch — automatically attaches token and handles
 * silent refresh when the access token is about to expire.
 */
const authFetch = async (path, options = {}) => {
  // Proactively refresh if token expires within the buffer window
  if (_store.accessToken && _store.expiresAt - Date.now() < REFRESH_BUFFER_MS) {
    await silentRefresh();
  }

  const headers = {
    'Content-Type': 'application/json',
    ...options.headers,
  };

  if (_store.accessToken) {
    headers['Authorization'] = `Bearer ${_store.accessToken}`;
  }

  const response = await fetch(`${BASE_URL}${path}`, {
    ...options,
    headers,
    credentials: 'include', // Send httpOnly refresh cookie
  });

  // If we get a 401 with TOKEN_EXPIRED, attempt one silent refresh then retry
  if (response.status === 401) {
    const body = await response.json();
    if (body.code === 'TOKEN_EXPIRED' && _store.accessToken) {
      const refreshed = await silentRefresh();
      if (refreshed) {
        // Retry original request with new token
        headers['Authorization'] = `Bearer ${_store.accessToken}`;
        return fetch(`${BASE_URL}${path}`, { ...options, headers, credentials: 'include' });
      }
    }
    // Refresh failed — user needs to log in again
    _clearStore();
    throw Object.assign(new Error('Session expired'), { code: 'SESSION_EXPIRED' });
  }

  return response;
};

// ── Token store helpers ───────────────────────────────────────────────────────

const _setToken = (accessToken, expiresInSeconds) => {
  _store.accessToken = accessToken;
  _store.expiresAt = Date.now() + expiresInSeconds * 1000;
};

const _clearStore = () => {
  _store.accessToken = null;
  _store.expiresAt = null;
  _store.user = null;
  _store.refreshPromise = null;
};

// ── Silent refresh (singleton pattern) ───────────────────────────────────────

/**
 * Request a new access token using the httpOnly refresh cookie.
 * Uses a singleton promise — if multiple calls happen simultaneously,
 * they all wait for the same single refresh request.
 */
const silentRefresh = async () => {
  // Return existing in-flight refresh if one is running
  if (_store.refreshPromise) return _store.refreshPromise;

  _store.refreshPromise = (async () => {
    try {
      const response = await fetch(`${BASE_URL}/api/auth/refresh`, {
        method: 'POST',
        credentials: 'include', // httpOnly cookie sent automatically
        headers: { 'Content-Type': 'application/json' },
      });

      if (!response.ok) {
        _clearStore();
        return false;
      }

      const data = await response.json();
      _setToken(data.accessToken, data.expiresIn);
      if (data.user) _store.user = data.user;
      return true;
    } catch {
      _clearStore();
      return false;
    } finally {
      _store.refreshPromise = null; // Reset singleton
    }
  })();

  return _store.refreshPromise;
};

// ── Auth API ──────────────────────────────────────────────────────────────────

const AuthClient = {

  /**
   * Register a new user account.
   */
  async register({ username, email, password, confirmPassword }) {
    const res = await fetch(`${BASE_URL}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email, password, confirmPassword }),
    });

    const data = await res.json();
    if (!res.ok) throw Object.assign(new Error(data.message || 'Registration failed'), data);
    return data;
  },

  /**
   * Log in. Returns { mfaRequired: true } if MFA is enabled
   * and no totp code was provided.
   */
  async login({ username, password, totpCode }) {
    const res = await fetch(`${BASE_URL}/api/auth/login`, {
      method: 'POST',
      credentials: 'include', // Receive httpOnly refresh cookie
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, totpCode }),
    });

    const data = await res.json();

    if (!res.ok) throw Object.assign(new Error(data.message || 'Login failed'), data);

    // MFA challenge — caller must prompt for code and call login() again
    if (data.mfaRequired) return { mfaRequired: true };

    // Store tokens in memory
    _setToken(data.accessToken, data.expiresIn);
    _store.user = data.user;

    return { user: data.user, mfaRequired: false };
  },

  /**
   * Log out from the current device.
   */
  async logout() {
    try {
      await authFetch('/api/auth/logout', { method: 'POST' });
    } finally {
      _clearStore(); // Always clear local state, even if request fails
    }
  },

  /**
   * Log out from ALL devices (revokes all refresh tokens).
   */
  async logoutAll() {
    try {
      await authFetch('/api/auth/logout-all', { method: 'POST' });
    } finally {
      _clearStore();
    }
  },

  /**
   * Try to restore session from httpOnly cookie on page load.
   * Call this once when your app initialises.
   *
   * @returns {object|null} User object if session restored, null if not
   */
  async restoreSession() {
    const refreshed = await silentRefresh();
    if (!refreshed) return null;

    // Fetch current user profile
    try {
      const res = await authFetch('/api/users/me');
      if (res.ok) {
        const data = await res.json();
        _store.user = data.user;
        return data.user;
      }
    } catch { /* fall through */ }

    _clearStore();
    return null;
  },

  /** Get the current user from memory (no network call). */
  getUser() { return _store.user; },

  /** Get the raw access token (for legacy API clients that need it). */
  getAccessToken() { return _store.accessToken; },

  /** True if the user is currently authenticated. */
  isAuthenticated() { return !!_store.accessToken && _store.expiresAt > Date.now(); },

  // ── MFA ────────────────────────────────────────────────────────────────────

  async setupMfa() {
    const res = await authFetch('/api/auth/mfa/setup', { method: 'POST' });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'MFA setup failed');
    return data; // { qrCode, manualEntry, backupCodes }
  },

  async confirmMfa(token) {
    const res = await authFetch('/api/auth/mfa/confirm', {
      method: 'POST',
      body: JSON.stringify({ token }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'MFA confirmation failed');
    return data;
  },

  async disableMfa(password, token) {
    const res = await authFetch('/api/auth/mfa', {
      method: 'DELETE',
      body: JSON.stringify({ password, token }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'MFA removal failed');
    return data;
  },

  // ── Password management ────────────────────────────────────────────────────

  async forgotPassword(email) {
    const res = await fetch(`${BASE_URL}/api/auth/forgot-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    return res.json();
  },

  async resetPassword(token, password, confirmPassword) {
    const res = await fetch(`${BASE_URL}/api/auth/reset-password`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, password, confirmPassword }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Password reset failed');
    return data;
  },

  async changePassword(currentPassword, newPassword, confirmPassword) {
    const res = await authFetch('/api/users/me/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword, confirmPassword }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Password change failed');
    // All sessions revoked — log out locally
    _clearStore();
    return data;
  },

  // ── Sessions ───────────────────────────────────────────────────────────────

  async getSessions() {
    const res = await authFetch('/api/sessions');
    const data = await res.json();
    if (!res.ok) throw new Error('Failed to fetch sessions');
    return data;
  },

  async revokeSession(sessionId) {
    const res = await authFetch(`/api/sessions/${sessionId}`, { method: 'DELETE' });
    if (!res.ok) throw new Error('Failed to revoke session');
    return res.json();
  },

  async revokeAllOtherSessions() {
    const res = await authFetch('/api/sessions', { method: 'DELETE' });
    if (!res.ok) throw new Error('Failed to revoke sessions');
    return res.json();
  },

  async getSessionAnomalies() {
    const res = await authFetch('/api/sessions/anomalies');
    if (!res.ok) throw new Error('Failed to fetch anomalies');
    return res.json();
  },

  // ── Profile ────────────────────────────────────────────────────────────────

  async getProfile() {
    const res = await authFetch('/api/users/me');
    const data = await res.json();
    if (!res.ok) throw new Error('Failed to fetch profile');
    return data.user;
  },

  async updateProfile(fields) {
    const res = await authFetch('/api/users/me', {
      method: 'PATCH',
      body: JSON.stringify(fields),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Update failed');
    if (data.user) _store.user = data.user;
    return data.user;
  },
};

// ── React hook example ────────────────────────────────────────────────────────
//
// import { useState, useEffect, useContext, createContext } from 'react';
//
// const AuthContext = createContext(null);
//
// export function AuthProvider({ children }) {
//   const [user, setUser] = useState(undefined); // undefined = loading
//
//   useEffect(() => {
//     // Restore session on mount
//     AuthClient.restoreSession()
//       .then(setUser)
//       .catch(() => setUser(null));
//   }, []);
//
//   const login = async (credentials) => {
//     const result = await AuthClient.login(credentials);
//     if (!result.mfaRequired) setUser(result.user);
//     return result;
//   };
//
//   const logout = async () => {
//     await AuthClient.logout();
//     setUser(null);
//   };
//
//   return (
//     <AuthContext.Provider value={{ user, login, logout, isLoading: user === undefined }}>
//       {children}
//     </AuthContext.Provider>
//   );
// }
//
// export const useAuth = () => useContext(AuthContext);

module.exports = AuthClient;
