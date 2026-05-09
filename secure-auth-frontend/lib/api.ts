'use client';

const API = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3000';

// ── In-memory store (never localStorage) ─────────────────────────
let _accessToken: string | null = null;
let _expiresAt: number = 0;
let _user: User | null = null;
let _refreshPromise: Promise<boolean> | null = null;

export interface User {
  id: string;
  username: string;
  email: string;
  role: 'user' | 'moderator' | 'admin';
  emailVerified: boolean;
  mfaEnabled: boolean;
  lastLogin?: string;
  createdAt?: string;
}

// ── Silent refresh ────────────────────────────────────────────────
async function silentRefresh(): Promise<boolean> {
  if (_refreshPromise) return _refreshPromise;
  _refreshPromise = (async () => {
    try {
      const res = await fetch(`${API}/api/auth/refresh`, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
      });
      if (!res.ok) { clearAuth(); return false; }
      const data = await res.json();
      _accessToken = data.accessToken;
      _expiresAt = Date.now() + data.expiresIn * 1000;
      if (data.user) _user = data.user;
      return true;
    } catch { clearAuth(); return false; }
    finally { _refreshPromise = null; }
  })();
  return _refreshPromise;
}

function clearAuth() {
  _accessToken = null; _expiresAt = 0; _user = null; _refreshPromise = null;
}

// ── Authenticated fetch ───────────────────────────────────────────
async function authFetch(path: string, options: RequestInit = {}): Promise<Response> {
  if (_accessToken && _expiresAt - Date.now() < 60_000) await silentRefresh();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };
  if (_accessToken) headers['Authorization'] = `Bearer ${_accessToken}`;

  let res = await fetch(`${API}${path}`, { ...options, headers, credentials: 'include' });

  if (res.status === 401) {
    const body = await res.json().catch(() => ({}));
    if (body.code === 'TOKEN_EXPIRED') {
      const ok = await silentRefresh();
      if (ok && _accessToken) {
        headers['Authorization'] = `Bearer ${_accessToken}`;
        res = await fetch(`${API}${path}`, { ...options, headers, credentials: 'include' });
      }
    }
    if (res.status === 401) { clearAuth(); throw Object.assign(new Error('Session expired'), { code: 'SESSION_EXPIRED' }); }
  }
  return res;
}

// ── Public API ────────────────────────────────────────────────────
export const auth = {
  async register(data: { username: string; email: string; password: string; confirmPassword: string }) {
    const res = await fetch(`${API}/api/auth/register`, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.message || json.details?.[0]?.message || 'Registration failed');
    return json;
  },

  async login(data: { username: string; password: string; totpCode?: string }) {
    const res = await fetch(`${API}/api/auth/login`, {
      method: 'POST', credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.message || 'Login failed');
    if (json.mfaRequired) return { mfaRequired: true };
    _accessToken = json.accessToken;
    _expiresAt = Date.now() + json.expiresIn * 1000;
    _user = json.user;
    return { mfaRequired: false, user: json.user };
  },

  async logout() {
    try { await authFetch('/api/auth/logout', { method: 'POST' }); } finally { clearAuth(); }
  },

  async logoutAll() {
    try { await authFetch('/api/auth/logout-all', { method: 'POST' }); } finally { clearAuth(); }
  },

  async restoreSession(): Promise<User | null> {
    const ok = await silentRefresh();
    if (!ok) return null;
    try {
      const res = await authFetch('/api/users/me');
      const data = await res.json();
      _user = data.user; return data.user;
    } catch { clearAuth(); return null; }
  },

  getUser: () => _user,
  getToken: () => _accessToken,
  isAuthenticated: () => !!_accessToken && _expiresAt > Date.now(),

  async forgotPassword(email: string) {
    const res = await fetch(`${API}/api/auth/forgot-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email }),
    });
    return res.json();
  },

  async resetPassword(data: { token: string; password: string; confirmPassword: string }) {
    const res = await fetch(`${API}/api/auth/reset-password`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.message || 'Reset failed');
    return json;
  },

  async setupMfa() {
    const res = await authFetch('/api/auth/mfa/setup', { method: 'POST' });
    const json = await res.json();
    if (!res.ok) throw new Error(json.message || 'MFA setup failed');
    return json;
  },

  async confirmMfa(token: string) {
    const res = await authFetch('/api/auth/mfa/confirm', {
      method: 'POST', body: JSON.stringify({ token }),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.message || 'Invalid code');
    return json;
  },
};

export const users = {
  async getProfile() {
    const res = await authFetch('/api/users/me');
    return (await res.json()).user as User;
  },

  async changePassword(data: { currentPassword: string; newPassword: string; confirmPassword: string }) {
    const res = await authFetch('/api/users/me/change-password', {
      method: 'POST', body: JSON.stringify(data),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.message || 'Failed');
    clearAuth(); return json;
  },

  // Admin
  async list(params: { page?: number; limit?: number } = {}) {
    const q = new URLSearchParams({ page: String(params.page || 1), limit: String(params.limit || 20) });
    const res = await authFetch(`/api/users?${q}`);
    return res.json();
  },

  async toggleActive(id: string) {
    const res = await authFetch(`/api/users/${id}/toggle-active`, { method: 'PATCH' });
    return res.json();
  },

  async changeRole(id: string, role: string) {
    const res = await authFetch(`/api/users/${id}/role`, {
      method: 'PATCH', body: JSON.stringify({ role }),
    });
    return res.json();
  },
};

export const sessions = {
  async list() {
    const res = await authFetch('/api/sessions');
    return res.json();
  },

  async revoke(id: string) {
    const res = await authFetch(`/api/sessions/${id}`, { method: 'DELETE' });
    return res.json();
  },

  async revokeAll() {
    const res = await authFetch('/api/sessions', { method: 'DELETE' });
    return res.json();
  },
};

export const admin = {
  async getStats() {
    const res = await authFetch('/api/admin/stats');
    return res.json();
  },

  async getSecurityFeed(hours = 24) {
    const res = await authFetch(`/api/admin/security-feed?hours=${hours}`);
    return res.json();
  },

  async getSuspiciousIps() {
    const res = await authFetch('/api/admin/suspicious-ips');
    return res.json();
  },

  async getAuditLogs(params: { page?: number } = {}) {
    const q = new URLSearchParams({ page: String(params.page || 1), limit: '50' });
    const res = await authFetch(`/api/users/admin/audit-logs?${q}`);
    return res.json();
  },

  async forceLogout(id: string) {
    const res = await authFetch(`/api/admin/users/${id}/force-logout`, { method: 'POST' });
    return res.json();
  },

  async forceUnlock(id: string) {
    const res = await authFetch(`/api/admin/users/${id}/force-unlock`, { method: 'POST' });
    return res.json();
  },
};
