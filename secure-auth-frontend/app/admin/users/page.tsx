'use client';
import { useEffect, useState } from 'react';
import { users as usersApi, admin, auth } from '@/lib/api';
import { useRouter } from 'next/navigation';
import { Search, UserX, UserCheck, Shield, LogOut, ChevronLeft, ChevronRight } from 'lucide-react';

export default function AdminUsersPage() {
  const router = useRouter();
  const [data, setData] = useState<{ users: any[]; total: number; pages: number }>({ users: [], total: 0, pages: 1 });
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);
  const [actionId, setActionId] = useState<string | null>(null);
  const [msg, setMsg] = useState('');

  const load = async (p = page) => {
    const user = auth.getUser() || await auth.restoreSession();
    if (!user || user.role !== 'admin') { router.push('/dashboard'); return; }
    setLoading(true);
    const res = await usersApi.list({ page: p, limit: 15 });
    setData(res);
    setLoading(false);
  };

  useEffect(() => { load(); }, [page]);

  const flash = (m: string) => { setMsg(m); setTimeout(() => setMsg(''), 3000); };

  const toggleActive = async (id: string) => {
    setActionId(id);
    try {
      const res = await usersApi.toggleActive(id);
      setData(d => ({ ...d, users: d.users.map(u => u.id === id ? { ...u, is_active: res.isActive } : u) }));
      flash(res.message);
    } catch { flash('Action failed'); }
    setActionId(null);
  };

  const forceLogout = async (id: string) => {
    setActionId(id);
    try {
      const res = await admin.forceLogout(id);
      flash(res.message);
    } catch { flash('Action failed'); }
    setActionId(null);
  };

  const forceUnlock = async (id: string) => {
    setActionId(id);
    try {
      const res = await admin.forceUnlock(id);
      setData(d => ({ ...d, users: d.users.map(u => u.id === id ? { ...u, locked_until: null } : u) }));
      flash(res.message);
    } catch { flash('Action failed'); }
    setActionId(null);
  };

  const filtered = data.users.filter(u =>
    !search || u.username.includes(search) || u.email.includes(search)
  );

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      <div className="flex items-center justify-between animate-fade-up">
        <div>
          <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>User Management</h1>
          <p className="text-sm mt-1 font-mono" style={{ color: 'var(--text-muted)' }}>{data.total} total users</p>
        </div>
      </div>

      {msg && (
        <div className="alert alert-success animate-fade-up">
          <span>{msg}</span>
        </div>
      )}

      <div className="card animate-fade-up-2">
        {/* Search bar */}
        <div className="px-4 py-3 flex items-center gap-3" style={{ borderBottom: '1px solid var(--border)' }}>
          <Search size={14} style={{ color: 'var(--text-muted)' }} />
          <input
            className="flex-1 bg-transparent outline-none text-sm font-mono"
            style={{ color: 'var(--text-primary)' }}
            placeholder="Filter by username or email..."
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
        </div>

        {loading ? (
          <div className="flex items-center justify-center h-48">
            <div className="w-5 h-5 border-2 rounded-full border-t-transparent" style={{ borderColor: 'var(--accent)', animation: 'spin 0.7s linear infinite' }} />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead><tr>
                  <th>User</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>MFA</th>
                  <th>Joined</th>
                  <th>Actions</th>
                </tr></thead>
                <tbody>
                  {filtered.map((u: any) => (
                    <tr key={u.id}>
                      <td>
                        <div className="flex items-center gap-2.5">
                          <div className="w-7 h-7 rounded-full flex items-center justify-center text-xs font-mono font-semibold flex-shrink-0"
                            style={{ background: 'rgba(34,197,94,0.1)', color: 'var(--accent-text)' }}>
                            {u.username?.[0]?.toUpperCase()}
                          </div>
                          <div>
                            <p className="font-mono text-sm" style={{ color: 'var(--text-primary)' }}>{u.username}</p>
                            <p className="text-xs" style={{ color: 'var(--text-muted)' }}>{u.email}</p>
                          </div>
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${u.role === 'admin' ? 'badge-amber' : u.role === 'moderator' ? 'badge-blue' : 'badge-gray'}`}>
                          {u.role}
                        </span>
                      </td>
                      <td>
                        <span className={`badge ${u.is_active ? 'badge-green' : 'badge-red'}`}>
                          {u.is_active ? 'Active' : 'Suspended'}
                        </span>
                        {u.locked_until && new Date(u.locked_until) > new Date() && (
                          <span className="badge badge-amber ml-1">Locked</span>
                        )}
                      </td>
                      <td>
                        <span className={`badge ${u.mfa_enabled ? 'badge-green' : 'badge-gray'}`}>
                          {u.mfa_enabled ? '✓ On' : '✗ Off'}
                        </span>
                      </td>
                      <td>
                        <span className="font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                          {new Date(u.created_at).toLocaleDateString()}
                        </span>
                      </td>
                      <td>
                        <div className="flex items-center gap-1.5">
                          <button
                            onClick={() => toggleActive(u.id)}
                            disabled={actionId === u.id}
                            className="btn-ghost flex items-center gap-1"
                            style={{ padding: '4px 8px', fontSize: 11 }}
                            title={u.is_active ? 'Suspend' : 'Activate'}>
                            {u.is_active ? <UserX size={12} /> : <UserCheck size={12} />}
                          </button>
                          <button
                            onClick={() => forceLogout(u.id)}
                            disabled={actionId === u.id}
                            className="btn-ghost flex items-center gap-1"
                            style={{ padding: '4px 8px', fontSize: 11 }}
                            title="Force logout">
                            <LogOut size={12} />
                          </button>
                          {u.locked_until && new Date(u.locked_until) > new Date() && (
                            <button
                              onClick={() => forceUnlock(u.id)}
                              disabled={actionId === u.id}
                              className="btn-ghost flex items-center gap-1"
                              style={{ padding: '4px 8px', fontSize: 11 }}
                              title="Unlock account">
                              <Shield size={12} />
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            {data.pages > 1 && (
              <div className="flex items-center justify-between px-5 py-3" style={{ borderTop: '1px solid var(--border)' }}>
                <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
                  Page {page} of {data.pages}
                </span>
                <div className="flex gap-2">
                  <button onClick={() => setPage(p => Math.max(1, p - 1))} disabled={page === 1} className="btn-ghost" style={{ padding: '5px 10px' }}>
                    <ChevronLeft size={14} />
                  </button>
                  <button onClick={() => setPage(p => Math.min(data.pages, p + 1))} disabled={page === data.pages} className="btn-ghost" style={{ padding: '5px 10px' }}>
                    <ChevronRight size={14} />
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
