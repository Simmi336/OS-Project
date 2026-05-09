'use client';
import { useEffect, useState } from 'react';
import { admin, auth } from '@/lib/api';
import { useRouter } from 'next/navigation';
import { Activity, ChevronLeft, ChevronRight, Filter, RefreshCw } from 'lucide-react';

const SEVERITY_OPTS = ['all', 'info', 'warn', 'error', 'critical'];
const EVENT_OPTS = [
  'all', 'LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_LOCKED',
  'USER_REGISTERED', 'PASSWORD_RESET_COMPLETED', 'PASSWORD_CHANGED',
  'MFA_ENABLED', 'MFA_DISABLED', 'ROLE_CHANGED', 'SUSPICIOUS_TOKEN_REUSE',
];

function severityBadge(s: string) {
  if (s === 'critical') return 'badge-red';
  if (s === 'error')    return 'badge-red';
  if (s === 'warn')     return 'badge-amber';
  return 'badge-blue';
}

export default function AuditPage() {
  const router = useRouter();
  const [logs, setLogs]       = useState<any[]>([]);
  const [total, setTotal]     = useState(0);
  const [page, setPage]       = useState(1);
  const [pages, setPages]     = useState(1);
  const [severity, setSev]    = useState('all');
  const [eventFilter, setEvt] = useState('all');
  const [loading, setLoading] = useState(true);

  const load = async (p = page) => {
    const user = auth.getUser() || await auth.restoreSession();
    if (!user || user.role !== 'admin') { router.push('/dashboard'); return; }
    setLoading(true);
    try {
      const res = await admin.getAuditLogs({ page: p });
      // Filter client-side for now (backend supports server-side too)
      let filtered = res.logs || [];
      if (severity !== 'all')    filtered = filtered.filter((l: any) => l.severity === severity);
      if (eventFilter !== 'all') filtered = filtered.filter((l: any) => l.event === eventFilter);
      setLogs(filtered);
      setTotal(res.total || 0);
      setPages(Math.ceil((res.total || 0) / 50) || 1);
    } catch { /* graceful */ }
    setLoading(false);
  };

  useEffect(() => { load(page); }, [page, severity, eventFilter]);

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between animate-fade-up">
        <div>
          <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>Audit Log</h1>
          <p className="text-sm mt-1 font-mono" style={{ color: 'var(--text-muted)' }}>
            {total.toLocaleString()} total events — immutable security trail
          </p>
        </div>
        <button onClick={() => load(page)} className="btn-ghost flex items-center gap-2">
          <RefreshCw size={12} /> Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="flex flex-wrap gap-3 animate-fade-up-2">
        <div className="flex items-center gap-2">
          <Filter size={13} style={{ color: 'var(--text-muted)' }} />
          <span className="text-xs font-mono" style={{ color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '0.06em' }}>Filters:</span>
        </div>
        <select
          className="input-base"
          style={{ width: 'auto', fontSize: 12, padding: '6px 10px' }}
          value={severity}
          onChange={e => { setSev(e.target.value); setPage(1); }}>
          {SEVERITY_OPTS.map(s => <option key={s} value={s}>{s === 'all' ? 'All Severities' : s}</option>)}
        </select>
        <select
          className="input-base"
          style={{ width: 'auto', fontSize: 12, padding: '6px 10px' }}
          value={eventFilter}
          onChange={e => { setEvt(e.target.value); setPage(1); }}>
          {EVENT_OPTS.map(e => <option key={e} value={e}>{e === 'all' ? 'All Events' : e}</option>)}
        </select>
      </div>

      {/* Table */}
      <div className="card animate-fade-up-3">
        {loading ? (
          <div className="flex items-center justify-center h-64">
            <div className="w-5 h-5 border-2 rounded-full border-t-transparent"
              style={{ borderColor: 'var(--accent)', animation: 'spin 0.7s linear infinite' }} />
          </div>
        ) : logs.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 gap-3">
            <Activity size={28} style={{ color: 'var(--text-muted)' }} />
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>No events match the current filters</p>
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="data-table">
                <thead>
                  <tr>
                    <th style={{ width: 80 }}>Severity</th>
                    <th>Event</th>
                    <th>User ID</th>
                    <th>IP Address</th>
                    <th>Resource</th>
                    <th>Time</th>
                  </tr>
                </thead>
                <tbody>
                  {logs.map((log: any, i: number) => {
                    const ts = new Date(log.created_at);
                    return (
                      <tr key={log.id || i}>
                        <td>
                          <span className={`badge ${severityBadge(log.severity)}`}>
                            {log.severity}
                          </span>
                        </td>
                        <td>
                          <code className="font-mono text-xs" style={{ color: 'var(--text-primary)' }}>
                            {log.event}
                          </code>
                        </td>
                        <td>
                          <code className="font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                            {log.user_id ? log.user_id.slice(0, 8) + '…' : '—'}
                          </code>
                        </td>
                        <td>
                          <code className="font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                            {log.ip_address || '—'}
                          </code>
                        </td>
                        <td>
                          <span className="font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                            {log.resource || '—'}
                          </span>
                        </td>
                        <td>
                          <div className="font-mono text-xs" style={{ color: 'var(--text-muted)' }}>
                            <div>{ts.toLocaleDateString()}</div>
                            <div style={{ color: 'var(--text-muted)', opacity: 0.7 }}>{ts.toLocaleTimeString()}</div>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Pagination */}
            <div className="flex items-center justify-between px-5 py-3"
              style={{ borderTop: '1px solid var(--border)' }}>
              <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
                Showing {logs.length} of {total.toLocaleString()} events
              </span>
              <div className="flex items-center gap-3">
                <button onClick={() => setPage(p => Math.max(1, p - 1))}
                  disabled={page === 1} className="btn-ghost" style={{ padding: '5px 10px' }}>
                  <ChevronLeft size={14} />
                </button>
                <span className="text-xs font-mono" style={{ color: 'var(--text-secondary)' }}>
                  {page} / {pages}
                </span>
                <button onClick={() => setPage(p => Math.min(pages, p + 1))}
                  disabled={page === pages} className="btn-ghost" style={{ padding: '5px 10px' }}>
                  <ChevronRight size={14} />
                </button>
              </div>
            </div>
          </>
        )}
      </div>

      {/* Legend */}
      <div className="flex flex-wrap gap-3 animate-fade-up-4">
        <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>Severity:</span>
        {[['info','badge-blue'],['warn','badge-amber'],['error','badge-red'],['critical','badge-red']].map(([s,b]) => (
          <span key={s} className={`badge ${b}`}>{s}</span>
        ))}
      </div>
    </div>
  );
}
