'use client';
import { useEffect, useState } from 'react';
import { sessions as sessionsApi, auth } from '@/lib/api';
import { Monitor, Globe, Clock, AlertTriangle, ShieldOff, Trash2, RefreshCw, Wifi } from 'lucide-react';

function parseUA(ua: string): { browser: string; os: string } {
  if (!ua) return { browser: 'Unknown', os: 'Unknown' };
  const browser =
    ua.includes('Firefox') ? 'Firefox' :
    ua.includes('Edg')     ? 'Edge' :
    ua.includes('Chrome')  ? 'Chrome' :
    ua.includes('Safari')  ? 'Safari' :
    ua.includes('curl')    ? 'curl' : 'Unknown';
  const os =
    ua.includes('Windows') ? 'Windows' :
    ua.includes('Mac')     ? 'macOS' :
    ua.includes('Linux')   ? 'Linux' :
    ua.includes('Android') ? 'Android' :
    ua.includes('iOS')     ? 'iOS' : 'Unknown';
  return { browser, os };
}

export default function SessionsPage() {
  const [data, setData]       = useState<{ sessions: any[]; total: number }>({ sessions: [], total: 0 });
  const [anomalies, setAno]   = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [revoking, setRevoking] = useState<string | null>(null);
  const [msg, setMsg]         = useState('');

  const load = async () => {
    setLoading(true);
    try {
      const [s, a] = await Promise.all([
        sessionsApi.list(),
        fetch('/api/sessions/anomalies').catch(() => null),
      ]);
      setData(s);
      // Fetch anomalies via API client
      const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3000'}/api/sessions/anomalies`, {
        headers: { Authorization: `Bearer ${auth.getToken()}` },
        credentials: 'include',
      });
      if (res.ok) setAno(await res.json());
    } catch { /* graceful */ }
    setLoading(false);
  };

  useEffect(() => { load(); }, []);

  const flash = (m: string) => { setMsg(m); setTimeout(() => setMsg(''), 3000); };

  const revoke = async (id: string) => {
    setRevoking(id);
    try {
      await sessionsApi.revoke(id);
      setData(d => ({ ...d, sessions: d.sessions.filter(s => s.id !== id), total: d.total - 1 }));
      flash('Session revoked');
    } catch { flash('Failed to revoke session'); }
    setRevoking(null);
  };

  const revokeAll = async () => {
    if (!confirm('Revoke all other sessions? You will stay logged in on this device.')) return;
    try {
      await sessionsApi.revokeAll();
      await load();
      flash('All other sessions revoked');
    } catch { flash('Failed'); }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between animate-fade-up">
        <div>
          <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>Active Sessions</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--text-muted)' }}>
            Manage where you are signed in
          </p>
        </div>
        <div className="flex gap-2">
          <button onClick={load} className="btn-ghost flex items-center gap-1.5">
            <RefreshCw size={12} /> Refresh
          </button>
          {data.total > 1 && (
            <button onClick={revokeAll} className="btn-danger flex items-center gap-1.5">
              <ShieldOff size={12} /> Revoke Others
            </button>
          )}
        </div>
      </div>

      {msg && (
        <div className="alert alert-success animate-fade-up">
          <span>{msg}</span>
        </div>
      )}

      {/* Anomaly warning */}
      {anomalies?.suspiciousIps?.length > 0 && (
        <div className="card p-4 animate-fade-up-2"
          style={{ borderColor: 'rgba(245,158,11,0.4)', background: 'rgba(245,158,11,0.04)' }}>
          <div className="flex items-start gap-3">
            <AlertTriangle size={16} style={{ color: '#fbbf24', flexShrink: 0, marginTop: 1 }} />
            <div>
              <p className="font-mono font-semibold text-sm" style={{ color: '#fbbf24' }}>
                Suspicious Activity Detected
              </p>
              <p className="text-sm mt-1" style={{ color: 'var(--text-secondary)' }}>
                {anomalies.recommendation}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* Sessions list */}
      <div className="card animate-fade-up-3">
        {loading ? (
          <div className="flex items-center justify-center h-48">
            <div className="w-5 h-5 border-2 rounded-full border-t-transparent"
              style={{ borderColor: 'var(--accent)', animation: 'spin 0.7s linear infinite' }} />
          </div>
        ) : data.sessions.length === 0 ? (
          <div className="flex flex-col items-center justify-center py-16 gap-3">
            <Wifi size={28} style={{ color: 'var(--text-muted)' }} />
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>No active sessions found</p>
          </div>
        ) : (
          <div>
            {data.sessions.map((s, i) => {
              const { browser, os } = parseUA(s.userAgent || '');
              const isRevoked = revoking === s.id;
              const expires = new Date(s.expiresAt);
              const created = new Date(s.createdAt);

              return (
                <div key={s.id || i}
                  className="flex items-center gap-4 px-5 py-4"
                  style={{ borderBottom: i < data.sessions.length - 1 ? '1px solid var(--border)' : 'none' }}>

                  {/* Icon */}
                  <div className="w-9 h-9 rounded-lg flex items-center justify-center flex-shrink-0"
                    style={{
                      background: s.isCurrent ? 'rgba(34,197,94,0.1)' : 'var(--bg-elevated)',
                      border: `1px solid ${s.isCurrent ? 'rgba(34,197,94,0.3)' : 'var(--border)'}`,
                    }}>
                    <Monitor size={16} style={{ color: s.isCurrent ? 'var(--accent-text)' : 'var(--text-muted)' }} />
                  </div>

                  {/* Info */}
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
                        {browser} on {os}
                      </span>
                      {s.isCurrent && <span className="badge badge-green">Current</span>}
                    </div>
                    <div className="flex items-center gap-3 mt-1 flex-wrap">
                      {s.ipAddress && (
                        <span className="flex items-center gap-1 text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
                          <Globe size={10} /> {s.ipAddress}
                        </span>
                      )}
                      <span className="flex items-center gap-1 text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
                        <Clock size={10} /> Started {created.toLocaleDateString()} {created.toLocaleTimeString()}
                      </span>
                      <span className="flex items-center gap-1 text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
                        Expires {expires.toLocaleDateString()}
                      </span>
                    </div>
                  </div>

                  {/* Revoke button */}
                  {!s.isCurrent && (
                    <button
                      onClick={() => revoke(s.id)}
                      disabled={isRevoked}
                      className="btn-danger flex items-center gap-1.5 flex-shrink-0"
                      style={{ padding: '6px 12px' }}>
                      {isRevoked
                        ? <span className="w-3 h-3 border border-current border-t-transparent rounded-full"
                            style={{ animation: 'spin 0.7s linear infinite', display: 'inline-block' }} />
                        : <Trash2 size={12} />
                      }
                      Revoke
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* IP history */}
      {anomalies?.ipHistory?.length > 0 && (
        <div className="card animate-fade-up-4">
          <div className="flex items-center gap-2 px-5 py-4" style={{ borderBottom: '1px solid var(--border)' }}>
            <Globe size={14} style={{ color: 'var(--text-secondary)' }} />
            <span className="font-mono font-semibold text-sm" style={{ color: 'var(--text-primary)' }}>Login IP History</span>
          </div>
          <div className="divide-y" style={{ borderColor: 'var(--border)' }}>
            {anomalies.ipHistory.slice(0, 8).map((ip: any, i: number) => (
              <div key={i} className="flex items-center justify-between px-5 py-3">
                <code className="font-mono text-sm" style={{ color: 'var(--text-primary)' }}>{ip.ip_address}</code>
                <span className="badge badge-gray font-mono">{ip.session_count} session{ip.session_count > 1 ? 's' : ''}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
