'use client';
import { useEffect, useState } from 'react';
import { admin, auth } from '@/lib/api';
import { useRouter } from 'next/navigation';
import { Shield, AlertTriangle, Users, Activity, TrendingUp, Wifi, RefreshCw } from 'lucide-react';

function ScoreRing({ score }: { score: number }) {
  const r = 36, c = 2 * Math.PI * r;
  const filled = (score / 100) * c;
  const color = score >= 80 ? '#22c55e' : score >= 60 ? '#f59e0b' : '#ef4444';
  return (
    <div className="relative inline-flex items-center justify-center">
      <svg width={90} height={90} style={{ transform: 'rotate(-90deg)' }}>
        <circle cx={45} cy={45} r={r} fill="none" stroke="var(--border-light)" strokeWidth={6} />
        <circle cx={45} cy={45} r={r} fill="none" stroke={color} strokeWidth={6}
          strokeDasharray={`${filled} ${c - filled}`} strokeLinecap="round"
          style={{ transition: 'stroke-dasharray 1s ease' }} />
      </svg>
      <div className="absolute flex flex-col items-center">
        <span className="font-mono font-bold text-xl" style={{ color }}>{score}</span>
        <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>score</span>
      </div>
    </div>
  );
}

export default function AdminPage() {
  const router = useRouter();
  const [stats, setStats] = useState<any>(null);
  const [feed, setFeed] = useState<any[]>([]);
  const [suspIps, setSuspIps] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [lastRefresh, setLastRefresh] = useState(new Date());

  const load = async () => {
    const user = auth.getUser();
    if (!user) { const u = await auth.restoreSession(); if (!u) { router.push('/login'); return; } }
    if (auth.getUser()?.role !== 'admin') { router.push('/dashboard'); return; }

    try {
      const [s, f, ips] = await Promise.all([
        admin.getStats(),
        admin.getSecurityFeed(24),
        admin.getSuspiciousIps(),
      ]);
      setStats(s);
      setFeed(f.events?.slice(0, 12) || []);
      setSuspIps(ips.suspiciousIps || []);
    } catch (e) { console.error(e); }
    finally { setLoading(false); setLastRefresh(new Date()); }
  };

  useEffect(() => { load(); }, []);

  const severityBadge = (s: string) => {
    if (s === 'critical') return 'badge-red';
    if (s === 'warn')     return 'badge-amber';
    if (s === 'info')     return 'badge-blue';
    return 'badge-gray';
  };

  if (loading) return (
    <div className="flex items-center justify-center h-64">
      <div className="w-6 h-6 border-2 rounded-full border-t-transparent" style={{ borderColor: 'var(--accent)', animation: 'spin 0.7s linear infinite' }} />
    </div>
  );

  const u = stats?.users || {};
  const sec = stats?.security || {};

  return (
    <div className="max-w-5xl mx-auto space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between animate-fade-up">
        <div>
          <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>
            Security Operations
          </h1>
          <p className="text-sm mt-1 font-mono" style={{ color: 'var(--text-muted)' }}>
            Last refreshed {lastRefresh.toLocaleTimeString()}
          </p>
        </div>
        <button onClick={load} className="btn-ghost flex items-center gap-2">
          <RefreshCw size={13} /> Refresh
        </button>
      </div>

      {/* Security score + top stats */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-4 animate-fade-up-2">
        <div className="card p-5 flex flex-col items-center justify-center md:col-span-1">
          <p className="stat-label mb-3">Security Score</p>
          <ScoreRing score={sec.score || 0} />
          <span className={`badge mt-3 ${sec.score >= 80 ? 'badge-green' : sec.score >= 60 ? 'badge-amber' : 'badge-red'}`}>
            {sec.scoreLabel || '—'}
          </span>
        </div>

        <div className="md:col-span-3 grid grid-cols-2 md:grid-cols-3 gap-4">
          {[
            { label: 'Total Users',    value: u.total || 0,         icon: <Users size={14} />, badge: null },
            { label: 'Active (30d)',   value: u.activeLast30d || 0, icon: <Activity size={14} />, badge: null },
            { label: 'MFA Adoption',  value: `${u.mfaAdoptionRate || 0}%`, icon: <Shield size={14} />, badge: u.mfaAdoptionRate >= 50 ? 'badge-green' : 'badge-amber' },
            { label: 'New (7d)',       value: u.newLast7d || 0,     icon: <TrendingUp size={14} />, badge: null },
            { label: 'Admins',        value: u.admins || 0,         icon: <Shield size={14} />, badge: null },
            { label: 'Suspicious IPs',value: suspIps.length,        icon: <AlertTriangle size={14} />, badge: suspIps.length > 0 ? 'badge-red' : 'badge-green' },
          ].map(s => (
            <div key={s.label} className="stat-card">
              <div className="flex items-center gap-1.5 stat-label">
                <span style={{ color: 'var(--text-muted)' }}>{s.icon}</span>
                {s.label}
              </div>
              <div className="flex items-center gap-2 mt-2">
                <span className="stat-value" style={{ fontSize: 22 }}>{s.value}</span>
                {s.badge && <span className={`badge ${s.badge}`} style={{ fontSize: 10 }}>{s.badge === 'badge-green' ? 'Good' : 'Low'}</span>}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Suspicious IPs */}
      {suspIps.length > 0 && (
        <div className="card animate-fade-up-3" style={{ borderColor: 'rgba(239,68,68,0.3)' }}>
          <div className="flex items-center gap-2 px-5 py-4" style={{ borderBottom: '1px solid var(--border)' }}>
            <AlertTriangle size={15} style={{ color: '#f87171' }} />
            <span className="font-mono font-semibold text-sm" style={{ color: '#f87171' }}>Suspicious IPs Detected</span>
            <span className="badge badge-red ml-auto">{suspIps.length}</span>
          </div>
          <table className="data-table">
            <thead><tr>
              <th>IP Address</th>
              <th>Failed Attempts</th>
              <th>Status</th>
            </tr></thead>
            <tbody>
              {suspIps.map((ip: any, i: number) => (
                <tr key={i}>
                  <td><code className="font-mono text-xs" style={{ color: 'var(--text-primary)' }}>{ip.ip_address}</code></td>
                  <td><span className="badge badge-red">{ip.attempt_count}</span></td>
                  <td><span className="badge badge-amber">Monitoring</span></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Security feed */}
      <div className="card animate-fade-up-4">
        <div className="flex items-center gap-2 px-5 py-4" style={{ borderBottom: '1px solid var(--border)' }}>
          <Activity size={15} style={{ color: 'var(--text-secondary)' }} />
          <span className="font-mono font-semibold text-sm" style={{ color: 'var(--text-primary)' }}>Security Event Feed</span>
          <span className="badge badge-gray ml-auto">Last 24h</span>
        </div>
        {feed.length === 0 ? (
          <div className="px-5 py-8 text-center">
            <Wifi size={24} className="mx-auto mb-2" style={{ color: 'var(--text-muted)' }} />
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>No security events in the last 24 hours</p>
          </div>
        ) : (
          <div className="divide-y" style={{ borderColor: 'var(--border)' }}>
            {feed.map((ev: any, i: number) => (
              <div key={i} className="flex items-center gap-3 px-5 py-3">
                <span className={`badge ${severityBadge(ev.severity)}`} style={{ flexShrink: 0, width: 64, justifyContent: 'center' }}>
                  {ev.severity}
                </span>
                <code className="text-xs font-mono flex-1" style={{ color: 'var(--text-primary)' }}>{ev.event}</code>
                <span className="text-xs font-mono" style={{ color: 'var(--text-muted)', flexShrink: 0 }}>
                  {new Date(ev.created_at).toLocaleTimeString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
