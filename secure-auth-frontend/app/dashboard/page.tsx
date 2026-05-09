'use client';
import { useEffect, useState } from 'react';
import { auth, users, sessions, User } from '@/lib/api';
import { Shield, Key, MonitorSmartphone, CheckCircle, AlertCircle, Clock, Globe, RefreshCw } from 'lucide-react';

export default function DashboardPage() {
  const [user, setUser] = useState<User | null>(null);
  const [sessionList, setSessionList] = useState<any[]>([]);
  const [mfaSetup, setMfaSetup] = useState<{ qrCode: string; backupCodes: string[] } | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [mfaStep, setMfaStep] = useState<'idle' | 'setup' | 'confirm' | 'done'>('idle');
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  useEffect(() => {
    Promise.all([
      auth.restoreSession().then(u => setUser(u)),
      sessions.list().then(d => setSessionList(d.sessions || [])).catch(() => {}),
    ]).finally(() => setLoading(false));
  }, []);

  const startMfa = async () => {
    try {
      const data = await auth.setupMfa();
      setMfaSetup({ qrCode: data.qrCode, backupCodes: data.backupCodes });
      setMfaStep('setup');
    } catch (e: any) { setMsg({ type: 'error', text: e.message }); }
  };

  const confirmMfa = async () => {
    try {
      await auth.confirmMfa(mfaCode);
      setMfaStep('done');
      setUser(u => u ? { ...u, mfaEnabled: true } : u);
      setMsg({ type: 'success', text: 'MFA enabled successfully!' });
    } catch (e: any) { setMsg({ type: 'error', text: e.message }); }
  };

  const revokeSession = async (id: string) => {
    await sessions.revoke(id);
    setSessionList(s => s.filter(x => x.id !== id));
  };

  if (loading) return (
    <div className="flex items-center justify-center h-64">
      <div className="w-6 h-6 border-2 rounded-full border-t-transparent" style={{ borderColor: 'var(--accent)', animation: 'spin 0.7s linear infinite' }} />
    </div>
  );

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      {/* Header */}
      <div className="animate-fade-up">
        <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>
          Welcome back, <span style={{ color: 'var(--accent-text)' }}>{user?.username}</span>
        </h1>
        <p className="text-sm mt-1" style={{ color: 'var(--text-muted)' }}>
          Manage your account security settings
        </p>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'error' ? 'alert-error' : 'alert-success'} animate-fade-up`}>
          {msg.type === 'error' ? <AlertCircle size={14} /> : <CheckCircle size={14} />}
          <span>{msg.text}</span>
        </div>
      )}

      {/* Account overview */}
      <div className="grid grid-cols-3 gap-4 animate-fade-up-2">
        {[
          { label: 'Email Verified', value: user?.emailVerified ? 'Yes' : 'No', ok: user?.emailVerified, icon: <CheckCircle size={14} /> },
          { label: 'MFA Status', value: user?.mfaEnabled ? 'Enabled' : 'Disabled', ok: user?.mfaEnabled, icon: <Shield size={14} /> },
          { label: 'Role', value: user?.role || '—', ok: true, icon: <Key size={14} /> },
        ].map(s => (
          <div key={s.label} className="stat-card">
            <div className="stat-label">{s.label}</div>
            <div className="flex items-center gap-2 mt-2">
              <span style={{ color: s.ok ? 'var(--accent-text)' : '#f87171' }}>{s.icon}</span>
              <span className="font-mono text-sm font-semibold" style={{ color: s.ok ? 'var(--text-primary)' : '#f87171' }}>
                {s.value}
              </span>
            </div>
          </div>
        ))}
      </div>

      {/* MFA setup */}
      {!user?.mfaEnabled && (
        <div className="card p-5 animate-fade-up-3" style={{ borderColor: 'rgba(245,158,11,0.3)', background: 'rgba(245,158,11,0.04)' }}>
          <div className="flex items-start gap-3">
            <AlertCircle size={18} style={{ color: '#fbbf24', flexShrink: 0, marginTop: 2 }} />
            <div className="flex-1">
              <p className="font-mono font-semibold text-sm" style={{ color: '#fbbf24' }}>MFA Not Enabled</p>
              <p className="text-sm mt-1" style={{ color: 'var(--text-secondary)' }}>
                Protect your account with a TOTP authenticator app (Google Authenticator, Authy, etc.)
              </p>

              {mfaStep === 'idle' && (
                <button onClick={startMfa} className="btn-ghost mt-3">Enable MFA →</button>
              )}

              {mfaStep === 'setup' && mfaSetup && (
                <div className="mt-4 space-y-4">
                  <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                    1. Scan this QR code with your authenticator app:
                  </p>
                  <img src={mfaSetup.qrCode} alt="MFA QR" className="rounded-lg border"
                    style={{ border: '1px solid var(--border)', width: 180, height: 180 }} />

                  <div>
                    <p className="text-xs font-mono mb-2" style={{ color: 'var(--text-muted)' }}>
                      BACKUP CODES — save these somewhere safe:
                    </p>
                    <div className="grid grid-cols-2 gap-1">
                      {mfaSetup.backupCodes.map(c => (
                        <code key={c} className="text-xs px-2 py-1 rounded font-mono" style={{ background: 'var(--bg-elevated)', color: 'var(--accent-text)', border: '1px solid var(--border)' }}>
                          {c}
                        </code>
                      ))}
                    </div>
                  </div>

                  <button onClick={() => setMfaStep('confirm')} className="btn-ghost">
                    I've saved the codes →
                  </button>
                </div>
              )}

              {mfaStep === 'confirm' && (
                <div className="mt-4 space-y-3">
                  <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                    2. Enter the 6-digit code from your app to confirm:
                  </p>
                  <div className="flex gap-2">
                    <input
                      className="input-base w-40 text-center tracking-widest"
                      value={mfaCode}
                      onChange={e => setMfaCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                      placeholder="000000"
                      inputMode="numeric"
                      maxLength={6}
                    />
                    <button onClick={confirmMfa} className="btn-primary" style={{ width: 'auto', padding: '10px 16px' }}
                      disabled={mfaCode.length !== 6}>
                      Verify
                    </button>
                  </div>
                </div>
              )}

              {mfaStep === 'done' && (
                <p className="text-sm mt-3" style={{ color: 'var(--accent-text)' }}>✓ MFA is now active</p>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Active sessions */}
      <div className="card animate-fade-up-4">
        <div className="flex items-center justify-between px-5 py-4" style={{ borderBottom: '1px solid var(--border)' }}>
          <div className="flex items-center gap-2">
            <MonitorSmartphone size={15} style={{ color: 'var(--text-secondary)' }} />
            <span className="font-mono font-semibold text-sm" style={{ color: 'var(--text-primary)' }}>Active Sessions</span>
          </div>
          <span className="badge badge-gray">{sessionList.length} active</span>
        </div>

        {sessionList.length === 0 ? (
          <div className="px-5 py-8 text-center">
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>No other active sessions</p>
          </div>
        ) : (
          <div className="divide-y" style={{ borderColor: 'var(--border)' }}>
            {sessionList.slice(0, 5).map((s, i) => (
              <div key={s.id || i} className="flex items-center justify-between px-5 py-3">
                <div className="flex items-center gap-3">
                  <Globe size={14} style={{ color: 'var(--text-muted)' }} />
                  <div>
                    <p className="text-sm font-mono" style={{ color: 'var(--text-primary)' }}>
                      {s.isCurrent ? <span className="badge badge-green mr-2">Current</span> : null}
                      {s.ipAddress || 'Unknown IP'}
                    </p>
                    <p className="text-xs mt-0.5" style={{ color: 'var(--text-muted)' }}>
                      {s.userAgent?.slice(0, 50) || 'Unknown device'}
                    </p>
                  </div>
                </div>
                {!s.isCurrent && (
                  <button onClick={() => revokeSession(s.id)} className="btn-danger" style={{ padding: '4px 10px', fontSize: 11 }}>
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
