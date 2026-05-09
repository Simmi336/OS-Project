'use client';
import { useState, FormEvent } from 'react';
import { auth, users } from '@/lib/api';
import { useRouter } from 'next/navigation';
import { Key, Shield, AlertCircle, CheckCircle, Eye, EyeOff, LogOut, Trash2 } from 'lucide-react';

function Section({ title, icon, children }: { title: string; icon: React.ReactNode; children: React.ReactNode }) {
  return (
    <div className="card">
      <div className="flex items-center gap-2 px-5 py-4" style={{ borderBottom: '1px solid var(--border)' }}>
        <span style={{ color: 'var(--text-secondary)' }}>{icon}</span>
        <span className="font-mono font-semibold text-sm" style={{ color: 'var(--text-primary)' }}>{title}</span>
      </div>
      <div className="p-5">{children}</div>
    </div>
  );
}

function Alert({ type, text }: { type: 'success' | 'error'; text: string }) {
  return (
    <div className={`alert ${type === 'error' ? 'alert-error' : 'alert-success'} mb-4`}>
      {type === 'error' ? <AlertCircle size={14} style={{ flexShrink: 0 }} /> : <CheckCircle size={14} style={{ flexShrink: 0 }} />}
      <span>{text}</span>
    </div>
  );
}

export default function SecurityPage() {
  const router = useRouter();

  // Change password state
  const [cpForm, setCpForm]       = useState({ currentPassword: '', newPassword: '', confirmPassword: '' });
  const [cpLoading, setCpLoading] = useState(false);
  const [cpMsg, setCpMsg]         = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [showCurrent, setShowCurrent] = useState(false);
  const [showNew, setShowNew]         = useState(false);

  // MFA disable state
  const [mfaForm, setMfaForm]     = useState({ password: '', token: '' });
  const [mfaLoading, setMfaLoading] = useState(false);
  const [mfaMsg, setMfaMsg]       = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [showMfaSection, setShowMfaSection] = useState(false);

  const user = auth.getUser();

  // ── Change password ──────────────────────────────────────────────
  const changePassword = async (e: FormEvent) => {
    e.preventDefault();
    if (cpForm.newPassword !== cpForm.confirmPassword) {
      setCpMsg({ type: 'error', text: 'New passwords do not match' }); return;
    }
    setCpLoading(true); setCpMsg(null);
    try {
      await users.changePassword(cpForm);
      setCpMsg({ type: 'success', text: 'Password changed. All sessions revoked — please log in again.' });
      setTimeout(() => router.push('/login'), 2500);
    } catch (err: any) {
      setCpMsg({ type: 'error', text: err.message || 'Failed to change password' });
    } finally { setCpLoading(false); }
  };

  // ── Disable MFA ──────────────────────────────────────────────────
  const disableMfa = async (e: FormEvent) => {
    e.preventDefault();
    setMfaLoading(true); setMfaMsg(null);
    try {
      const res = await fetch(`${process.env.NEXT_PUBLIC_API_URL || 'http://localhost:3000'}/api/auth/mfa`, {
        method: 'DELETE',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${auth.getToken()}` },
        credentials: 'include',
        body: JSON.stringify(mfaForm),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Failed');
      setMfaMsg({ type: 'success', text: 'MFA disabled. Consider re-enabling it for better security.' });
      setShowMfaSection(false);
    } catch (err: any) {
      setMfaMsg({ type: 'error', text: err.message || 'Failed to disable MFA' });
    } finally { setMfaLoading(false); }
  };

  const pwChecks = [
    ['12+ characters', cpForm.newPassword.length >= 12],
    ['Uppercase',      /[A-Z]/.test(cpForm.newPassword)],
    ['Number',         /[0-9]/.test(cpForm.newPassword)],
    ['Special char',   /[^A-Za-z0-9]/.test(cpForm.newPassword)],
  ] as [string, boolean][];

  return (
    <div className="max-w-2xl mx-auto space-y-6">
      {/* Header */}
      <div className="animate-fade-up">
        <h1 className="text-2xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>Security Settings</h1>
        <p className="text-sm mt-1" style={{ color: 'var(--text-muted)' }}>Manage your password and authentication methods</p>
      </div>

      {/* Change Password */}
      <Section title="Change Password" icon={<Key size={15} />}>
        {cpMsg && <Alert type={cpMsg.type} text={cpMsg.text} />}
        <form onSubmit={changePassword} className="space-y-4">
          <div>
            <label className="block text-xs font-mono mb-1.5"
              style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
              Current Password
            </label>
            <div className="relative">
              <input className="input-base" type={showCurrent ? 'text' : 'password'}
                value={cpForm.currentPassword}
                onChange={e => setCpForm(f => ({ ...f, currentPassword: e.target.value }))}
                placeholder="••••••••••••" required style={{ paddingRight: 40 }} />
              <button type="button" onClick={() => setShowCurrent(s => !s)}
                className="absolute right-3 top-1/2 -translate-y-1/2"
                style={{ color: 'var(--text-muted)', background: 'none', border: 'none', cursor: 'pointer' }}>
                {showCurrent ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>
          </div>

          <div>
            <label className="block text-xs font-mono mb-1.5"
              style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
              New Password
            </label>
            <div className="relative">
              <input className="input-base" type={showNew ? 'text' : 'password'}
                value={cpForm.newPassword}
                onChange={e => setCpForm(f => ({ ...f, newPassword: e.target.value }))}
                placeholder="••••••••••••" minLength={12} required style={{ paddingRight: 40 }} />
              <button type="button" onClick={() => setShowNew(s => !s)}
                className="absolute right-3 top-1/2 -translate-y-1/2"
                style={{ color: 'var(--text-muted)', background: 'none', border: 'none', cursor: 'pointer' }}>
                {showNew ? <EyeOff size={15} /> : <Eye size={15} />}
              </button>
            </div>

            {cpForm.newPassword.length > 0 && (
              <div className="flex flex-wrap gap-x-4 gap-y-1 mt-2">
                {pwChecks.map(([label, ok]) => (
                  <span key={label} className="flex items-center gap-1 text-xs font-mono"
                    style={{ color: ok ? 'var(--accent-text)' : 'var(--text-muted)' }}>
                    {ok ? <CheckCircle size={10} /> : <span style={{ width: 10, height: 10, display: 'inline-block', borderRadius: '50%', background: 'var(--text-muted)', flexShrink: 0 }} />}
                    {label}
                  </span>
                ))}
              </div>
            )}
          </div>

          <div>
            <label className="block text-xs font-mono mb-1.5"
              style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
              Confirm New Password
            </label>
            <input
              className={`input-base ${cpForm.confirmPassword && cpForm.confirmPassword !== cpForm.newPassword ? 'error' : ''}`}
              type="password" value={cpForm.confirmPassword}
              onChange={e => setCpForm(f => ({ ...f, confirmPassword: e.target.value }))}
              placeholder="••••••••••••" required />
          </div>

          <button className="btn-primary" type="submit" disabled={cpLoading} style={{ width: 'auto', padding: '10px 20px' }}>
            {cpLoading
              ? <span className="flex items-center gap-2"><span className="spinner" />Changing...</span>
              : '→ Change Password'
            }
          </button>
        </form>
      </Section>

      {/* MFA Section */}
      <Section title="Two-Factor Authentication" icon={<Shield size={15} />}>
        {mfaMsg && <Alert type={mfaMsg.type} text={mfaMsg.text} />}

        <div className="flex items-center justify-between p-4 rounded-lg"
          style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)' }}>
          <div>
            <p className="font-mono text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
              Authenticator App (TOTP)
            </p>
            <p className="text-xs mt-1" style={{ color: 'var(--text-muted)' }}>
              {user?.mfaEnabled ? 'Active — your account is protected with MFA' : 'Not enabled — enable MFA for stronger security'}
            </p>
          </div>
          <span className={`badge ${user?.mfaEnabled ? 'badge-green' : 'badge-gray'}`}>
            {user?.mfaEnabled ? 'Enabled' : 'Disabled'}
          </span>
        </div>

        {user?.mfaEnabled && (
          <div className="mt-4">
            {!showMfaSection ? (
              <button onClick={() => setShowMfaSection(true)} className="btn-danger flex items-center gap-2">
                <Shield size={13} /> Disable MFA
              </button>
            ) : (
              <form onSubmit={disableMfa} className="space-y-4 mt-4 p-4 rounded-lg"
                style={{ background: 'var(--bg-elevated)', border: '1px solid rgba(239,68,68,0.2)' }}>
                <p className="text-sm font-mono" style={{ color: '#fca5a5' }}>
                  ⚠️ Confirm your identity to disable MFA
                </p>
                <div>
                  <label className="block text-xs font-mono mb-1.5"
                    style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>Password</label>
                  <input className="input-base" type="password"
                    value={mfaForm.password} onChange={e => setMfaForm(f => ({ ...f, password: e.target.value }))}
                    placeholder="••••••••••••" required />
                </div>
                <div>
                  <label className="block text-xs font-mono mb-1.5"
                    style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                    Current Authenticator Code
                  </label>
                  <input className="input-base text-center tracking-widest"
                    value={mfaForm.token} onChange={e => setMfaForm(f => ({ ...f, token: e.target.value.replace(/\D/g,'').slice(0,6) }))}
                    placeholder="000000" inputMode="numeric" maxLength={6} required />
                </div>
                <div className="flex gap-2">
                  <button className="btn-danger" type="submit" disabled={mfaLoading} style={{ flex: 1 }}>
                    {mfaLoading ? 'Disabling...' : 'Confirm Disable MFA'}
                  </button>
                  <button type="button" onClick={() => setShowMfaSection(false)} className="btn-ghost">
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </div>
        )}

        {!user?.mfaEnabled && (
          <div className="mt-4">
            <button onClick={() => router.push('/dashboard')} className="btn-ghost flex items-center gap-2">
              <Shield size={13} /> Enable MFA →
            </button>
          </div>
        )}
      </Section>

      {/* Danger Zone */}
      <div className="card" style={{ borderColor: 'rgba(239,68,68,0.25)' }}>
        <div className="flex items-center gap-2 px-5 py-4" style={{ borderBottom: '1px solid rgba(239,68,68,0.2)' }}>
          <AlertCircle size={15} style={{ color: '#f87171' }} />
          <span className="font-mono font-semibold text-sm" style={{ color: '#f87171' }}>Danger Zone</span>
        </div>
        <div className="p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <p className="font-mono text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>Log Out Everywhere</p>
              <p className="text-xs mt-0.5" style={{ color: 'var(--text-muted)' }}>
                Revoke all active sessions across all your devices
              </p>
            </div>
            <button onClick={async () => {
              await auth.logoutAll();
              router.push('/login');
            }} className="btn-danger flex items-center gap-2">
              <LogOut size={13} /> Log Out All
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
