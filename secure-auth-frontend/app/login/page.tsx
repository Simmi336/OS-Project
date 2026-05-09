'use client';
import { useState, FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { auth } from '@/lib/api';
import { Eye, EyeOff, Lock, Shield, AlertCircle, CheckCircle } from 'lucide-react';

export default function LoginPage() {
  const router = useRouter();
  const [form, setForm] = useState({ username: '', password: '', totpCode: '' });
  const [showPw, setShowPw] = useState(false);
  const [mfaRequired, setMfaRequired] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const set = (k: string, v: string) => setForm(f => ({ ...f, [k]: v }));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(''); setLoading(true);
    try {
      const result = await auth.login(form);
      if (result.mfaRequired) { setMfaRequired(true); setLoading(false); return; }
      const user = auth.getUser();
      router.push(user?.role === 'admin' ? '/admin' : '/dashboard');
    } catch (err: any) {
      setError(err.message || 'Login failed');
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4" style={{ background: 'var(--bg-base)' }}>
      {/* Background grid */}
      <div className="fixed inset-0 pointer-events-none" style={{
        backgroundImage: 'linear-gradient(var(--border) 1px, transparent 1px), linear-gradient(90deg, var(--border) 1px, transparent 1px)',
        backgroundSize: '40px 40px', opacity: 0.4,
      }} />

      <div className="w-full max-w-sm relative z-10">
        {/* Logo */}
        <div className="text-center mb-8 animate-fade-up">
          <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl mb-4"
            style={{ background: 'rgba(34,197,94,0.1)', border: '1px solid rgba(34,197,94,0.3)' }}>
            <Shield size={22} style={{ color: 'var(--accent-text)' }} />
          </div>
          <h1 className="text-xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>
            SecureAuth
          </h1>
          <p className="text-sm mt-1" style={{ color: 'var(--text-muted)' }}>
            {mfaRequired ? 'Enter your authenticator code' : 'Sign in to your account'}
          </p>
        </div>

        {/* Card */}
        <div className="card p-6 animate-fade-up-2">
          {error && (
            <div className="alert alert-error mb-5">
              <AlertCircle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={submit} className="space-y-4">
            {!mfaRequired ? (
              <>
                <div>
                  <label className="block text-xs font-mono mb-1.5" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                    Username or Email
                  </label>
                  <input
                    className="input-base"
                    value={form.username}
                    onChange={e => set('username', e.target.value)}
                    placeholder="alice"
                    autoComplete="username"
                    required
                  />
                </div>

                <div>
                  <div className="flex items-center justify-between mb-1.5">
                    <label className="block text-xs font-mono" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                      Password
                    </label>
                    <Link href="/reset-password" className="text-xs font-mono" style={{ color: 'var(--accent-text)' }}>
                      Forgot?
                    </Link>
                  </div>
                  <div className="relative">
                    <input
                      className="input-base"
                      type={showPw ? 'text' : 'password'}
                      value={form.password}
                      onChange={e => set('password', e.target.value)}
                      placeholder="••••••••••••"
                      autoComplete="current-password"
                      required
                      style={{ paddingRight: 40 }}
                    />
                    <button type="button" onClick={() => setShowPw(s => !s)}
                      className="absolute right-3 top-1/2 -translate-y-1/2"
                      style={{ color: 'var(--text-muted)', background: 'none', border: 'none', cursor: 'pointer' }}>
                      {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                    </button>
                  </div>
                </div>
              </>
            ) : (
              <div>
                <label className="block text-xs font-mono mb-1.5" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                  Authenticator Code
                </label>
                <input
                  className="input-base text-center text-lg tracking-widest"
                  value={form.totpCode}
                  onChange={e => set('totpCode', e.target.value.replace(/\D/g, '').slice(0, 6))}
                  placeholder="000000"
                  autoComplete="one-time-code"
                  inputMode="numeric"
                  maxLength={6}
                  autoFocus
                />
                <p className="text-xs mt-2 text-center" style={{ color: 'var(--text-muted)' }}>
                  Enter the 6-digit code from your authenticator app
                </p>
              </div>
            )}

            <button className="btn-primary mt-2" type="submit" disabled={loading}>
              {loading
                ? <span className="flex items-center justify-center gap-2"><span className="spinner" />Signing in...</span>
                : mfaRequired ? '→ Verify Code' : '→ Sign In'
              }
            </button>
          </form>

          {mfaRequired && (
            <button onClick={() => setMfaRequired(false)} className="btn-ghost w-full mt-3">
              ← Back
            </button>
          )}
        </div>

        <p className="text-center text-sm mt-5 animate-fade-up-3" style={{ color: 'var(--text-muted)' }}>
          No account?{' '}
          <Link href="/register" className="font-mono" style={{ color: 'var(--accent-text)' }}>
            Create one →
          </Link>
        </p>

        {/* Security indicator */}
        <div className="flex items-center justify-center gap-2 mt-4 animate-fade-up-4">
          <Lock size={11} style={{ color: 'var(--text-muted)' }} />
          <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>
            End-to-end encrypted · JWT + MFA
          </span>
        </div>
      </div>
    </div>
  );
}
