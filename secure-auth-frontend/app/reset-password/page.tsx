'use client';
import { useState, FormEvent, Suspense } from 'react';
import { useSearchParams, useRouter } from 'next/navigation';
import Link from 'next/link';
import { auth } from '@/lib/api';
import { Shield, AlertCircle, CheckCircle, Eye, EyeOff, ArrowLeft } from 'lucide-react';

function ResetContent() {
  const router = useRouter();
  const params = useSearchParams();
  const token = params.get('token');

  const [email, setEmail] = useState('');
  const [pw, setPw] = useState('');
  const [confirm, setConfirm] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const requestReset = async (e: FormEvent) => {
    e.preventDefault();
    setError(''); setLoading(true);
    try {
      await auth.forgotPassword(email);
      setSuccess('If that email exists, a reset link has been sent. Check your inbox.');
    } catch { setSuccess('If that email exists, a reset link has been sent.'); }
    finally { setLoading(false); }
  };

  const doReset = async (e: FormEvent) => {
    e.preventDefault();
    if (pw !== confirm) { setError('Passwords do not match'); return; }
    setError(''); setLoading(true);
    try {
      await auth.resetPassword({ token: token!, password: pw, confirmPassword: confirm });
      setSuccess('Password reset successfully!');
      setTimeout(() => router.push('/login'), 2000);
    } catch (err: any) {
      setError(err.message || 'Reset failed');
    } finally { setLoading(false); }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-4" style={{ background: 'var(--bg-base)' }}>
      <div className="fixed inset-0 pointer-events-none" style={{
        backgroundImage: 'linear-gradient(var(--border) 1px,transparent 1px),linear-gradient(90deg,var(--border) 1px,transparent 1px)',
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
            {token ? 'Set New Password' : 'Reset Password'}
          </h1>
          <p className="text-sm mt-1" style={{ color: 'var(--text-muted)' }}>
            {token ? 'Enter your new password below' : "We'll send a reset link to your email"}
          </p>
        </div>

        <div className="card p-6 animate-fade-up-2">
          {error && (
            <div className="alert alert-error mb-5">
              <AlertCircle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{error}</span>
            </div>
          )}
          {success && (
            <div className="alert alert-success mb-5">
              <CheckCircle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{success}</span>
            </div>
          )}

          {/* Request reset form */}
          {!token && !success && (
            <form onSubmit={requestReset} className="space-y-4">
              <div>
                <label className="block text-xs font-mono mb-1.5"
                  style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                  Email Address
                </label>
                <input
                  className="input-base"
                  type="email"
                  value={email}
                  onChange={e => setEmail(e.target.value)}
                  placeholder="alice@example.com"
                  required
                  autoFocus
                />
              </div>
              <button className="btn-primary" type="submit" disabled={loading}>
                {loading
                  ? <span className="flex items-center justify-center gap-2"><span className="spinner" />Sending...</span>
                  : '→ Send Reset Link'
                }
              </button>
            </form>
          )}

          {/* Set new password form */}
          {token && !success && (
            <form onSubmit={doReset} className="space-y-4">
              <div>
                <label className="block text-xs font-mono mb-1.5"
                  style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                  New Password
                </label>
                <div className="relative">
                  <input
                    className="input-base"
                    type={showPw ? 'text' : 'password'}
                    value={pw}
                    onChange={e => setPw(e.target.value)}
                    placeholder="••••••••••••"
                    minLength={12}
                    required
                    style={{ paddingRight: 40 }}
                    autoFocus
                  />
                  <button type="button" onClick={() => setShowPw(s => !s)}
                    className="absolute right-3 top-1/2 -translate-y-1/2"
                    style={{ color: 'var(--text-muted)', background: 'none', border: 'none', cursor: 'pointer' }}>
                    {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>
              <div>
                <label className="block text-xs font-mono mb-1.5"
                  style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>
                  Confirm Password
                </label>
                <input
                  className={`input-base ${confirm && confirm !== pw ? 'error' : ''}`}
                  type="password"
                  value={confirm}
                  onChange={e => setConfirm(e.target.value)}
                  placeholder="••••••••••••"
                  required
                />
              </div>

              {/* Password requirements */}
              <div className="rounded-lg p-3 space-y-1.5" style={{ background: 'var(--bg-elevated)', border: '1px solid var(--border)' }}>
                {[
                  ['12+ characters', pw.length >= 12],
                  ['Uppercase letter', /[A-Z]/.test(pw)],
                  ['Number', /[0-9]/.test(pw)],
                  ['Special character', /[^A-Za-z0-9]/.test(pw)],
                ].map(([label, ok]) => (
                  <div key={label as string} className="flex items-center gap-2">
                    <div className="w-1.5 h-1.5 rounded-full" style={{ background: ok ? 'var(--accent)' : 'var(--text-muted)' }} />
                    <span className="text-xs font-mono" style={{ color: ok ? 'var(--accent-text)' : 'var(--text-muted)' }}>
                      {label as string}
                    </span>
                  </div>
                ))}
              </div>

              <button className="btn-primary" type="submit" disabled={loading}>
                {loading
                  ? <span className="flex items-center justify-center gap-2"><span className="spinner" />Resetting...</span>
                  : '→ Reset Password'
                }
              </button>
            </form>
          )}

          {/* Success state for request */}
          {!token && success && (
            <div className="text-center py-2">
              <p className="text-sm" style={{ color: 'var(--text-secondary)' }}>
                Check your spam folder if you don't see it within a few minutes.
              </p>
            </div>
          )}
        </div>

        <div className="text-center mt-5 animate-fade-up-3">
          <Link href="/login" className="inline-flex items-center gap-1.5 text-sm font-mono"
            style={{ color: 'var(--text-muted)' }}>
            <ArrowLeft size={13} /> Back to Sign In
          </Link>
        </div>
      </div>
    </div>
  );
}

export default function ResetPasswordPage() {
  return (
    <Suspense>
      <ResetContent />
    </Suspense>
  );
}
