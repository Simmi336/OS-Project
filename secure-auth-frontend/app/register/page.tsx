'use client';
import { useState, FormEvent } from 'react';
import { useRouter } from 'next/navigation';
import Link from 'next/link';
import { auth } from '@/lib/api';
import { Eye, EyeOff, Shield, AlertCircle, CheckCircle, X } from 'lucide-react';

function passwordStrength(pw: string) {
  const checks = [
    { label: '12+ characters', ok: pw.length >= 12 },
    { label: 'Uppercase letter', ok: /[A-Z]/.test(pw) },
    { label: 'Lowercase letter', ok: /[a-z]/.test(pw) },
    { label: 'Number', ok: /[0-9]/.test(pw) },
    { label: 'Special character', ok: /[^A-Za-z0-9]/.test(pw) },
  ];
  const score = checks.filter(c => c.ok).length;
  const label = score <= 1 ? 'Very Weak' : score === 2 ? 'Weak' : score === 3 ? 'Fair' : score === 4 ? 'Strong' : 'Very Strong';
  const color = score <= 1 ? '#ef4444' : score === 2 ? '#f59e0b' : score === 3 ? '#f59e0b' : score === 4 ? '#22c55e' : '#4ade80';
  return { checks, score, label, color };
}

export default function RegisterPage() {
  const router = useRouter();
  const [form, setForm] = useState({ username: '', email: '', password: '', confirmPassword: '' });
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const set = (k: string, v: string) => setForm(f => ({ ...f, [k]: v }));
  const strength = passwordStrength(form.password);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (form.password !== form.confirmPassword) { setError('Passwords do not match'); return; }
    setError(''); setLoading(true);
    try {
      await auth.register(form);
      setSuccess('Account created! Check your email to verify your address, then sign in.');
    } catch (err: any) {
      setError(err.message || 'Registration failed');
    } finally {
      setLoading(false);
    }
  };

  if (success) return (
    <div className="min-h-screen flex items-center justify-center p-4" style={{ background: 'var(--bg-base)' }}>
      <div className="w-full max-w-sm text-center">
        <div className="inline-flex items-center justify-center w-14 h-14 rounded-2xl mb-5"
          style={{ background: 'rgba(34,197,94,0.1)', border: '1px solid rgba(34,197,94,0.3)' }}>
          <CheckCircle size={26} style={{ color: 'var(--accent-text)' }} />
        </div>
        <h2 className="text-lg font-semibold font-mono mb-2" style={{ color: 'var(--text-primary)' }}>Account Created</h2>
        <p className="text-sm mb-6" style={{ color: 'var(--text-secondary)' }}>{success}</p>
        <Link href="/login">
          <button className="btn-primary">→ Go to Sign In</button>
        </Link>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex items-center justify-center p-4" style={{ background: 'var(--bg-base)' }}>
      <div className="fixed inset-0 pointer-events-none" style={{
        backgroundImage: 'linear-gradient(var(--border) 1px, transparent 1px), linear-gradient(90deg, var(--border) 1px, transparent 1px)',
        backgroundSize: '40px 40px', opacity: 0.4,
      }} />

      <div className="w-full max-w-sm relative z-10">
        <div className="text-center mb-8 animate-fade-up">
          <div className="inline-flex items-center justify-center w-12 h-12 rounded-xl mb-4"
            style={{ background: 'rgba(34,197,94,0.1)', border: '1px solid rgba(34,197,94,0.3)' }}>
            <Shield size={22} style={{ color: 'var(--accent-text)' }} />
          </div>
          <h1 className="text-xl font-semibold font-mono" style={{ color: 'var(--text-primary)' }}>Create Account</h1>
          <p className="text-sm mt-1" style={{ color: 'var(--text-muted)' }}>Join SecureAuth</p>
        </div>

        <div className="card p-6 animate-fade-up-2">
          {error && (
            <div className="alert alert-error mb-5">
              <AlertCircle size={14} style={{ flexShrink: 0, marginTop: 1 }} />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={submit} className="space-y-4">
            <div className="grid grid-cols-1 gap-4">
              <div>
                <label className="block text-xs font-mono mb-1.5" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>Username</label>
                <input className="input-base" value={form.username} onChange={e => set('username', e.target.value.toLowerCase())}
                  placeholder="alice" minLength={3} maxLength={30} required autoComplete="username" />
              </div>

              <div>
                <label className="block text-xs font-mono mb-1.5" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>Email</label>
                <input className="input-base" type="email" value={form.email} onChange={e => set('email', e.target.value)}
                  placeholder="alice@example.com" required autoComplete="email" />
              </div>

              <div>
                <label className="block text-xs font-mono mb-1.5" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>Password</label>
                <div className="relative">
                  <input className="input-base" type={showPw ? 'text' : 'password'} value={form.password}
                    onChange={e => set('password', e.target.value)} placeholder="••••••••••••"
                    required autoComplete="new-password" style={{ paddingRight: 40 }} />
                  <button type="button" onClick={() => setShowPw(s => !s)}
                    className="absolute right-3 top-1/2 -translate-y-1/2"
                    style={{ color: 'var(--text-muted)', background: 'none', border: 'none', cursor: 'pointer' }}>
                    {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>

                {/* Strength bar */}
                {form.password.length > 0 && (
                  <div className="mt-2">
                    <div className="flex gap-1 mb-2">
                      {[1,2,3,4,5].map(i => (
                        <div key={i} className="h-1 flex-1 rounded-full transition-all duration-300"
                          style={{ background: i <= strength.score ? strength.color : 'var(--border-light)' }} />
                      ))}
                    </div>
                    <div className="flex flex-wrap gap-x-3 gap-y-1">
                      {strength.checks.map(c => (
                        <span key={c.label} className="flex items-center gap-1 text-xs font-mono"
                          style={{ color: c.ok ? 'var(--accent-text)' : 'var(--text-muted)' }}>
                          {c.ok ? <CheckCircle size={10} /> : <X size={10} />}
                          {c.label}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              <div>
                <label className="block text-xs font-mono mb-1.5" style={{ color: 'var(--text-muted)', letterSpacing: '0.06em', textTransform: 'uppercase' }}>Confirm Password</label>
                <input className={`input-base ${form.confirmPassword && form.confirmPassword !== form.password ? 'error' : ''}`}
                  type="password" value={form.confirmPassword} onChange={e => set('confirmPassword', e.target.value)}
                  placeholder="••••••••••••" required autoComplete="new-password" />
              </div>
            </div>

            <button className="btn-primary" type="submit" disabled={loading || strength.score < 4}>
              {loading
                ? <span className="flex items-center justify-center gap-2"><span className="spinner" />Creating account...</span>
                : '→ Create Account'
              }
            </button>
          </form>
        </div>

        <p className="text-center text-sm mt-5 animate-fade-up-3" style={{ color: 'var(--text-muted)' }}>
          Already have an account?{' '}
          <Link href="/login" className="font-mono" style={{ color: 'var(--accent-text)' }}>Sign in →</Link>
        </p>
      </div>
    </div>
  );
}
