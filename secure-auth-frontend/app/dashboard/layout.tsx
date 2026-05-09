'use client';
import { useEffect, useState, ReactNode } from 'react';
import { useRouter, usePathname } from 'next/navigation';
import Link from 'next/link';
import { auth, User } from '@/lib/api';
import {
  LayoutDashboard, Shield, Users, Activity, LogOut,
  Settings, Key, MonitorSmartphone, ChevronRight, Menu, X
} from 'lucide-react';

interface NavItem {
  href: string; label: string; icon: ReactNode; adminOnly?: boolean;
}

const NAV: NavItem[] = [
  { href: '/dashboard',        label: 'Dashboard',   icon: <LayoutDashboard size={16} /> },
  { href: '/dashboard/sessions',label: 'Sessions',   icon: <MonitorSmartphone size={16} /> },
  { href: '/dashboard/security',label: 'Security',   icon: <Key size={16} /> },
  { href: '/admin',            label: 'Admin Panel', icon: <Shield size={16} />, adminOnly: true },
  { href: '/admin/users',      label: 'Users',       icon: <Users size={16} />, adminOnly: true },
  { href: '/admin/audit',      label: 'Audit Log',   icon: <Activity size={16} />, adminOnly: true },
];

export default function DashLayout({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const [sidebarOpen, setSidebarOpen] = useState(false);

  useEffect(() => {
    auth.restoreSession().then(u => {
      if (!u) { router.push('/login'); return; }
      setUser(u); setLoading(false);
    });
  }, []);

  const handleLogout = async () => { await auth.logout(); router.push('/login'); };

  if (loading) return (
    <div className="min-h-screen flex items-center justify-center" style={{ background: 'var(--bg-base)' }}>
      <div className="flex flex-col items-center gap-3">
        <div className="w-8 h-8 border-2 rounded-full border-t-transparent" style={{ borderColor: 'var(--accent)', animation: 'spin 0.7s linear infinite' }} />
        <span className="text-xs font-mono" style={{ color: 'var(--text-muted)' }}>Loading...</span>
      </div>
    </div>
  );

  const visibleNav = NAV.filter(n => !n.adminOnly || user?.role === 'admin');

  const Sidebar = () => (
    <aside style={{ background: 'var(--bg-surface)', borderRight: '1px solid var(--border)' }}
      className="flex flex-col h-full w-56">
      {/* Logo */}
      <div className="p-4 flex items-center gap-2.5" style={{ borderBottom: '1px solid var(--border)' }}>
        <div className="w-7 h-7 rounded-lg flex items-center justify-center"
          style={{ background: 'rgba(34,197,94,0.1)', border: '1px solid rgba(34,197,94,0.3)' }}>
          <Shield size={14} style={{ color: 'var(--accent-text)' }} />
        </div>
        <span className="font-mono font-semibold text-sm" style={{ color: 'var(--text-primary)' }}>SecureAuth</span>
      </div>

      {/* Nav */}
      <nav className="flex-1 p-3 space-y-0.5 overflow-y-auto">
        {user?.role === 'admin' && (
          <div className="mb-2">
            <p className="px-3 text-xs font-mono mb-1" style={{ color: 'var(--text-muted)', letterSpacing: '0.08em', textTransform: 'uppercase' }}>User</p>
          </div>
        )}
        {visibleNav.filter(n => !n.adminOnly).map(n => (
          <Link key={n.href} href={n.href} onClick={() => setSidebarOpen(false)}>
            <span className={`nav-link ${pathname === n.href ? 'active' : ''}`}>
              {n.icon} {n.label}
              {pathname === n.href && <ChevronRight size={12} className="ml-auto" />}
            </span>
          </Link>
        ))}

        {user?.role === 'admin' && visibleNav.some(n => n.adminOnly) && (
          <>
            <div className="pt-3 pb-1">
              <p className="px-3 text-xs font-mono" style={{ color: 'var(--text-muted)', letterSpacing: '0.08em', textTransform: 'uppercase' }}>Admin</p>
            </div>
            {visibleNav.filter(n => n.adminOnly).map(n => (
              <Link key={n.href} href={n.href} onClick={() => setSidebarOpen(false)}>
                <span className={`nav-link ${pathname === n.href ? 'active' : ''}`}>
                  {n.icon} {n.label}
                  {pathname === n.href && <ChevronRight size={12} className="ml-auto" />}
                </span>
              </Link>
            ))}
          </>
        )}
      </nav>

      {/* User footer */}
      <div className="p-3" style={{ borderTop: '1px solid var(--border)' }}>
        <div className="flex items-center gap-2.5 p-2 rounded-lg mb-2" style={{ background: 'var(--bg-elevated)' }}>
          <div className="w-7 h-7 rounded-full flex items-center justify-center text-xs font-mono font-semibold"
            style={{ background: 'rgba(34,197,94,0.15)', color: 'var(--accent-text)', flexShrink: 0 }}>
            {user?.username?.[0]?.toUpperCase()}
          </div>
          <div className="overflow-hidden">
            <p className="text-sm font-mono truncate" style={{ color: 'var(--text-primary)' }}>{user?.username}</p>
            <span className={`badge ${user?.role === 'admin' ? 'badge-amber' : 'badge-blue'}`} style={{ fontSize: 10 }}>
              {user?.role}
            </span>
          </div>
        </div>
        <button onClick={handleLogout} className="nav-link w-full" style={{ color: '#f87171' }}>
          <LogOut size={15} /> Sign out
        </button>
      </div>
    </aside>
  );

  return (
    <div className="flex h-screen overflow-hidden" style={{ background: 'var(--bg-base)' }}>
      {/* Desktop sidebar */}
      <div className="hidden md:flex">
        <Sidebar />
      </div>

      {/* Mobile sidebar overlay */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <div className="fixed inset-0 bg-black/60" onClick={() => setSidebarOpen(false)} />
          <div className="relative flex z-10">
            <Sidebar />
          </div>
        </div>
      )}

      {/* Main */}
      <main className="flex-1 overflow-y-auto">
        {/* Mobile header */}
        <div className="flex md:hidden items-center justify-between px-4 py-3"
          style={{ background: 'var(--bg-surface)', borderBottom: '1px solid var(--border)' }}>
          <div className="flex items-center gap-2">
            <Shield size={18} style={{ color: 'var(--accent-text)' }} />
            <span className="font-mono font-semibold text-sm" style={{ color: 'var(--text-primary)' }}>SecureAuth</span>
          </div>
          <button onClick={() => setSidebarOpen(true)} style={{ color: 'var(--text-secondary)', background: 'none', border: 'none', cursor: 'pointer' }}>
            <Menu size={20} />
          </button>
        </div>

        <div className="p-6 md:p-8">{children}</div>
      </main>
    </div>
  );
}
