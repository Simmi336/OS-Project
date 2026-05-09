'use client';
import { createContext, useContext, useEffect, useState, ReactNode } from 'react';
import { auth, User } from '@/lib/api';
import { useRouter } from 'next/navigation';

interface AuthCtx {
  user: User | null;
  loading: boolean;
  login: (data: { username: string; password: string; totpCode?: string }) => Promise<{ mfaRequired: boolean }>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

const Ctx = createContext<AuthCtx | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [loading, setLoading] = useState(true);
  const router = useRouter();

  useEffect(() => {
    auth.restoreSession().then(u => { setUser(u); setLoading(false); });
  }, []);

  const login = async (data: { username: string; password: string; totpCode?: string }) => {
    const result = await auth.login(data);
    if (!result.mfaRequired && result.user) setUser(result.user);
    return result;
  };

  const logout = async () => {
    await auth.logout();
    setUser(null);
    router.push('/login');
  };

  const refresh = async () => {
    const u = await auth.restoreSession();
    setUser(u);
  };

  return <Ctx.Provider value={{ user, loading, login, logout, refresh }}>{children}</Ctx.Provider>;
}

export const useAuth = () => {
  const ctx = useContext(Ctx);
  if (!ctx) throw new Error('useAuth must be inside AuthProvider');
  return ctx;
};
