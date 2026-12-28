import { useState, useEffect } from 'react';
import { AuthContext } from '@/hooks/use-auth';
import type { ReactNode } from 'react';
import { type Account, PUBLIC_PREVIEW, authAPI, getToken, setToken, removeToken } from '@/lib/api';

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<Account | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const expire = () => setUser(null);
    window.addEventListener('btis-expired', expire);
    return () => window.removeEventListener('btis-expired', expire);
  }, []);

  // Check for existing token on mount
  useEffect(() => {
    if (PUBLIC_PREVIEW) return;
    const token = getToken();
    if (token) {
      authAPI.verify()
        .then(data => {
          if (data.valid && data.user) {
            setUser(data.user);
          } else {
            removeToken();
          }
        })
        .catch(() => removeToken())
        .finally(() => setIsLoading(false));
    } else {
      setIsLoading(false);
    }
  }, []);

  const login = async (username: string, password: string) => {
    setError(null);
    setIsLoading(true);
    try {
      const data = await authAPI.login(username, password);
      setToken(data.access_token);
      setUser(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
      throw err;
    } finally {
      setIsLoading(false);
    }
  };

  const logout = async () => {
    try {
      await authAPI.logout();
    } catch {
      // Ignore errors on logout
    } finally {
      removeToken();
      setUser(null);
    }
  };

  if (PUBLIC_PREVIEW) {
    return <AuthContext.Provider value={{
      user: {id: 0, username: 'Demo analyst', role: 'analyst', email: 'demo@example.invalid'},
      isLoading: false, isAuthenticated: false, error: null,
      login: async () => { throw new Error('Sign-in unavailable in preview'); },
      logout: async () => window.location.reload(),
    }}>{children}</AuthContext.Provider>;
  }

  return (
    <AuthContext.Provider value={{
      user,
      isAuthenticated: !!user,
      isLoading,
      login,
      logout,
      error,
    }}>
      {children}
    </AuthContext.Provider>
  );
}
