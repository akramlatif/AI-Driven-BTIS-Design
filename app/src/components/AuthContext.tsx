import { useState, useEffect } from 'react';
import { AuthContext } from '@/hooks/use-auth';
import type { ReactNode } from 'react';
import { type Account, authAPI, getToken, setToken, removeToken } from '@/lib/api';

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
