import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from 'react';
import {
  getProfile,
  getStoredToken,
  getStoredUser,
  login as loginService,
  logout as logoutService,
  register as registerService,
  setStoredToken,
  setStoredUser,
} from '../services/auth';
import type { LoginRequest, RegisterRequest, User } from '../types';

interface AuthContextValue {
  user: User | null;
  token: string | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  login: (credentials: LoginRequest) => Promise<void>;
  register: (payload: RegisterRequest) => Promise<void>;
  logout: () => void;
  refreshProfile: () => Promise<void>;
  enterDemoSession: () => void;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

const DEMO_USER: User = {
  id: 'demo-analyst-01',
  email: 'analyst@sentinelx.sec',
  full_name: 'Alex Mercer',
  username: 'amercer',
  role: 'analyst',
  is_active: true,
  department: 'SOC Tier-2 Threat Response',
  created_at: new Date().toISOString(),
  last_login: new Date().toISOString(),
};

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({
  children,
}) => {
  const [user, setUser] = useState<User | null>(() => getStoredUser());
  const [token, setToken] = useState<string | null>(() => getStoredToken());
  const [isLoading, setIsLoading] = useState<boolean>(Boolean(getStoredToken()));

  const logout = useCallback(() => {
    logoutService();
    setToken(null);
    setUser(null);
  }, []);

  const refreshProfile = useCallback(async () => {
    const currentToken = getStoredToken();
    if (!currentToken) {
      setIsLoading(false);
      return;
    }
    if (currentToken === 'demo-session-token') {
      setUser(getStoredUser() || DEMO_USER);
      setIsLoading(false);
      return;
    }
    try {
      const profile = await getProfile();
      setUser(profile);
    } catch {
      // Keep cached user only if network error; 401 handler clears storage automatically
      if (!getStoredToken()) {
        setToken(null);
        setUser(null);
      }
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshProfile();
  }, [refreshProfile]);

  useEffect(() => {
    const handleUnauthorized = () => {
      setToken(null);
      setUser(null);
    };
    window.addEventListener('sentinelx:unauthorized', handleUnauthorized);
    return () => {
      window.removeEventListener('sentinelx:unauthorized', handleUnauthorized);
    };
  }, []);

  const login = useCallback(async (credentials: LoginRequest) => {
    const authRes = await loginService(credentials);
    setToken(authRes.access_token);
    if (authRes.user) {
      setUser(authRes.user);
    } else {
      const profile = await getProfile();
      setUser(profile);
    }
  }, []);

  const register = useCallback(async (payload: RegisterRequest) => {
    await registerService(payload);
  }, []);

  const enterDemoSession = useCallback(() => {
    setStoredToken('demo-session-token');
    setStoredUser(DEMO_USER);
    setToken('demo-session-token');
    setUser(DEMO_USER);
  }, []);

  const value: AuthContextValue = {
    user,
    token,
    isAuthenticated: Boolean(token),
    isLoading,
    login,
    register,
    logout,
    refreshProfile,
    enterDemoSession,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
