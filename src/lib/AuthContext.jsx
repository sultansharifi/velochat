import React, { createContext, useState, useContext, useEffect, useCallback } from 'react';
import { client } from '@/api/client';
import * as e2ee from '@/lib/e2ee';
import { startMediaCleanup } from '@/lib/mediaExpiry';

const AuthContext = createContext();

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoadingAuth, setIsLoadingAuth] = useState(true);
  const [authError, setAuthError] = useState(null);

  const refreshUser = useCallback(async () => {
    try {
      const currentUser = await client.auth.me();
      setUser(currentUser);
      setIsAuthenticated(true);
      // Create or load this device's encryption keys (never blocks sign-in).
      e2ee.init(currentUser).catch(() => {});
      // Delete my own voice messages and videos older than one day.
      startMediaCleanup();
      setAuthError(null);
    } catch (error) {
      setUser(null);
      setIsAuthenticated(false);
      setAuthError({ type: 'auth_required', message: 'Authentication required' });
    } finally {
      setIsLoadingAuth(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();
    const unsubscribe = client.auth.onAuthStateChange(() => {
      setTimeout(refreshUser, 0);
    });
    return unsubscribe;
  }, [refreshUser]);

  const logout = (shouldRedirect = true) => {
    setUser(null);
    setIsAuthenticated(false);
    client.auth.logout(shouldRedirect ? '/' : undefined);
  };

  const navigateToLogin = () => {
    client.auth.redirectToLogin();
  };

  return (
    <AuthContext.Provider value={{
      user,
      isAuthenticated,
      isLoadingAuth,
      isLoadingPublicSettings: false,
      authError,
      logout,
      navigateToLogin,
      refreshUser,
    }}>
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};
