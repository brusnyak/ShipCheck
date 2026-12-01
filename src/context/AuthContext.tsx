import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type AuthProvider as FirebaseAuthProvider,
  type User,
} from 'firebase/auth';
import { fetchAccountMe } from '../lib/api';
import { auth, githubAuthProvider, googleAuthProvider } from '../lib/firebase';
import { upsertUserProfile } from '../lib/firestoreRepo';
import type { PlanDefinition, UsageSnapshot, UserAccount } from '../types/shipcheck';

interface AuthContextValue {
  user: User | null;
  idToken: string | null;
  account: UserAccount | null;
  plan: PlanDefinition | null;
  usage: UsageSnapshot | null;
  loading: boolean;
  signingInProvider: 'google' | 'github' | null;
  authError: string | null;
  signInModalOpen: boolean;
  openSignInModal: () => void;
  closeSignInModal: () => void;
  clearAuthError: () => void;
  signInWithGoogle: () => Promise<void>;
  signInWithGitHub: () => Promise<void>;
  signOutUser: () => Promise<void>;
  getFreshToken: () => Promise<string | null>;
  refreshAccount: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function formatFirebaseAuthError(err: unknown, providerName: 'Google' | 'GitHub'): string {
  const code =
    err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
  if (code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request') {
    return `${providerName} sign-in popup was closed before completing.`;
  }
  if (code === 'auth/operation-not-allowed') {
    return `${providerName} sign-in is not enabled in Firebase Console yet. Enable it under Authentication → Sign-in method → ${providerName}.`;
  }
  if (code === 'auth/account-exists-with-different-credential') {
    return 'An account already exists with this email using a different sign-in provider. Sign in with the original provider first.';
  }
  if (code === 'auth/unauthorized-domain') {
    return `This domain (${window.location.hostname}) is not allowlisted under Firebase Console → Authentication → Settings → Authorized domains.`;
  }
  return err instanceof Error ? err.message : `${providerName} sign-in failed.`;
}

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [idToken, setIdToken] = useState<string | null>(null);
  const [account, setAccount] = useState<UserAccount | null>(null);
  const [plan, setPlan] = useState<PlanDefinition | null>(null);
  const [usage, setUsage] = useState<UsageSnapshot | null>(null);
  const [loading, setLoading] = useState(true);
  const [signingInProvider, setSigningInProvider] = useState<'google' | 'github' | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [signInModalOpen, setSignInModalOpen] = useState(false);

  const syncAccountWithToken = useCallback(async (token: string) => {
    try {
      const me = await fetchAccountMe(token);
      setAccount(me.user);
      setPlan(me.plan);
      setUsage(me.usage);
    } catch (err) {
      console.warn('Account sync warning:', err);
    }
  }, []);

  useEffect(() => {
    const unsubscribe = onAuthStateChanged(auth, async (nextUser) => {
      setUser(nextUser);
      if (nextUser) {
        try {
          const token = await nextUser.getIdToken();
          setIdToken(token);
          await syncAccountWithToken(token);
          if (nextUser.email) {
            await upsertUserProfile(
              nextUser.uid,
              nextUser.email,
              nextUser.displayName || nextUser.email.split('@')[0]
            ).catch(() => {});
          }
        } catch (err) {
          console.error('Auth initialization error:', err);
        }
      } else {
        setIdToken(null);
        setAccount(null);
        setPlan(null);
        setUsage(null);
      }
      setLoading(false);
    });
    return () => unsubscribe();
  }, [syncAccountWithToken]);

  const openSignInModal = useCallback(() => {
    setAuthError(null);
    setSignInModalOpen(true);
  }, []);

  const closeSignInModal = useCallback(() => {
    setSignInModalOpen(false);
  }, []);

  const clearAuthError = useCallback(() => {
    setAuthError(null);
  }, []);

  const signInWithProvider = useCallback(
    async (
      provider: FirebaseAuthProvider,
      key: 'google' | 'github',
      label: 'Google' | 'GitHub'
    ) => {
      setAuthError(null);
      setSigningInProvider(key);
      try {
        const cred = await signInWithPopup(auth, provider);
        const token = await cred.user.getIdToken();
        setIdToken(token);
        await syncAccountWithToken(token);
        setSignInModalOpen(false);
      } catch (err) {
        setAuthError(formatFirebaseAuthError(err, label));
      } finally {
        setSigningInProvider(null);
      }
    },
    [syncAccountWithToken]
  );

  const signInWithGoogle = useCallback(
    () => signInWithProvider(googleAuthProvider, 'google', 'Google'),
    [signInWithProvider]
  );

  const signInWithGitHub = useCallback(
    () => signInWithProvider(githubAuthProvider, 'github', 'GitHub'),
    [signInWithProvider]
  );

  const signOutUser = useCallback(async () => {
    setAuthError(null);
    await signOut(auth);
    setIdToken(null);
    setAccount(null);
    setPlan(null);
    setUsage(null);
  }, []);

  const getFreshToken = useCallback(async (): Promise<string | null> => {
    if (!auth.currentUser) return null;
    const token = await auth.currentUser.getIdToken();
    setIdToken(token);
    return token;
  }, []);

  const refreshAccount = useCallback(async () => {
    const token = await getFreshToken();
    if (token) {
      await syncAccountWithToken(token);
    }
  }, [getFreshToken, syncAccountWithToken]);

  return (
    <AuthContext.Provider
      value={{
        user,
        idToken,
        account,
        plan,
        usage,
        loading,
        signingInProvider,
        authError,
        signInModalOpen,
        openSignInModal,
        closeSignInModal,
        clearAuthError,
        signInWithGoogle,
        signInWithGitHub,
        signOutUser,
        getFreshToken,
        refreshAccount,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
