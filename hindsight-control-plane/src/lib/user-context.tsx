"use client";

import React, { createContext, useContext, useEffect, useState } from "react";
import { usePathname } from "next/navigation";
import { client, type CurrentUser } from "./api";
import { useFeatures } from "./features-context";

interface UserContextType {
  user: CurrentUser | null;
  loading: boolean;
}

const UserContext = createContext<UserContextType | undefined>(undefined);

/**
 * Exposes the currently logged-in user's identity + role in user-auth mode.
 * A no-op (always `user: null`) when the feature is disabled — the caller's
 * `useUser()` result is only meaningful when `features?.user_auth` is true.
 */
export function UserProvider({ children }: { children: React.ReactNode }) {
  const { features, loading: featuresLoading } = useFeatures();
  const pathname = usePathname();
  const [user, setUser] = useState<CurrentUser | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (featuresLoading) return;

    // Never authenticated on /login by definition — skip the call entirely
    // rather than let it 401. fetchApi() suppresses the redirect-to-login
    // for this path but still fires an error toast on any non-OK response,
    // which would otherwise flash on every unauthenticated /login load.
    if (!features?.user_auth || pathname?.startsWith("/login")) {
      setUser(null);
      setLoading(false);
      return;
    }

    let cancelled = false;
    client
      .getMe()
      .then((me) => {
        if (!cancelled) setUser(me);
      })
      .catch((err) => {
        console.error("Error loading current user:", err);
        if (!cancelled) setUser(null);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [features?.user_auth, featuresLoading, pathname]);

  return <UserContext.Provider value={{ user, loading }}>{children}</UserContext.Provider>;
}

export function useUser() {
  const context = useContext(UserContext);
  if (context === undefined) {
    throw new Error("useUser must be used within a UserProvider");
  }
  return context.user;
}

export function useUserLoading() {
  const context = useContext(UserContext);
  if (context === undefined) {
    throw new Error("useUserLoading must be used within a UserProvider");
  }
  return context.loading;
}
