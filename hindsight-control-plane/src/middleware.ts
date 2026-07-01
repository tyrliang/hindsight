import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import createIntlMiddleware from "next-intl/middleware";

import { ACCESS_KEY_COOKIE, verifySessionToken } from "@/lib/auth/session";
import { stripBasePath, withBasePath } from "@/lib/base-path";
import { routing } from "@/i18n/routing";

const USER_AUTH_MODE = ["true", "1", "yes", "on"].includes(
  (process.env.HINDSIGHT_CP_USER_AUTH ?? "").toLowerCase()
);

// Routes that don't require authentication. NOTE: "/api/auth/login" and
// "/api/auth/logout" are public but NOT "/api/auth/me" (returns the current
// user's identity/permissions — must be authenticated), hence the exact
// entries below instead of a "/api/auth/" prefix match.
const PUBLIC_PATTERNS = [
  "/login",
  "/api/auth/login",
  "/api/auth/logout",
  "/api/health",
  "/api/version",
  "/logo.png",
  "/favicon",
  "/_next",
  "/fonts",
  "/static",
];

const intlMiddleware = createIntlMiddleware(routing);

export async function middleware(request: NextRequest) {
  const { pathname } = request.nextUrl;
  const appPathname = stripBasePath(pathname);
  const isPublic = PUBLIC_PATTERNS.some((pattern) => appPathname.startsWith(pattern));

  if (USER_AUTH_MODE) {
    return userAuthMiddleware(request, appPathname, isPublic);
  }
  return accessKeyMiddleware(request, appPathname, isPublic);
}

/**
 * User-auth mode: gate on cookie PRESENCE only — the middleware never decodes
 * or verifies the token (it's the dataplane's opaque `hst_...` format, not
 * the CP's own HMAC scheme). The dataplane is the real enforcer: a
 * missing/expired/revoked token surfaces as a 401 from the proxied dataplane
 * call, and `fetchApi` in `api.ts` already redirects to `/login` on 401.
 * Role-gating for the `/users` admin page is likewise NOT done here — it's
 * enforced in the page component via `useUser()` plus the dataplane
 * returning 403 on admin-only routes.
 */
async function userAuthMiddleware(
  request: NextRequest,
  appPathname: string,
  isPublic: boolean
): Promise<NextResponse> {
  const hasSession = Boolean(request.cookies.get(ACCESS_KEY_COOKIE)?.value);

  if (appPathname.startsWith("/api/")) {
    if (isPublic || hasSession) {
      return NextResponse.next();
    }
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Unauthorized",
        errorKey: "api.errors.auth.unauthorized",
      }),
      { status: 401 }
    );
  }

  if (!isPublic && !hasSession) {
    const loginUrl = new URL(withBasePath("/login"), request.url);
    loginUrl.searchParams.set("returnTo", appPathname);
    return NextResponse.redirect(loginUrl);
  }

  return intlMiddleware(request);
}

/**
 * Legacy mode: shared HINDSIGHT_CP_ACCESS_KEY compared against a locally
 * HMAC-signed session cookie. Unchanged behavior from before user-auth mode
 * existed — when no access key is configured, every request passes through.
 */
async function accessKeyMiddleware(
  request: NextRequest,
  appPathname: string,
  isPublic: boolean
): Promise<NextResponse> {
  const accessKey = process.env.HINDSIGHT_CP_ACCESS_KEY;

  // API routes are not locale-prefixed — handle auth directly without i18n routing.
  if (appPathname.startsWith("/api/")) {
    if (!accessKey) {
      return NextResponse.next();
    }

    if (isPublic) {
      return NextResponse.next();
    }

    const sessionCookie = request.cookies.get(ACCESS_KEY_COOKIE)?.value;
    const isAuthenticated = await verifySessionToken(sessionCookie, accessKey);

    if (!isAuthenticated) {
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Unauthorized",
          errorKey: "api.errors.auth.unauthorized",
        }),
        { status: 401 }
      );
    }

    return NextResponse.next();
  }

  // Page routes: enforce auth first, then delegate to the i18n middleware for
  // locale negotiation and rewriting. With localePrefix "never" the locale is
  // never in the path, so appPathname is already the canonical route.
  if (accessKey && !isPublic) {
    const sessionCookie = request.cookies.get(ACCESS_KEY_COOKIE)?.value;
    const isAuthenticated = await verifySessionToken(sessionCookie, accessKey);

    if (!isAuthenticated) {
      // Next.js middleware redirects do not automatically inherit next.config basePath.
      // Prefix the target explicitly, but keep returnTo as the app-relative path so
      // client-side router.push() does not double-prefix after login.
      const loginUrl = new URL(withBasePath("/login"), request.url);
      loginUrl.searchParams.set("returnTo", appPathname);
      return NextResponse.redirect(loginUrl);
    }
  }

  return intlMiddleware(request);
}

export const config = {
  // Match all paths except Next.js internals and static assets.
  // - Use an explicit file extension allowlist instead of .*\..* so that
  //   dynamic segments containing dots (e.g. bank IDs like
  //   "SX.Products.GovComply.Build") still get the i18n locale rewrite.
  matcher:
    "/((?!_next|_vercel|.*\\.(?:png|jpe?g|gif|svg|webp|ico|css|js|map|woff2?|ttf|eot|txt|xml|json)$).*)",
};
