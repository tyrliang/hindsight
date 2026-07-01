import { NextRequest, NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL } from "@/lib/hindsight-client";

import {
  ACCESS_KEY_COOKIE,
  SESSION_MAX_AGE_SECONDS,
  createSessionToken,
  sessionCookieOptions,
} from "@/lib/auth/session";

const USER_AUTH_MODE = ["true", "1", "yes", "on"].includes(
  (process.env.HINDSIGHT_CP_USER_AUTH ?? "").toLowerCase()
);

export async function POST(request: NextRequest) {
  if (USER_AUTH_MODE) {
    return loginUserAuth(request);
  }
  return loginAccessKey(request);
}

/**
 * User-auth mode: proxy email/password to the dataplane's own login route and
 * store its returned session token (`hst_...`) as the CP cookie value. The CP
 * performs no credential validation of its own here — the dataplane is the
 * sole source of truth for identity and per-bank permissions, and every
 * subsequent proxied call forwards this same token as the dataplane Bearer
 * (see hindsight-client.ts getDataplaneClient/getDataplaneHeaders).
 */
async function loginUserAuth(request: NextRequest): Promise<NextResponse> {
  let body: { email?: string; password?: string };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Invalid request body",
        errorKey: "api.errors.auth.invalidRequestBody",
      }),
      { status: 400 }
    );
  }

  if (!body.email || !body.password) {
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Email and password are required",
        errorKey: "api.errors.auth.invalidRequestBody",
      }),
      { status: 400 }
    );
  }

  let upstream: Response;
  try {
    upstream = await fetch(`${DATAPLANE_URL}/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: body.email, password: body.password }),
    });
  } catch {
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to connect to server",
        errorKey: "api.errors.auth.invalidAccessKey",
      }),
      { status: 502 }
    );
  }

  if (!upstream.ok) {
    const upstreamBody = await upstream.json().catch(() => ({}));
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: upstreamBody.detail || "Invalid email or password",
        errorKey: "api.errors.auth.invalidAccessKey",
      }),
      { status: upstream.status }
    );
  }

  const { token, user } = (await upstream.json()) as {
    token: string;
    user: { id: string; email: string; role: string };
  };

  const response = NextResponse.json({ success: true, user });

  response.cookies.set({
    name: ACCESS_KEY_COOKIE,
    value: token,
    ...sessionCookieOptions(request),
    maxAge: SESSION_MAX_AGE_SECONDS,
  });

  return response;
}

/**
 * Legacy mode: shared HINDSIGHT_CP_ACCESS_KEY compared against the submitted
 * key, with a locally-minted HMAC session cookie.
 */
async function loginAccessKey(request: NextRequest): Promise<NextResponse> {
  const accessKey = process.env.HINDSIGHT_CP_ACCESS_KEY;

  // If no access key is configured, return 503
  if (!accessKey) {
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Access key not configured",
        errorKey: "api.errors.auth.accessKeyNotConfigured",
      }),
      { status: 503 }
    );
  }

  let body: { key?: string };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Invalid request body",
        errorKey: "api.errors.auth.invalidRequestBody",
      }),
      { status: 400 }
    );
  }

  const providedKey = body.key;

  // Constant-time comparison to prevent timing attacks
  const isValid = providedKey && constantTimeCompare(providedKey, accessKey);

  if (!isValid) {
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Invalid access key",
        errorKey: "api.errors.auth.invalidAccessKey",
      }),
      { status: 401 }
    );
  }

  const response = NextResponse.json({ success: true });

  response.cookies.set({
    name: ACCESS_KEY_COOKIE,
    value: await createSessionToken(accessKey),
    ...sessionCookieOptions(request),
    maxAge: SESSION_MAX_AGE_SECONDS,
  });

  return response;
}

/**
 * Constant-time string comparison to prevent timing attacks.
 */
function constantTimeCompare(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }

  let result = 0;
  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}
