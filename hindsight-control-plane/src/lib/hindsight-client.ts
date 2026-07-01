/**
 * Shared Hindsight API client instance for the control plane.
 * Configured to connect to the dataplane API server.
 */

import { cookies } from "next/headers";
import {
  HindsightClient,
  HindsightError,
  createClient,
  createConfig,
  sdk,
} from "@vectorize-io/hindsight-client";

import { ACCESS_KEY_COOKIE } from "@/lib/auth/session";

export const DATAPLANE_URL = process.env.HINDSIGHT_CP_DATAPLANE_API_URL || "http://localhost:8888";
const DATAPLANE_API_KEY = process.env.HINDSIGHT_CP_DATAPLANE_API_KEY || "";

/**
 * True when the control plane forwards the logged-in user's own session
 * token as the dataplane Bearer, instead of the shared static API key. The
 * dataplane (HINDSIGHT_API_USER_AUTH_SESSION_SECRET) must be configured the
 * same way for the forwarded token to validate.
 */
const USER_AUTH_MODE = ["true", "1", "yes", "on"].includes(
  (process.env.HINDSIGHT_CP_USER_AUTH ?? "").toLowerCase()
);

/**
 * Auth headers for direct fetch calls to the dataplane API.
 *
 * Per-request in user-auth mode: reads the caller's session cookie (set by
 * `/api/auth/login`, itself the dataplane's `hst_...` token — see D2) and
 * forwards it as the Bearer credential, so the dataplane enforces this
 * specific user's per-bank permissions on every proxied call. In legacy
 * access-key mode, falls back to the static shared `DATAPLANE_API_KEY`.
 *
 * Async because reading the request-scoped cookie jar (`next/headers`)
 * requires it — every call site must `await` this.
 */
export async function getDataplaneHeaders(
  extra?: Record<string, string>
): Promise<Record<string, string>> {
  const headers: Record<string, string> = { ...extra };
  if (USER_AUTH_MODE) {
    const token = (await cookies()).get(ACCESS_KEY_COOKIE)?.value;
    if (token) headers["Authorization"] = `Bearer ${token}`;
  } else if (DATAPLANE_API_KEY) {
    headers["Authorization"] = `Bearer ${DATAPLANE_API_KEY}`;
  }
  return headers;
}

/**
 * Build a dataplane URL for a bank-scoped endpoint with the bank id properly encoded.
 * Bank ids may contain `:`, `/`, `%`, etc. (e.g. openclaw `agent::channel::user`),
 * which must be percent-encoded before being interpolated into a URL path.
 */
export function dataplaneBankUrl(bankId: string, suffix = ""): string {
  return `${DATAPLANE_URL}/v1/default/banks/${encodeURIComponent(bankId)}${suffix}`;
}

/**
 * High-level client. NOT exported — always request one via `getHindsightClient()`
 * below so a still-shared-key handle can't be imported directly and used across
 * requests in user-auth mode (that would silently bypass per-user RBAC and
 * compile cleanly, since the shape is identical). Legacy access-key mode
 * returns this same instance for every request; user-auth mode builds a
 * fresh one from the caller's session cookie on each call.
 */
const staticHindsightClient = new HindsightClient({
  baseUrl: DATAPLANE_URL,
  apiKey: DATAPLANE_API_KEY || undefined,
});

/**
 * Low-level client for direct SDK access. NOT exported for the same reason as
 * `staticHindsightClient` above — routes must go through `getDataplaneClient()`.
 * Legacy access-key mode: a single shared client is safe because every
 * request carries the same static key.
 */
const staticLowLevelClient = createClient(
  createConfig({
    baseUrl: DATAPLANE_URL,
    headers: DATAPLANE_API_KEY ? { Authorization: `Bearer ${DATAPLANE_API_KEY}` } : undefined,
  })
);

/**
 * SDK client for the current request. In user-auth mode this must be built
 * per-request from the caller's session cookie — reusing a shared client
 * would forward either no credential or (worse) a stale one from a previous
 * request, bypassing per-user enforcement. In legacy access-key mode the
 * static client is returned unchanged (its single shared key is already
 * correct for every caller).
 */
export async function getDataplaneClient() {
  if (USER_AUTH_MODE) {
    const token = (await cookies()).get(ACCESS_KEY_COOKIE)?.value;
    return createClient(
      createConfig({
        baseUrl: DATAPLANE_URL,
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      })
    );
  }
  return staticLowLevelClient;
}

/**
 * High-level `HindsightClient` for the current request — same per-request
 * rule as `getDataplaneClient()` above, for the handful of routes that use
 * the high-level wrapper (e.g. `retainBatch`, `listMemories`) instead of raw
 * `sdk.*` calls.
 */
export async function getHindsightClient(): Promise<HindsightClient> {
  if (USER_AUTH_MODE) {
    const token = (await cookies()).get(ACCESS_KEY_COOKIE)?.value;
    return new HindsightClient({ baseUrl: DATAPLANE_URL, apiKey: token });
  }
  return staticHindsightClient;
}

/**
 * Export SDK functions for direct API access
 */
export { sdk };

/**
 * Export HindsightError for error handling
 */
export { HindsightError };
