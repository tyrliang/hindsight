import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

/**
 * Resolve the calling user's own id via /v1/auth/me. Self-service API-key
 * management (this route + [keyId]/route.ts) doesn't know its own user id
 * from the session cookie alone — only the dataplane can resolve that.
 */
async function resolveMyUserId(headers: Record<string, string>): Promise<string | null> {
  const response = await fetch(`${DATAPLANE_URL}/v1/auth/me`, { method: "GET", headers });
  if (!response.ok) return null;
  const data = (await response.json()) as { id: string };
  return data.id;
}

export async function GET(request: Request) {
  try {
    const headers = await getDataplaneHeaders();
    const userId = await resolveMyUserId(headers);
    if (!userId) {
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Unauthorized",
          errorKey: "api.errors.auth.unauthorized",
        }),
        { status: 401 }
      );
    }

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/api-keys`,
      {
        method: "GET",
        headers,
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error listing my api keys:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to list API keys",
          errorKey: "api.errors.apiKeys.list",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error listing my api keys:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to list API keys",
        errorKey: "api.errors.apiKeys.list",
      }),
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  try {
    const headers = await getDataplaneHeaders({ "Content-Type": "application/json" });
    const userId = await resolveMyUserId(headers);
    if (!userId) {
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Unauthorized",
          errorKey: "api.errors.auth.unauthorized",
        }),
        { status: 401 }
      );
    }

    const body = await request.json();

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/api-keys`,
      {
        method: "POST",
        headers,
        body: JSON.stringify(body),
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error creating my api key:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to create API key",
          errorKey: "api.errors.apiKeys.create",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error creating my api key:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to create API key",
        errorKey: "api.errors.apiKeys.create",
      }),
      { status: 500 }
    );
  }
}
