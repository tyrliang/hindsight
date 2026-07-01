import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

async function resolveMyUserId(headers: Record<string, string>): Promise<string | null> {
  const response = await fetch(`${DATAPLANE_URL}/v1/auth/me`, { method: "GET", headers });
  if (!response.ok) return null;
  const data = (await response.json()) as { id: string };
  return data.id;
}

export async function DELETE(request: Request, { params }: { params: Promise<{ keyId: string }> }) {
  try {
    const { keyId } = await params;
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
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/api-keys/${encodeURIComponent(keyId)}`,
      { method: "DELETE", headers }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error revoking my api key:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to revoke API key",
          errorKey: "api.errors.apiKeys.revoke",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error revoking my api key:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to revoke API key",
        errorKey: "api.errors.apiKeys.revoke",
      }),
      { status: 500 }
    );
  }
}
