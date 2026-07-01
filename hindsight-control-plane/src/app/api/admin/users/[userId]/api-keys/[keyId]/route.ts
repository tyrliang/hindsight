import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

export async function DELETE(
  request: Request,
  { params }: { params: Promise<{ userId: string; keyId: string }> }
) {
  try {
    const { userId, keyId } = await params;

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/api-keys/${encodeURIComponent(keyId)}`,
      {
        method: "DELETE",
        headers: await getDataplaneHeaders(),
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error revoking user api key:", errorText);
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
    console.error("Error revoking user api key:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to revoke API key",
        errorKey: "api.errors.apiKeys.revoke",
      }),
      { status: 500 }
    );
  }
}
