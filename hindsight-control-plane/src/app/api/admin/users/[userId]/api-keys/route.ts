import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

export async function GET(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  try {
    const { userId } = await params;

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/api-keys`,
      {
        method: "GET",
        headers: await getDataplaneHeaders(),
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error listing user api keys:", errorText);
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
    console.error("Error listing user api keys:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to list API keys",
        errorKey: "api.errors.apiKeys.list",
      }),
      { status: 500 }
    );
  }
}

export async function POST(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  try {
    const { userId } = await params;
    const body = await request.json();

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/api-keys`,
      {
        method: "POST",
        headers: await getDataplaneHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error creating user api key:", errorText);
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
    console.error("Error creating user api key:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to create API key",
        errorKey: "api.errors.apiKeys.create",
      }),
      { status: 500 }
    );
  }
}
