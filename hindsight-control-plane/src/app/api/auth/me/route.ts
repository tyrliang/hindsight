import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

export async function GET(request: Request) {
  try {
    const response = await fetch(`${DATAPLANE_URL}/v1/auth/me`, {
      method: "GET",
      headers: await getDataplaneHeaders(),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error getting current user:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to get current user",
          errorKey: "api.errors.auth.me",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error getting current user:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to get current user",
        errorKey: "api.errors.auth.me",
      }),
      { status: 500 }
    );
  }
}
