import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

export async function GET(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  try {
    const { userId } = await params;

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/permissions`,
      {
        method: "GET",
        headers: await getDataplaneHeaders(),
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error getting user permissions:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to get user permissions",
          errorKey: "api.errors.users.permissionsGet",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error getting user permissions:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to get user permissions",
        errorKey: "api.errors.users.permissionsGet",
      }),
      { status: 500 }
    );
  }
}

export async function PUT(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  try {
    const { userId } = await params;
    const body = await request.json();

    const response = await fetch(
      `${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}/permissions`,
      {
        method: "PUT",
        headers: await getDataplaneHeaders({ "Content-Type": "application/json" }),
        body: JSON.stringify(body),
      }
    );

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error setting user permissions:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to set user permissions",
          errorKey: "api.errors.users.permissionsSet",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error setting user permissions:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to set user permissions",
        errorKey: "api.errors.users.permissionsSet",
      }),
      { status: 500 }
    );
  }
}
