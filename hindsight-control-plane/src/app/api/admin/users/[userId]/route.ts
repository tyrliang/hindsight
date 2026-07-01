import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

export async function PATCH(request: Request, { params }: { params: Promise<{ userId: string }> }) {
  try {
    const { userId } = await params;
    const body = await request.json();

    const response = await fetch(`${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}`, {
      method: "PATCH",
      headers: await getDataplaneHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error updating user:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to update user",
          errorKey: "api.errors.users.update",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error updating user:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to update user",
        errorKey: "api.errors.users.update",
      }),
      { status: 500 }
    );
  }
}

export async function DELETE(
  request: Request,
  { params }: { params: Promise<{ userId: string }> }
) {
  try {
    const { userId } = await params;

    const response = await fetch(`${DATAPLANE_URL}/v1/users/${encodeURIComponent(userId)}`, {
      method: "DELETE",
      headers: await getDataplaneHeaders(),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error deleting user:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to delete user",
          errorKey: "api.errors.users.delete",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error deleting user:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to delete user",
        errorKey: "api.errors.users.delete",
      }),
      { status: 500 }
    );
  }
}
