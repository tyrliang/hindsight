import { NextResponse } from "next/server";
import { localizeApiErrorPayload } from "@/lib/i18n/api-errors";
import { DATAPLANE_URL, getDataplaneHeaders } from "@/lib/hindsight-client";

export async function GET(request: Request) {
  try {
    const response = await fetch(`${DATAPLANE_URL}/v1/users`, {
      method: "GET",
      headers: await getDataplaneHeaders(),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error listing users:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to list users",
          errorKey: "api.errors.users.list",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 200 });
  } catch (error) {
    console.error("Error listing users:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to list users",
        errorKey: "api.errors.users.list",
      }),
      { status: 500 }
    );
  }
}

export async function POST(request: Request) {
  try {
    const body = await request.json();

    const response = await fetch(`${DATAPLANE_URL}/v1/users`, {
      method: "POST",
      headers: await getDataplaneHeaders({ "Content-Type": "application/json" }),
      body: JSON.stringify(body),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error("API error creating user:", errorText);
      return NextResponse.json(
        localizeApiErrorPayload(request, {
          error: "Failed to create user",
          errorKey: "api.errors.users.create",
        }),
        { status: response.status }
      );
    }

    const data = await response.json();
    return NextResponse.json(data, { status: 201 });
  } catch (error) {
    console.error("Error creating user:", error);
    return NextResponse.json(
      localizeApiErrorPayload(request, {
        error: "Failed to create user",
        errorKey: "api.errors.users.create",
      }),
      { status: 500 }
    );
  }
}
