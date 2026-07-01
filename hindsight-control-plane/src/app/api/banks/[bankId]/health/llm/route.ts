import { NextRequest } from "next/server";
import { sdk, getDataplaneClient } from "@/lib/hindsight-client";
import { respondWithSdk } from "@/lib/sdk-response";

export async function POST(
  request: NextRequest,
  { params }: { params: Promise<{ bankId: string }> }
) {
  const { bankId } = await params;
  const response = await sdk.testBankLlm({
    client: await getDataplaneClient(),
    path: { bank_id: bankId },
  });
  return respondWithSdk(response, "Failed to test bank LLM connectivity", { request });
}
