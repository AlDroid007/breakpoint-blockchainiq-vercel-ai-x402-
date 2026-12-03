import "dotenv/config";
import { generateText } from "ai";
import { createOpenAI } from "@ai-sdk/openai";
import { createBlockchainIQClient } from "./x402Client.js";
import { createBlockchainIQTools } from "./tools.js";

async function main() {
  const client = createBlockchainIQClient();
  const tools = createBlockchainIQTools(client);

  console.log("=== BreakPoint QA Labs — Vercel AI SDK × Blockchain IQ x402 Demo ===");
  console.log("Session config:", client.getSessionStats());

  // 1. Free partner-tag check
  const partner = await client.verifyPartnerTag();
  console.log("\n[1/2] Partner check:", JSON.stringify(partner.data));

  // 2. Live paid x402 call (works standalone OR inside a Vercel AI SDK generateText agent)
  const openaiKey = (process.env.OPENAI_API_KEY || "").trim();
  if (openaiKey) {
    console.log("\n[2/2] Running Vercel AI SDK generateText() with live x402 tools...");
    const openai = createOpenAI({ apiKey: openaiKey });
    const modelName = process.env.OPENAI_MODEL || "gpt-4o-mini";

    const result = await generateText({
      model: openai(modelName),
      tools,
      maxSteps: 4,
      prompt:
        "Fetch the latest Blockchain IQ crypto market brief using getMarketBrief and summarize BTC/ETH risk flags in 3 concise bullet points.",
    });

    console.log("\n--- Vercel AI SDK Agent Output ---");
    console.log(result.text);
    console.log("\n--- Session Telemetry ---");
    console.log(client.getSessionStats());
    return;
  }

  console.log("\n[2/2] OPENAI_API_KEY not set — executing paid Vercel AI SDK tool `getMarketBrief` directly...");
  const brief = await tools.getMarketBrief.execute!({}, { toolCallId: "demo-brief-1", messages: [] });
  console.log("\n--- Live Paid x402 Response (/api/x402/v1/brief) ---");
  console.log(JSON.stringify(brief, null, 2));
  console.log("\n--- Session Telemetry ---");
  console.log(client.getSessionStats());
}

main().catch((err) => {
  console.error("Demo failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
