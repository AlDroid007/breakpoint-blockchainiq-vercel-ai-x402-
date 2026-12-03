import "dotenv/config";
import { generateText } from "ai";
import { createOpenAI } from "@ai-sdk/openai";
import { createBlockchainIQClient } from "./x402Client.js";
import { createBlockchainIQTools } from "./tools.js";

async function main() {
  const client = createBlockchainIQClient();
  const tools = createBlockchainIQTools(client);

  console.log("=== BreakPoint QA Labs — Vercel AI SDK × Blockchain IQ x402 v2.0 Demo ===");
  console.log("Session config:", client.getSessionStats());

  // 1. Free partner-tag check + free dry-run quote (costs $0.00)
  const partner = await client.verifyPartnerTag();
  console.log("\n[1/3] Partner check (free):", JSON.stringify(partner.data));

  const quote = await client.quote("/brief");
  console.log("\n[2/3] Dry-run quote for /brief (free):", JSON.stringify({
    estimatedPriceUsd: quote.estimatedPriceUsd,
    network: quote.network,
    wouldPassFirewall: quote.wouldPassFirewall,
    firewallReason: quote.firewallReason,
  }));

  // 2. Live paid x402 call (works standalone OR inside a Vercel AI SDK generateText agent)
  const openaiKey = (process.env.OPENAI_API_KEY || "").trim();
  if (openaiKey) {
    console.log("\n[3/3] Running Vercel AI SDK generateText() with live x402 Financial Firewall tools...");
    const openai = createOpenAI({ apiKey: openaiKey });
    const modelName = process.env.OPENAI_MODEL || "gpt-4o-mini";

    const result = await generateText({
      model: openai(modelName),
      tools,
      maxSteps: 5,
      prompt:
        "First run quoteX402Endpoint for '/brief' to verify cost and firewall approval. Then fetch the latest Blockchain IQ crypto market brief using getMarketBrief and summarize BTC/ETH risk flags in 3 concise bullet points. Finally call getSpendAuditReport to report exact USDC spent.",
    });

    console.log("\n--- Vercel AI SDK Agent Output ---");
    console.log(result.text);
    console.log("\n--- SHA-256 Audit Report ---");
    console.log(JSON.stringify(client.getAuditReport(), null, 2));
    return;
  }

  console.log("\n[3/3] OPENAI_API_KEY not set — executing paid Vercel AI SDK tool `getMarketBrief` directly...");
  const brief = await tools.getMarketBrief.execute!({}, { toolCallId: "demo-brief-1", messages: [] });
  console.log("\n--- Live Paid x402 Response (/api/x402/v1/brief) ---");
  console.log(JSON.stringify(brief, null, 2));
  console.log("\n--- SHA-256 Audit Report ---");
  console.log(JSON.stringify(client.getAuditReport(), null, 2));
}

main().catch((err) => {
  console.error("Demo failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
