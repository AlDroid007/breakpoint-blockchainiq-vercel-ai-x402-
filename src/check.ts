import "dotenv/config";
import { createBlockchainIQClient } from "./x402Client.js";

async function main() {
  const client = createBlockchainIQClient();
  console.log("=== BreakPoint QA Labs × Blockchain IQ x402 (Free Pre-Flight Check) ===");
  console.log("Partner tag:", client.partnerTag);
  console.log("Catalogue URL:", client.baseUrl);

  const partnerRes = await client.verifyPartnerTag();
  console.log("\n1) Partner Tag Check (free):");
  console.log(JSON.stringify(partnerRes, null, 2));

  const catalogRes = await client.getCatalog();
  console.log("\n2) Live x402 Catalogue Check (free):");
  console.log("HTTP Status:", catalogRes.telemetry.status, "| Latency:", `${catalogRes.telemetry.latencyMs}ms`);
  console.log("Security Headers:", catalogRes.telemetry.securityHeaders);
}

main().catch((err) => {
  console.error("Pre-flight check failed:", err);
  process.exit(1);
});
