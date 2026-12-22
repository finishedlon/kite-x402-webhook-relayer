import assert from "assert";
import { X402WebhookRelayer } from "../src/core/engine";
import { X402PaymentHandler } from "../src/x402/client";
import { X402PaymentRequirement } from "../src/types";

/**
 * End-to-end smoke tests for the x402 webhook relayer.
 *
 * Covers three flows:
 * 1. Creating a pending operation through `X402WebhookRelayer.processOperation`.
 * 2. Generating and verifying an x402 payment receipt via `X402PaymentHandler`.
 * 3. Processing an operation with a valid receipt and asserting the resulting
 *    status and aggregate stats (`totalRecords`, `verifiedCount`).
 */
function runTests() {
  console.log("Running test suite for kite-x402-webhook-relayer...");

  const config = {
    agentId: "test-agent-001",
    accountAddress: "0x1111111111111111111111111111111111111111",
    rpcEndpoint: "https://rpc-testnet.gokite.ai",
    settlementThreshold: 1000000n,
    timeoutMs: 5000,
  };

  const engine = new X402WebhookRelayer(config, "mock-private-key-12345");
  engine.initialize();

  // Test 1: Operation processing
  // An unverified operation should start in PENDING with a generated `op_` id.
  const op = engine.processOperation({ action: "test_inference", query: "kite-protocol" });
  assert.strictEqual(op.status, "PENDING");
  assert.ok(op.id.startsWith("op_"));

  // Test 2: x402 receipt generation & verification
  // The receipt must be bound to the configured payer address and pass verification.
  const handler = new X402PaymentHandler("test-key", config.accountAddress);
  const requirement: X402PaymentRequirement = {
    scheme: "x402",
    network: "kite-testnet",
    chainId: 2368,
    payee: "0x2222222222222222222222222222222222222222",
    amount: 500000n,
    tokenAddress: "0x0000000000000000000000000000000000000000",
    nonce: "nonce-9988",
    expiry: Date.now() + 60000,
  };

  const receipt = handler.generateReceipt(requirement);
  assert.strictEqual(receipt.payer, config.accountAddress);
  assert.ok(handler.verifyReceipt(receipt, requirement));

  // Test 3: Verified operation processing
  // Supplying a valid receipt should transition the operation to VERIFIED and
  // increment the verified count while keeping the total record count in sync.
  const verifiedOp = engine.processOperation({ action: "paid_execution" }, receipt);
  assert.strictEqual(verifiedOp.status, "VERIFIED");

  const stats = engine.getStats();
  assert.strictEqual(stats.totalRecords, 2);
  assert.strictEqual(stats.verifiedCount, 1);

  console.log("✅ All kite-x402-webhook-relayer test assertions passed successfully!");
}

runTests();
