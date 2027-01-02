/**
 * Core Type Definitions for kite-x402-webhook-relayer
 * Compatible with KiteAI x402 Protocol Specifications (eip155:2368)
 */

export interface X402PaymentRequirement {
  scheme: "x402";
  network: "kite-testnet" | "kite-mainnet";
  chainId: number; // 2368 for Kite Testnet
  payee: string;
  amount: bigint;
  tokenAddress: string;
  nonce: string;
  expiry: number;
}

export interface X402Receipt {
  receiptId: string;
  payer: string;
  payee: string;
  amount: bigint;
  signature: string;
  timestamp: number;
  blockNumber?: number;
}

export interface AgentConfig {
  agentId: string;
  accountAddress: string;
  rpcEndpoint: string;
  settlementThreshold: bigint;
  timeoutMs: number;
}

export interface ExecutionRecord {
  id: string;
  status: "PENDING" | "VERIFIED" | "FAILED";
  timestamp: number;
  payloadDigest: string;
  receipt?: X402Receipt;
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

const KITE_TESTNET_CHAIN_ID = 2368;
const ADDRESS_PATTERN = /^0x[a-fA-F0-9]{40}$/;
const HEX_PATTERN = /^0x[a-fA-F0-9]+$/;

function isNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function isPositiveFiniteNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value) && value > 0;
}

function isAddress(value: unknown): value is string {
  return isNonEmptyString(value) && ADDRESS_PATTERN.test(value);
}

function isValidBlockNumber(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0
  );
}

function isValidSignature(value: unknown): value is string {
  return isNonEmptyString(value) && HEX_PATTERN.test(value);
}

export function validateX402Requirement(
  requirement: unknown,
): ValidationResult {
  const errors: string[] = [];

  if (typeof requirement !== "object" || requirement === null) {
    return { valid: false, errors: ["requirement must be an object"] };
  }

  const req = requirement as Partial<X402PaymentRequirement>;

  if (req.scheme !== "x402") {
    errors.push("scheme must be \"x402\"");
  }

  if (req.network !== "kite-testnet" && req.network !== "kite-mainnet") {
    errors.push("network must be \"kite-testnet\" or \"kite-mainnet\"");
  }

  if (typeof req.chainId !== "number" || !Number.isInteger(req.chainId)) {
    errors.push("chainId must be an integer");
  } else if (
    req.network === "kite-testnet" &&
    req.chainId !== KITE_TESTNET_CHAIN_ID
  ) {
    errors.push("chainId must be 2368 for kite-testnet");
  }

  if (!isAddress(req.payee)) {
    errors.push("payee must be a valid 0x-prefixed address");
  }

  if (typeof req.amount !== "bigint" || req.amount <= 0n) {
    errors.push("amount must be a positive bigint");
  }

  if (!isAddress(req.tokenAddress)) {
    errors.push("tokenAddress must be a valid 0x-prefixed address");
  }

  if (!isNonEmptyString(req.nonce)) {
    errors.push("nonce must be a non-empty string");
  }

  if (!isPositiveFiniteNumber(req.expiry)) {
    errors.push("expiry must be a positive finite number");
  }

  return { valid: errors.length === 0, errors };
}

export function isValidX402Requirement(
  requirement: unknown,
): requirement is X402PaymentRequirement {
  return validateX402Requirement(requirement).valid;
}

export function isValidX402Receipt(receipt: unknown): receipt is X402Receipt {
  if (typeof receipt !== "object" || receipt === null) {
    return false;
  }

  const r = receipt as Partial<X402Receipt>;

  return (
    isNonEmptyString(r.receiptId) &&
    isAddress(r.payer) &&
    isAddress(r.payee) &&
    typeof r.amount === "bigint" &&
    r.amount > 0n &&
    isValidSignature(r.signature) &&
    isPositiveFiniteNumber(r.timestamp) &&
    (r.blockNumber === undefined || isValidBlockNumber(r.blockNumber))
  );
}

export function isValidAgentConfig(config: unknown): config is AgentConfig {
  if (typeof config !== "object" || config === null) {
    return false;
  }

  const c = config as Partial<AgentConfig>;

  return (
    isNonEmptyString(c.agentId) &&
    isAddress(c.accountAddress) &&
    isNonEmptyString(c.rpcEndpoint) &&
    typeof c.settlementThreshold === "bigint" &&
    c.settlementThreshold >= 0n &&
    isPositiveFiniteNumber(c.timeoutMs)
  );
}

export function isValidExecutionRecord(
  record: unknown,
): record is ExecutionRecord {
  if (typeof record !== "object" || record === null) {
    return false;
  }

  const r = record as Partial<ExecutionRecord>;
  const validStatus =
    r.status === "PENDING" ||
    r.status === "VERIFIED" ||
    r.status === "FAILED";

  return (
    isNonEmptyString(r.id) &&
    validStatus &&
    isPositiveFiniteNumber(r.timestamp) &&
    isNonEmptyString(r.payloadDigest) &&
    (r.receipt === undefined || isValidX402Receipt(r.receipt))
  );
}
