import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

function parseChallengeAttribute(part: string): [string, string] {
  const [rawKey = "", rawVal = ""] = part.split("=");
  const key = rawKey.trim();
  const val = rawVal.trim().replace(/^"|"$/g, "");
  return [key, val];
}

function parseNonNegativeIntegerAttribute(name: string, val: string): bigint {
  if (!/^\d+$/.test(val)) {
    throw new Error(`x402: invalid ${name} attribute: ${val}`);
  }
  return BigInt(val);
}

function parsePositiveIntegerAttribute(name: string, val: string): number {
  if (!/^\d+$/.test(val)) {
    throw new Error(`x402: invalid ${name} attribute: ${val}`);
  }
  const parsed = parseInt(val, 10);
  if (!Number.isFinite(parsed) || parsed <= 0) {
    throw new Error(`x402: invalid ${name} attribute: ${val}`);
  }
  return parsed;
}

function hasRequiredAttributes(
  result: Partial<X402PaymentRequirement>,
): result is X402PaymentRequirement {
  return Boolean(
    result.payee &&
      result.amount !== undefined &&
      result.nonce &&
      result.expiry !== undefined,
  );
}

export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse a `WWW-Authenticate` header from an HTTP 402 Payment Required response
   * into a normalized {@link X402PaymentRequirement}.
   *
   * The header is expected to be a comma-separated list of `key=value` pairs,
   * where values may be optionally wrapped in double quotes, for example:
   *
   * ```
   * x402 payee=0xabc..., amount=1000, token=0xdef..., nonce=n-1, expiry=1735689600000
   * ```
   *
   * Recognized attributes:
   * - `payee`  (required) recipient address
   * - `amount` (required) base-unit integer amount, parsed as a `BigInt`
   * - `token`  (optional) token contract address
   * - `nonce`  (required) opaque replay-protection nonce
   * - `expiry` (required) positive integer UNIX timestamp in milliseconds
   *
   * Defaults applied when not present in the header: `scheme: "x402"`,
   * `chainId: 2368`, `network: "kite-testnet"`.
   *
   * @param headerValue Raw `WWW-Authenticate` header value.
   * @returns The parsed payment requirement.
   * @throws {Error} If the header is empty/non-string, an `amount` or `expiry`
   *   attribute is not a valid non-negative integer, or a required attribute
   *   (`payee`, `amount`, `nonce`, `expiry`) is missing.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    if (typeof headerValue !== "string" || headerValue.trim().length === 0) {
      throw new Error("x402: empty or invalid WWW-Authenticate header");
    }

    const parts = headerValue.split(",").map((s) => s.trim());
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const [key, val] = parseChallengeAttribute(part);
      if (key === "payee") result.payee = val;
      if (key === "amount") {
        result.amount = parseNonNegativeIntegerAttribute("amount", val);
      }
      if (key === "token") result.tokenAddress = val;
      if (key === "nonce") result.nonce = val;
      if (key === "expiry") {
        result.expiry = parsePositiveIntegerAttribute("expiry", val);
      }
    }

    if (!hasRequiredAttributes(result)) {
      throw new Error("x402: challenge missing required attributes");
    }

    return result;
  }

  /**
   * Generate a signed cryptographic receipt that satisfies an x402 challenge.
   *
   * A fresh receipt id (`rcpt_<24 hex chars>`) and millisecond timestamp are
   * created, and an HMAC-SHA256 signature is computed over the colon-joined
   * payload:
   *
   * ```
   * <receiptId>:<payer>:<payee>:<amount>:<nonce>:<timestamp>
   * ```
   *
   * using the handler's `privateKey` as the HMAC secret.
   *
   * @param req Requirement produced by {@link parseChallenge}.
   * @returns The signed receipt to send back to the payee.
   * @throws {Error} If `req` is missing `payee`/`nonce`, or if `amount` is
   *   undefined or negative.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    if (!req || !req.payee || !req.nonce) {
      throw new Error("x402: cannot generate receipt for incomplete requirement");
    }
    if (req.amount === undefined || req.amount < 0n) {
      throw new Error("x402: cannot generate receipt with invalid amount");
    }

    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verify receipt authenticity and validity on the payee side.
   *
   * Performs structural and policy checks only: the receipt must be present,
   * its `payee` must match the requirement's `payee` (case-insensitively), the
   * receipt `amount` must be a non-negative `BigInt` that is at least the
   * required `amount`, the requirement `expiry` must be a positive finite
   * timestamp that has not yet passed, and the `signature` must be a non-empty
   * hex string.
   *
   * Note: this method does not recompute the HMAC signature; callers that need
   * full cryptographic verification should additionally re-derive the digest
   * from the receipt fields and compare it against `receipt.signature`.
   *
   * @param receipt Receipt returned by the payer.
   * @param req The original payment requirement.
   * @returns `true` if the receipt passes all checks, otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    if (!receipt || !req) return false;
    if (!receipt.payee || !req.payee) return false;
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (receipt.amount === undefined || req.amount === undefined) return false;
    if (receipt.amount < 0n || req.amount < 0n) retu