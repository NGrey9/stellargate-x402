import {
  canonicalJson,
  formatStroops,
  parseStroopsExact,
  parseXlmToStroops,
  sha256Hex,
} from './stroops.ts';
import { isValidContractId, isValidStellarPublicKey } from './strkey.ts';
import type { AuthorizationReceipt, StellarNetworkId, X402Challenge } from './types.ts';

/**
 * HTTP 402 Payment Required (`x402`) v2 & legacy `X-PAYMENT` parser, validator,
 * and header encoder for Stellar / Soroban autonomous agent payments.
 *
 * Supports:
 * - x402 v2 `PAYMENT-REQUIRED` header (Base64 / Base64URL JSON or raw JSON)
 * - Legacy `X-PAYMENT` / `X-PAYMENT-REQUIRED` challenge payloads
 * - x402 v2 `PAYMENT-SIGNATURE` & `PAYMENT-RESPONSE` receipt headers
 * - Exact BigInt stroop parsing (`1 XLM = 10_000_000n stroops`, 0 floats!)
 */

export interface RawX402Quote {
  version?: string | number;
  scheme?: string;
  network?: string;
  asset?: string;
  payTo?: string;
  recipient?: string;
  maxAmountRequired?: string | bigint | number;
  amountStroops?: string | bigint | number;
  amountXlm?: string;
  resource?: string;
  resourceUrl?: string;
  description?: string;
  maxTimeoutSeconds?: number;
  validUntilLedger?: number;
  idempotencyKey?: string;
  nonce?: string;
  accepts?: RawX402Quote[];
}

const VALID_NETWORKS = new Set<StellarNetworkId>(['stellar:testnet', 'stellar:pubnet']);

function normalizeNetwork(raw?: string): StellarNetworkId {
  const val = (raw ?? 'stellar:testnet').trim().toLowerCase();
  if (val === 'stellar:testnet' || val === 'testnet' || val === 'stellar-testnet') {
    return 'stellar:testnet';
  }
  if (val === 'stellar:pubnet' || val === 'stellar:mainnet' || val === 'mainnet' || val === 'pubnet') {
    return 'stellar:pubnet';
  }
  if (VALID_NETWORKS.has(val as StellarNetworkId)) {
    return val as StellarNetworkId;
  }
  throw new Error(`INVALID_X402_CHALLENGE: unsupported Stellar network "${raw ?? ''}"`);
}

function decodeHeaderValueToObject(rawHeader: string): RawX402Quote {
  const trimmed = rawHeader.trim();
  if (!trimmed) {
    throw new Error('INVALID_X402_CHALLENGE: empty PAYMENT-REQUIRED header');
  }

  // Direct JSON payload
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed) as RawX402Quote;
  }

  // Base64 or Base64URL encoded JSON (x402 v2 standard)
  const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (normalized.length % 4)) % 4;
  const decoded = Buffer.from(normalized + '='.repeat(pad), 'base64').toString('utf8').trim();
  if (!decoded.startsWith('{')) {
    throw new Error('INVALID_X402_CHALLENGE: header must be JSON or Base64(JSON)');
  }
  return JSON.parse(decoded) as RawX402Quote;
}

/**
 * Parses an HTTP 402 challenge from either HTTP headers (`PAYMENT-REQUIRED`, `X-PAYMENT-REQUIRED`,
 * `X-PAYMENT`) or a structured quote object.
 */
export function parseX402Challenge(
  input: string | RawX402Quote | Record<string, string | string[] | undefined>,
  fallbackResourceUrl = '',
): X402Challenge {
  let raw: RawX402Quote;

  if (typeof input === 'string') {
    raw = decodeHeaderValueToObject(input);
  } else if ('payTo' in input || 'recipient' in input || 'accepts' in input || 'amountStroops' in input || 'maxAmountRequired' in input) {
    raw = input as RawX402Quote;
  } else {
    // Treat as HTTP header bag (case-insensitive lookup)
    const lowerMap = new Map<string, string>();
    for (const [k, v] of Object.entries(input)) {
      const first = Array.isArray(v) ? v[0] : v;
      if (typeof first === 'string' && first.trim().length > 0) {
        lowerMap.set(k.toLowerCase(), first);
      }
    }
    const headerVal =
      lowerMap.get('payment-required') ??
      lowerMap.get('x-payment-required') ??
      lowerMap.get('x-payment');
    if (!headerVal) {
      throw new Error(
        'INVALID_X402_CHALLENGE: missing PAYMENT-REQUIRED or X-PAYMENT header',
      );
    }
    raw = decodeHeaderValueToObject(headerVal);
  }

  // Support x402 v2 `accepts[]` envelope (prefer Stellar network entry)
  let selected: RawX402Quote = raw;
  if (Array.isArray(raw.accepts) && raw.accepts.length > 0) {
    const stellarOption = raw.accepts.find((opt) =>
      (opt.network ?? '').toLowerCase().includes('stellar'),
    );
    selected = stellarOption ?? raw.accepts[0] ?? raw;
  }

  const network = normalizeNetwork(selected.network ?? raw.network);
  const payTo = (selected.payTo ?? selected.recipient ?? '').trim();
  if (!isValidStellarPublicKey(payTo) && !isValidContractId(payTo)) {
    throw new Error(
      `INVALID_X402_CHALLENGE: invalid Stellar StrKey payTo address "${payTo}"`,
    );
  }

  let amountStroops: bigint;
  if (selected.amountStroops !== undefined) {
    amountStroops = parseStroopsExact(selected.amountStroops);
  } else if (selected.maxAmountRequired !== undefined) {
    amountStroops = parseStroopsExact(selected.maxAmountRequired);
  } else if (selected.amountXlm !== undefined) {
    amountStroops = parseXlmToStroops(selected.amountXlm);
  } else {
    throw new Error(
      'INVALID_X402_CHALLENGE: missing amountStroops, maxAmountRequired, or amountXlm',
    );
  }

  if (amountStroops <= 0n) {
    throw new Error('INVALID_X402_CHALLENGE: amount must be strictly positive (> 0 stroops)');
  }

  const asset = (selected.asset ?? 'XLM:native').trim();
  const resourceUrl = (selected.resourceUrl ?? selected.resource ?? fallbackResourceUrl).trim();
  const description = (selected.description ?? 'x402 protected API resource').trim();
  const maxTimeoutSeconds =
    typeof selected.maxTimeoutSeconds === 'number' &&
    Number.isInteger(selected.maxTimeoutSeconds) &&
    selected.maxTimeoutSeconds > 0 &&
    selected.maxTimeoutSeconds <= 3600
      ? selected.maxTimeoutSeconds
      : 60;

  const validUntilLedger =
    typeof selected.validUntilLedger === 'number' &&
    Number.isInteger(selected.validUntilLedger) &&
    selected.validUntilLedger > 0
      ? selected.validUntilLedger
      : undefined;

  const scheme = selected.scheme === 'soroban-auth' ? 'soroban-auth' : 'exact';
  const version: '2' | '1' = String(raw.version ?? selected.version ?? '2') === '1' ? '1' : '2';

  const canonicalFields = {
    asset,
    amountStroops: amountStroops.toString(),
    network,
    payTo,
    resourceUrl,
    scheme,
    validUntilLedger: validUntilLedger ?? null,
    version,
  };
  const challengeHash = sha256Hex(`X402_CHALLENGE_V2:${canonicalJson(canonicalFields)}`);
  const idempotencyKey =
    (selected.idempotencyKey ?? selected.nonce ?? '').trim() ||
    `x402:${challengeHash.slice(0, 32)}`;

  const assetCode = asset.includes(':') ? (asset.split(':')[0] ?? 'XLM') : 'XLM';

  return {
    version,
    scheme,
    network,
    asset,
    payTo,
    amountStroops,
    amountFormatted: formatStroops(amountStroops, assetCode),
    resourceUrl,
    description,
    maxTimeoutSeconds,
    ...(validUntilLedger !== undefined ? { validUntilLedger } : {}),
    idempotencyKey,
    challengeHash,
  };
}

/**
 * Encodes an x402 v2 `PAYMENT-REQUIRED` header (Base64URL JSON).
 */
export function encodePaymentRequiredHeader(challenge: {
  network: StellarNetworkId;
  payTo: string;
  amountStroops: bigint;
  asset?: string;
  resourceUrl: string;
  description?: string;
  maxTimeoutSeconds?: number;
  validUntilLedger?: number;
  idempotencyKey?: string;
}): string {
  const payload = {
    x402Version: 2,
    version: '2',
    accepts: [
      {
        scheme: 'soroban-auth',
        network: challenge.network,
        asset: challenge.asset ?? 'XLM:native',
        payTo: challenge.payTo,
        maxAmountRequired: challenge.amountStroops.toString(),
        resource: challenge.resourceUrl,
        description: challenge.description ?? 'StellarGate protected x402 resource',
        maxTimeoutSeconds: challenge.maxTimeoutSeconds ?? 60,
        ...(challenge.validUntilLedger !== undefined
          ? { validUntilLedger: challenge.validUntilLedger }
          : {}),
        ...(challenge.idempotencyKey ? { idempotencyKey: challenge.idempotencyKey } : {}),
      },
    ],
  };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

/**
 * Encodes an x402 v2 `PAYMENT-SIGNATURE` (and legacy `X-PAYMENT`) authorization header.
 * Never embeds any secret key or private material.
 */
export function encodePaymentSignatureHeader(receipt: AuthorizationReceipt): string {
  const payload = {
    x402Version: 2,
    scheme: 'soroban-auth',
    network: receipt.network,
    payload: {
      agent: receipt.agent,
      recipient: receipt.recipient,
      amountStroops: receipt.amountStroops.toString(),
      nonce: receipt.nonce.toString(),
      ledger: receipt.ledger,
      challengeHash: receipt.challengeHash,
      receiptHash: receipt.receiptHash,
      idempotencyKey: receipt.idempotencyKey,
      ...(receipt.contractId ? { contractId: receipt.contractId } : {}),
      ...(receipt.txHash ? { txHash: receipt.txHash } : {}),
    },
  };
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
}

/**
 * Parses a `PAYMENT-SIGNATURE` or `PAYMENT-RESPONSE` Base64URL header back into a plain object.
 */
export function decodePaymentHeader(headerValue: string): Record<string, unknown> {
  const trimmed = headerValue.trim();
  if (trimmed.startsWith('{')) {
    return JSON.parse(trimmed) as Record<string, unknown>;
  }
  const normalized = trimmed.replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (normalized.length % 4)) % 4;
  return JSON.parse(
    Buffer.from(normalized + '='.repeat(pad), 'base64').toString('utf8'),
  ) as Record<string, unknown>;
}
