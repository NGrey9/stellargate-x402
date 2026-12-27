import crypto from 'node:crypto';

/**
 * Exact Stellar stroop arithmetic using native BigInt.
 * 1 XLM = 10,000,000 stroops (7 fractional digits).
 * Zero IEEE-754 floating-point math anywhere in payment calculations.
 */
export const STROOPS_PER_XLM = 10_000_000n;
export const I128_MAX = (1n << 127n) - 1n;
export const U64_MAX = (1n << 64n) - 1n;
export const U32_MAX = 0xffff_ffff;

/** Exact domain tag shared with Soroban Rust (`contracts/policy_guard/src/lib.rs`) and Browser JS (`docs/app.js`). */
export const RECEIPT_DOMAIN_TAG = 'STELLARGATE_X402V1';

const DECIMAL_RE = /^(\d+)(?:\.(\d+))?$/;
const INTEGER_RE = /^\d+$/;

/**
 * Parses a positive decimal XLM/USDC string (up to 7 decimal places) into exact stroops BigInt.
 * Rejects floating-point numbers, negative values, scientific notation, and excess precision.
 */
export function parseXlmToStroops(input: string): bigint {
  const trimmed = input.trim();
  const match = DECIMAL_RE.exec(trimmed);
  if (!match) {
    throw new RangeError(`Invalid decimal Stellar amount: "${input}"`);
  }
  const wholePart = match[1] ?? '0';
  const fracPart = match[2] ?? '';
  if (fracPart.length > 7) {
    throw new RangeError(
      `Precision exceeds 7 Stellar stroop decimals (${fracPart.length} digits): "${input}"`,
    );
  }
  const paddedFrac = fracPart.padEnd(7, '0');
  const stroops = BigInt(wholePart) * STROOPS_PER_XLM + BigInt(paddedFrac);
  if (stroops > I128_MAX) {
    throw new RangeError('Amount exceeds Soroban i128::MAX');
  }
  return stroops;
}

/**
 * Parses an exact stroop integer (from BigInt, safe integer, or digit string) without float loss.
 */
export function parseStroopsExact(input: bigint | number | string): bigint {
  if (typeof input === 'bigint') {
    if (input < 0n || input > I128_MAX) {
      throw new RangeError(`Stroops out of Soroban positive i128 range: ${input.toString()}`);
    }
    return input;
  }
  if (typeof input === 'number') {
    if (!Number.isSafeInteger(input) || input < 0) {
      throw new RangeError(
        `Numeric stroops must be a non-negative safe integer (no floats): ${String(input)}`,
      );
    }
    return BigInt(input);
  }
  const trimmed = input.trim();
  if (!INTEGER_RE.test(trimmed)) {
    throw new RangeError(`Stroops string must be base-10 non-negative integer digits: "${input}"`);
  }
  const val = BigInt(trimmed);
  if (val > I128_MAX) {
    throw new RangeError('Stroops exceeds Soroban i128::MAX');
  }
  return val;
}

/**
 * Formats exact stroops BigInt to fixed 7-decimal Stellar display string (e.g., "0.5000000 XLM").
 */
export function formatStroops(stroops: bigint, assetCode = 'XLM'): string {
  const neg = stroops < 0n;
  const abs = neg ? -stroops : stroops;
  const whole = abs / STROOPS_PER_XLM;
  const frac = (abs % STROOPS_PER_XLM).toString().padStart(7, '0');
  const sign = neg ? '-' : '';
  return `${sign}${whole.toString()}.${frac} ${assetCode}`;
}

/**
 * Checked Soroban i128 addition (returns null on overflow instead of wrapping).
 */
export function checkedAddI128(a: bigint, b: bigint): bigint | null {
  const sum = a + b;
  if (sum > I128_MAX || sum < -(I128_MAX + 1n)) {
    return null;
  }
  return sum;
}

/**
 * Checked Soroban i128 subtraction.
 */
export function checkedSubI128(a: bigint, b: bigint): bigint | null {
  const diff = a - b;
  if (diff > I128_MAX || diff < -(I128_MAX + 1n)) {
    return null;
  }
  return diff;
}

/**
 * Encodes an unsigned/signed 128-bit integer to 16-byte big-endian buffer matching Rust `i128::to_be_bytes()`.
 */
export function i128ToBeBytes(value: bigint): Buffer {
  if (value < -(1n << 127n) || value > I128_MAX) {
    throw new RangeError('Value out of i128 range');
  }
  const unsigned = value < 0n ? (1n << 128n) + value : value;
  const hex = unsigned.toString(16).padStart(32, '0');
  return Buffer.from(hex, 'hex');
}

/**
 * Computes the EXACT 78-byte canonical SHA-256 receipt hash matching Soroban Rust:
 *   SHA-256("STELLARGATE_X402V1" || nonce_u64_be || amount_i128_be || ledger_u32_be || challenge_hash_32)
 */
export function computeCanonicalReceiptHash(
  nonce: bigint,
  amountStroops: bigint,
  ledger: number,
  challengeHashHex: string,
): string {
  if (nonce < 0n || nonce > U64_MAX) {
    throw new RangeError('nonce out of u64 range');
  }
  if (!Number.isInteger(ledger) || ledger < 0 || ledger > U32_MAX) {
    throw new RangeError('ledger out of u32 range');
  }
  const cleanHex = challengeHashHex.startsWith('0x')
    ? challengeHashHex.slice(2)
    : challengeHashHex;
  if (!/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    throw new RangeError('challengeHashHex must be a 32-byte hex string');
  }

  const preimage = Buffer.alloc(78);
  preimage.write(RECEIPT_DOMAIN_TAG, 0, 18, 'ascii');
  preimage.writeBigUInt64BE(nonce, 18);
  i128ToBeBytes(amountStroops).copy(preimage, 26);
  preimage.writeUInt32BE(ledger, 42);
  Buffer.from(cleanHex, 'hex').copy(preimage, 46);

  return crypto.createHash('sha256').update(preimage).digest('hex');
}

/**
 * Deterministic key-sorted JSON serialization with BigInt string normalization.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'bigint') {
    return JSON.stringify(value.toString());
  }
  if (typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const val = obj[key];
    if (val === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalJson(val)}`);
  }
  return `{${pairs.join(',')}}`;
}

export function sha256Hex(input: string | Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(input).digest('hex');
}
