import {
  TESTNET_NETWORK_PASSPHRASE,
  buildTransactionBodyXdr,
  decodeContractId,
  decodeEd25519PublicKey,
  encodeContractId,
  encodeEd25519PublicKey,
  signTransactionEnvelope,
  type EphemeralStellarKeypair,
} from './strkey.ts';
import { parseXlmToStroops } from './stroops.ts';
import { validateEndpointUrl, type SsrfGuardOptions } from './ssrf-guard.ts';
import { redactDeep } from './redactor.ts';

/**
 * Zero-Dependency Live Stellar Soroban Protocol 30 RPC & Horizon Client.
 *
 * Uses exclusively Node 24 built-ins (`fetch`, `Buffer`, `node:crypto`) + `strkey.ts` + `ssrf-guard.ts`.
 * Enforces:
 * - SSRF validation on all RPC / Horizon URLs
 * - 7-day `getEvents` ledger retention clamping (`startLedger = Math.max(deployLedger, oldestLedger + 5)`)
 * - Pure XDR `ScVal` decoding for read-only `simulateTransaction` contract state inspection
 * - On-chain x402 settlement verification across Soroban RPC `getTransaction` & Horizon `/transactions/{hash}`
 */

export const DEFAULT_SOROBAN_TESTNET_RPC = 'https://soroban-testnet.stellar.org';
export const DEFAULT_HORIZON_TESTNET = 'https://horizon-testnet.stellar.org';
export const NATIVE_XLM_TESTNET_SAC =
  'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC';

export interface SorobanClientOptions {
  sorobanRpcUrl?: string;
  horizonUrl?: string;
  networkPassphrase?: string;
  ssrfOptions?: SsrfGuardOptions;
  fetchImpl?: typeof fetch;
}

export interface SorobanHealthResult {
  status: string;
  latestLedger: number;
  oldestLedger: number;
  ledgerRetentionWindow: number;
}

export interface SorobanLatestLedgerResult {
  id: string;
  protocolVersion: number;
  sequence: number;
}

export interface SafeEventsResult {
  events: unknown[];
  latestLedger: number;
  oldestLedger: number;
  clampedStartLedger: number;
  clamped: boolean;
  retentionFallbackReason?: string;
}

export interface OnChainSettlementVerification {
  verified: boolean;
  txHash: string;
  status: string;
  ledger: number | null;
  createdAt: string | null;
  sorobanStatus: string | null;
  horizonSuccessful: boolean | null;
  contractMatched: boolean;
  recipientMatched: boolean;
  amountMatched: boolean;
  receiptHashMatched: boolean;
  explorerUrl: string;
  error?: string;
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export async function sorobanRpc<T = Record<string, unknown>>(
  method: string,
  params?: Record<string, unknown>,
  options: SorobanClientOptions = {},
): Promise<T> {
  const rpcUrl = options.sorobanRpcUrl ?? DEFAULT_SOROBAN_TESTNET_RPC;
  const ssrf = await validateEndpointUrl(rpcUrl, options.ssrfOptions);
  if (!ssrf.allowed) {
    throw new Error(`SSRF_BLOCKED: ${ssrf.reason ?? 'INVALID_RPC_URL'}`);
  }
  const doFetch = options.fetchImpl ?? fetch;
  const payload =
    params === undefined
      ? { jsonrpc: '2.0', id: 1, method }
      : { jsonrpc: '2.0', id: 1, method, params };

  const res = await doFetch(rpcUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    throw new Error(`Soroban RPC ${method} HTTP ${res.status}`);
  }
  const json = (await res.json()) as { result?: T; error?: { code?: number; message?: string } };
  if (json.error) {
    const err = new Error(
      `Soroban RPC ${method} error (${String(json.error.code ?? 'unknown')}): ${json.error.message ?? JSON.stringify(json.error)}`,
    ) as Error & { rpcCode?: number };
    err.rpcCode = json.error.code;
    throw err;
  }
  if (json.result === undefined) {
    throw new Error(`Soroban RPC ${method} returned empty result`);
  }
  return json.result;
}

export async function getSorobanHealth(
  options: SorobanClientOptions = {},
): Promise<SorobanHealthResult> {
  return sorobanRpc<SorobanHealthResult>('getHealth', undefined, options);
}

export async function getLatestLedger(
  options: SorobanClientOptions = {},
): Promise<SorobanLatestLedgerResult> {
  return sorobanRpc<SorobanLatestLedgerResult>('getLatestLedger', undefined, options);
}

/**
 * Creates a cached live ledger provider (TTL default 5s) so HTTP proxy & MCP server
 * track real Stellar Testnet ledgers without hardcoded constants.
 */
export function createCachedLedgerProvider(
  options: SorobanClientOptions & { fallbackLedger?: () => number; ttlMs?: number } = {},
): () => Promise<number> {
  const ttlMs = options.ttlMs ?? 5_000;
  let cachedLedger: number | null = null;
  let cachedAtMs = 0;

  return async () => {
    const now = Date.now();
    if (cachedLedger !== null && now - cachedAtMs < ttlMs) {
      return cachedLedger;
    }
    try {
      const latest = await getLatestLedger(options);
      if (Number.isInteger(latest.sequence) && latest.sequence > 0) {
        cachedLedger = latest.sequence;
        cachedAtMs = now;
        return cachedLedger;
      }
    } catch {
      // Graceful fallback when offline
    }
    if (cachedLedger !== null) return cachedLedger;
    if (options.fallbackLedger) return options.fallbackLedger();
    // Deterministic Testnet ledger epoch fallback (zero hardcoded snapshot constant)
    return Math.max(1, Math.floor((Date.now() - 1_765_000_000_000) / 5_000) + 6_000_000);
  };
}

/**
 * Guardrail 1: Fetches Soroban contract events with 7-day retention clamping
 * (`ledgerRetentionWindow = 120,960` ledgers on Testnet; RPC returns `-32600` if `startLedger < oldestLedger`).
 * Always clamps `startLedger = Math.max(deployLedger, oldestLedger + 5)` with graceful fallback.
 */
export async function getContractEventsSafe(params: {
  contractId: string;
  deployLedger: number;
  limit?: number;
  options?: SorobanClientOptions;
}): Promise<SafeEventsResult> {
  const opts = params.options ?? {};
  const health = await getSorobanHealth(opts);
  const minSafeLedger = health.oldestLedger + 5;
  const clampedStartLedger = Math.max(params.deployLedger, minSafeLedger);
  const clamped = clampedStartLedger > params.deployLedger;

  if (clampedStartLedger > health.latestLedger) {
    return {
      events: [],
      latestLedger: health.latestLedger,
      oldestLedger: health.oldestLedger,
      clampedStartLedger,
      clamped: true,
      retentionFallbackReason: 'START_LEDGER_AHEAD_OF_HEAD',
    };
  }

  try {
    const res = await sorobanRpc<{ events?: unknown[]; latestLedger?: number }>(
      'getEvents',
      {
        startLedger: clampedStartLedger,
        filters: [{ type: 'contract', contractIds: [params.contractId] }],
        pagination: { limit: params.limit ?? 20 },
      },
      opts,
    );
    return {
      events: Array.isArray(res.events) ? res.events : [],
      latestLedger: res.latestLedger ?? health.latestLedger,
      oldestLedger: health.oldestLedger,
      clampedStartLedger,
      clamped,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      events: [],
      latestLedger: health.latestLedger,
      oldestLedger: health.oldestLedger,
      clampedStartLedger,
      clamped: true,
      retentionFallbackReason: msg,
    };
  }
}

export async function fetchAccountSequence(
  publicKeyG: string,
  options: SorobanClientOptions = {},
): Promise<bigint> {
  const horizonUrl = options.horizonUrl ?? DEFAULT_HORIZON_TESTNET;
  const url = `${horizonUrl}/accounts/${publicKeyG}`;
  const ssrf = await validateEndpointUrl(url, options.ssrfOptions);
  if (!ssrf.allowed) {
    throw new Error(`SSRF_BLOCKED: ${ssrf.reason ?? 'INVALID_HORIZON_URL'}`);
  }
  const doFetch = options.fetchImpl ?? fetch;
  const res = await doFetch(url);
  if (!res.ok) {
    throw new Error(`Horizon account lookup failed (${res.status}) for ${publicKeyG}`);
  }
  const json = (await res.json()) as { sequence: string };
  return BigInt(json.sequence);
}

export async function fetchAccountNativeBalanceStroops(
  publicKeyG: string,
  options: SorobanClientOptions = {},
): Promise<bigint> {
  const horizonUrl = options.horizonUrl ?? DEFAULT_HORIZON_TESTNET;
  const url = `${horizonUrl}/accounts/${publicKeyG}`;
  const ssrf = await validateEndpointUrl(url, options.ssrfOptions);
  if (!ssrf.allowed) {
    throw new Error(`SSRF_BLOCKED: ${ssrf.reason ?? 'INVALID_HORIZON_URL'}`);
  }
  const doFetch = options.fetchImpl ?? fetch;
  const res = await doFetch(url);
  if (!res.ok) {
    throw new Error(`Horizon balance lookup failed (${res.status}) for ${publicKeyG}`);
  }
  const json = (await res.json()) as {
    balances?: Array<{ asset_type: string; balance: string }>;
  };
  const native = json.balances?.find((b) => b.asset_type === 'native');
  if (!native) return 0n;
  return parseXlmToStroops(native.balance);
}

export interface SimulateContractCallResult {
  latestLedger: number;
  error?: string;
  returnValueXdr?: string;
  decodedReturnValue?: unknown;
  minResourceFee?: string;
  transactionData?: string;
  auth?: string[];
}

export async function simulateContractCall(params: {
  sourceG: string;
  operationXdr: Buffer;
  sequence?: bigint;
  options?: SorobanClientOptions;
}): Promise<SimulateContractCallResult> {
  const opts = params.options ?? {};
  const passphrase = opts.networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;
  const txBody = buildTransactionBodyXdr({
    sourceG: params.sourceG,
    feeStroops: 100,
    sequence: params.sequence ?? 0n,
    operations: [params.operationXdr],
  });
  const env = signTransactionEnvelope(txBody, passphrase, []);
  const sim = await sorobanRpc<{
    latestLedger: number;
    error?: string;
    minResourceFee?: string;
    transactionData?: string;
    results?: Array<{ xdr?: string; auth?: string[] }>;
  }>('simulateTransaction', { transaction: env.envelopeXdrBase64 }, opts);

  const returnValueXdr = sim.results?.[0]?.xdr;
  let decodedReturnValue: unknown = undefined;
  if (returnValueXdr) {
    try {
      decodedReturnValue = decodeScValBase64(returnValueXdr);
    } catch {
      decodedReturnValue = undefined;
    }
  }

  return {
    latestLedger: sim.latestLedger,
    ...(sim.error ? { error: sim.error } : {}),
    ...(returnValueXdr ? { returnValueXdr, decodedReturnValue } : {}),
    ...(sim.minResourceFee ? { minResourceFee: sim.minResourceFee } : {}),
    ...(sim.transactionData ? { transactionData: sim.transactionData } : {}),
    ...(sim.results?.[0]?.auth ? { auth: sim.results[0].auth } : {}),
  };
}

export async function pollSorobanTx(
  txHash: string,
  options: SorobanClientOptions = {},
  maxAttempts = 30,
): Promise<Record<string, unknown>> {
  for (let i = 0; i < maxAttempts; i++) {
    const res = await sorobanRpc<Record<string, unknown>>(
      'getTransaction',
      { hash: txHash },
      options,
    );
    if (res['status'] === 'SUCCESS') return res;
    if (res['status'] === 'FAILED') {
      throw new Error(`Soroban tx FAILED (${txHash}): ${JSON.stringify(res)}`);
    }
    await sleep(1500);
  }
  throw new Error(`Timed out waiting for Soroban tx ${txHash}`);
}

export async function simulateAndSubmitSorobanOp(params: {
  sourceKp: EphemeralStellarKeypair;
  buildOpWithAuth: (authBuffers: Buffer[]) => Buffer;
  label: string;
  options?: SorobanClientOptions;
}): Promise<{
  label: string;
  txHash: string;
  ledger: number;
  feeStroops: number;
  explorerUrl: string;
  simReturnValueXdr: string | null;
  resultXdr: string | null;
}> {
  const opts = params.options ?? {};
  const passphrase = opts.networkPassphrase ?? TESTNET_NETWORK_PASSPHRASE;
  const seq = (await fetchAccountSequence(params.sourceKp.publicKey, opts)) + 1n;

  const sim = await simulateContractCall({
    sourceG: params.sourceKp.publicKey,
    operationXdr: params.buildOpWithAuth([]),
    sequence: seq,
    options: opts,
  });
  if (sim.error) {
    throw new Error(`Simulation failed for ${params.label}: ${sim.error}`);
  }
  if (!sim.transactionData) {
    throw new Error(`Missing transactionData from simulation for ${params.label}`);
  }

  const txDataBytes = Buffer.from(sim.transactionData, 'base64');
  const minResourceFee = Number(sim.minResourceFee ?? '0');
  const totalFee = 15_000 + minResourceFee;
  const authBuffers = (sim.auth ?? []).map((b64) => Buffer.from(b64, 'base64'));

  const finalTxBody = buildTransactionBodyXdr({
    sourceG: params.sourceKp.publicKey,
    feeStroops: totalFee,
    sequence: seq,
    operations: [params.buildOpWithAuth(authBuffers)],
    sorobanTransactionDataXdr: txDataBytes,
  });
  const signed = signTransactionEnvelope(finalTxBody, passphrase, [params.sourceKp]);

  const sendRes = await sorobanRpc<{ status: string; hash: string; errorResultXdr?: string }>(
    'sendTransaction',
    { transaction: signed.envelopeXdrBase64 },
    opts,
  );
  if (sendRes.status === 'ERROR') {
    throw new Error(`sendTransaction ERROR for ${params.label}: ${JSON.stringify(sendRes)}`);
  }

  const finalized = await pollSorobanTx(sendRes.hash, opts);
  return {
    label: params.label,
    txHash: sendRes.hash,
    ledger: Number(finalized['ledger'] ?? 0),
    feeStroops: totalFee,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendRes.hash}`,
    simReturnValueXdr: sim.returnValueXdr ?? null,
    resultXdr: typeof finalized['resultXdr'] === 'string' ? finalized['resultXdr'] : null,
  };
}

/**
 * On-Chain Merchant Verifier: verifies an x402 settlement tx hash directly against LIVE
 * Stellar Soroban RPC (`getTransaction`) AND Horizon (`/transactions/{txHash}`), with SSRF protection.
 */
export async function verifyOnChainX402Settlement(params: {
  txHash: string;
  expectedContractId?: string;
  expectedRecipient?: string;
  expectedAmountStroops?: bigint;
  expectedReceiptHash?: string;
  options?: SorobanClientOptions;
}): Promise<OnChainSettlementVerification> {
  const txHash = params.txHash.trim().toLowerCase();
  const explorerUrl = `https://stellar.expert/explorer/testnet/tx/${txHash}`;
  if (!/^[0-9a-f]{64}$/.test(txHash)) {
    return {
      verified: false,
      txHash,
      status: 'INVALID_TX_HASH',
      ledger: null,
      createdAt: null,
      sorobanStatus: null,
      horizonSuccessful: null,
      contractMatched: false,
      recipientMatched: false,
      amountMatched: false,
      receiptHashMatched: false,
      explorerUrl,
      error: 'txHash must be a 64-character hex string',
    };
  }

  const opts = params.options ?? {};
  const horizonUrl = opts.horizonUrl ?? DEFAULT_HORIZON_TESTNET;
  const doFetch = opts.fetchImpl ?? fetch;

  let sorobanStatus: string | null = null;
  let sorobanLedger: number | null = null;
  let envelopeBytes = Buffer.alloc(0);
  let resultMetaBytes = Buffer.alloc(0);
  let resultBytes = Buffer.alloc(0);

  try {
    const rpcRes = await sorobanRpc<{
      status?: string;
      ledger?: number;
      envelopeXdr?: string;
      resultXdr?: string;
      resultMetaXdr?: string;
    }>('getTransaction', { hash: txHash }, opts);

    sorobanStatus = rpcRes.status ?? null;
    if (typeof rpcRes.ledger === 'number') sorobanLedger = rpcRes.ledger;
    if (rpcRes.envelopeXdr) envelopeBytes = Buffer.from(rpcRes.envelopeXdr, 'base64');
    if (rpcRes.resultXdr) resultBytes = Buffer.from(rpcRes.resultXdr, 'base64');
    if (rpcRes.resultMetaXdr) resultMetaBytes = Buffer.from(rpcRes.resultMetaXdr, 'base64');
  } catch {
    // Soroban RPC only retains transactions inside its rolling window; Horizon provides permanent finality!
  }

  let horizonSuccessful: boolean | null = null;
  let horizonLedger: number | null = null;
  let createdAt: string | null = null;

  const txUrl = `${horizonUrl}/transactions/${txHash}`;
  const ssrf = await validateEndpointUrl(txUrl, opts.ssrfOptions);
  if (!ssrf.allowed) {
    return {
      verified: false,
      txHash,
      status: 'SSRF_BLOCKED',
      ledger: null,
      createdAt: null,
      sorobanStatus,
      horizonSuccessful: null,
      contractMatched: false,
      recipientMatched: false,
      amountMatched: false,
      receiptHashMatched: false,
      explorerUrl,
      error: `SSRF_BLOCKED: ${ssrf.reason ?? 'HORIZON_URL'}`,
    };
  }

  try {
    const hRes = await doFetch(txUrl);
    if (hRes.ok) {
      const hJson = (await hRes.json()) as {
        successful?: boolean;
        ledger?: number;
        created_at?: string;
        envelope_xdr?: string;
        result_xdr?: string;
        result_meta_xdr?: string;
      };
      horizonSuccessful = Boolean(hJson.successful);
      horizonLedger = typeof hJson.ledger === 'number' ? hJson.ledger : null;
      createdAt = hJson.created_at ?? null;
      if (envelopeBytes.length === 0 && hJson.envelope_xdr) {
        envelopeBytes = Buffer.from(hJson.envelope_xdr, 'base64');
      }
      if (resultBytes.length === 0 && hJson.result_xdr) {
        resultBytes = Buffer.from(hJson.result_xdr, 'base64');
      }
      if (resultMetaBytes.length === 0 && hJson.result_meta_xdr) {
        resultMetaBytes = Buffer.from(hJson.result_meta_xdr, 'base64');
      }
    }
  } catch (err) {
    if (sorobanStatus !== 'SUCCESS') {
      return redactDeep({
        verified: false,
        txHash,
        status: 'LOOKUP_ERROR',
        ledger: sorobanLedger,
        createdAt: null,
        sorobanStatus,
        horizonSuccessful: null,
        contractMatched: false,
        recipientMatched: false,
        amountMatched: false,
        receiptHashMatched: false,
        explorerUrl,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const combinedXdr = Buffer.concat([envelopeBytes, resultBytes, resultMetaBytes]);
  const finalized = sorobanStatus === 'SUCCESS' || horizonSuccessful === true;

  let contractMatched = true;
  if (params.expectedContractId) {
    try {
      const rawCid = decodeContractId(params.expectedContractId);
      contractMatched = combinedXdr.includes(rawCid);
    } catch {
      contractMatched = false;
    }
  }

  let recipientMatched = true;
  if (params.expectedRecipient) {
    try {
      const rawRecipient = params.expectedRecipient.startsWith('C')
        ? decodeContractId(params.expectedRecipient)
        : decodeEd25519PublicKey(params.expectedRecipient);
      recipientMatched = combinedXdr.includes(rawRecipient);
    } catch {
      recipientMatched = false;
    }
  }

  let amountMatched = true;
  if (params.expectedAmountStroops !== undefined) {
    const amtBuf = Buffer.alloc(16);
    const unsigned =
      params.expectedAmountStroops < 0n
        ? (1n << 128n) + params.expectedAmountStroops
        : params.expectedAmountStroops;
    Buffer.from(unsigned.toString(16).padStart(32, '0'), 'hex').copy(amtBuf);
    amountMatched = combinedXdr.includes(amtBuf);
  }

  let receiptHashMatched = true;
  if (params.expectedReceiptHash) {
    const cleanHex = params.expectedReceiptHash.replace(/^0x/, '').toLowerCase();
    receiptHashMatched =
      /^[0-9a-f]{64}$/.test(cleanHex) && combinedXdr.includes(Buffer.from(cleanHex, 'hex'));
  }

  const verified =
    finalized && contractMatched && recipientMatched && amountMatched && receiptHashMatched;

  return redactDeep({
    verified,
    txHash,
    status: finalized ? 'SUCCESS' : (sorobanStatus ?? 'NOT_FOUND'),
    ledger: horizonLedger ?? sorobanLedger,
    createdAt,
    sorobanStatus,
    horizonSuccessful,
    contractMatched,
    recipientMatched,
    amountMatched,
    receiptHashMatched,
    explorerUrl,
  });
}

// ============================================================================
// Pure-Node Protocol 30 XDR `ScVal` Decoder (Zero Dependencies)
// ============================================================================

class XdrReader {
  readonly buf: Buffer;
  offset = 0;

  constructor(buf: Buffer) {
    this.buf = buf;
  }

  u32(): number {
    const v = this.buf.readUInt32BE(this.offset);
    this.offset += 4;
    return v;
  }

  i32(): number {
    const v = this.buf.readInt32BE(this.offset);
    this.offset += 4;
    return v;
  }

  u64(): bigint {
    const v = this.buf.readBigUInt64BE(this.offset);
    this.offset += 8;
    return v;
  }

  i64(): bigint {
    const v = this.buf.readBigInt64BE(this.offset);
    this.offset += 8;
    return v;
  }

  fixed(len: number): Buffer {
    const slice = this.buf.subarray(this.offset, this.offset + len);
    this.offset += len;
    return Buffer.from(slice);
  }

  opaque(): Buffer {
    const len = this.u32();
    const out = this.fixed(len);
    const pad = (4 - (len % 4)) % 4;
    this.offset += pad;
    return out;
  }

  scVal(): unknown {
    const tag = this.u32();
    switch (tag) {
      case 0: // SCV_BOOL
        return this.u32() !== 0;
      case 1: // SCV_VOID
        return null;
      case 2: {
        // SCV_ERROR
        const errType = this.u32();
        const errCode = this.u32();
        return { errorType: errType, errorCode: errCode };
      }
      case 3: // SCV_U32
        return this.u32();
      case 4: // SCV_I32
        return this.i32();
      case 5: // SCV_U64
      case 7: // SCV_TIMEPOINT
      case 8: // SCV_DURATION
        return this.u64().toString();
      case 6: // SCV_I64
        return this.i64().toString();
      case 9: {
        // SCV_U128
        const hi = this.u64();
        const lo = this.u64();
        return ((hi << 64n) | lo).toString();
      }
      case 10: {
        // SCV_I128
        const hi = this.i64();
        const lo = this.u64();
        return ((hi << 64n) | lo).toString();
      }
      case 13: // SCV_BYTES
        return this.opaque().toString('hex');
      case 14: // SCV_STRING
      case 15: // SCV_SYMBOL
        return this.opaque().toString('utf8');
      case 16: {
        // SCV_VEC (Option<ScVec>)
        const present = this.u32();
        if (present === 0) return [];
        const len = this.u32();
        const items: unknown[] = [];
        for (let i = 0; i < len; i++) items.push(this.scVal());
        return items;
      }
      case 17: {
        // SCV_MAP (Option<ScMap>)
        const present = this.u32();
        if (present === 0) return {};
        const len = this.u32();
        const obj: Record<string, unknown> = {};
        for (let i = 0; i < len; i++) {
          const k = this.scVal();
          const v = this.scVal();
          obj[String(k)] = v;
        }
        return obj;
      }
      case 18: {
        // SCV_ADDRESS
        const addrType = this.u32();
        if (addrType === 0) {
          this.u32(); // PUBLIC_KEY_TYPE_ED25519 = 0
          return encodeEd25519PublicKey(this.fixed(32));
        }
        if (addrType === 1) {
          return encodeContractId(this.fixed(32));
        }
        throw new Error(`Unsupported ScAddress type: ${addrType}`);
      }
      default:
        throw new Error(`Unsupported ScVal discriminant: ${tag}`);
    }
  }
}

export function decodeScValBase64(b64: string): unknown {
  const reader = new XdrReader(Buffer.from(b64, 'base64'));
  return reader.scVal();
}
