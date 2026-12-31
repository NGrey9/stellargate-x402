/**
 * Canonical types shared across StellarGate x402 Policy Proxy, SQLite WAL Ledger,
 * Soroban RPC pre-flight & verification client, and Native stdio MCP Server.
 */

export const POLICY_ERROR_CODES = {
  INVALID_POLICY_CONFIG: 1,
  UNAUTHORIZED_OWNER: 2,
  SESSION_NOT_FOUND: 3,
  SESSION_REVOKED: 4,
  SESSION_PAUSED: 5,
  SESSION_EXPIRED: 6,
  INVALID_AMOUNT: 7,
  INVALID_NONCE: 8,
  RECIPIENT_NOT_ALLOWED: 9,
  EXCEEDS_PER_TX_CAP: 10,
  EXCEEDS_WINDOW_CAP: 11,
  ARITHMETIC_OVERFLOW: 12,
  OWNER_CANNOT_BE_AGENT: 13,
  ALLOWLIST_TOO_LARGE: 14,
  INSUFFICIENT_VAULT_BALANCE: 15,
  CHALLENGE_ALREADY_SETTLED: 16,
  BURST_RATE_LIMIT_EXCEEDED: 17,
  // Off-chain proxy-only enforcement codes (100+ range)
  CIRCUIT_BREAKER_OPEN: 101,
  REPLAY_IDEMPOTENCY_KEY: 102,
  SSRF_BLOCKED: 103,
  INVALID_X402_CHALLENGE: 104,
  NETWORK_MISMATCH: 105,
} as const;

export type PolicyErrorName = keyof typeof POLICY_ERROR_CODES;
export type PolicyErrorCode = (typeof POLICY_ERROR_CODES)[PolicyErrorName];

export type StellarNetworkId = 'stellar:testnet' | 'stellar:pubnet';

export interface PolicySessionState {
  owner: string;
  agent: string;
  token: string;
  vaultBalanceStroops: bigint;
  perTxCapStroops: bigint;
  windowCapStroops: bigint;
  windowLedgers: number;
  windowStartLedger: number;
  windowSpentStroops: bigint;
  totalSpentStroops: bigint;
  expiresAtLedger: number;
  expectedNonce: bigint;
  txCount: bigint;
  burstWindowSecs: number;
  maxBurstTxs: number;
  burstWindowStartTs: number;
  burstTxCount: number;
  paused: boolean;
  revoked: boolean;
  allowedRecipients: string[];
  lastReceiptHash: string;
}

export interface PolicyInitInput {
  owner: string;
  agent: string;
  token?: string;
  initialVaultBalanceStroops?: bigint;
  perTxCapStroops: bigint;
  windowCapStroops: bigint;
  windowLedgers: number;
  currentLedger: number;
  expiresAtLedger: number;
  allowedRecipients: string[];
  burstWindowSecs?: number;
  maxBurstTxs?: number;
  currentTimestampSecs?: number;
}

export interface X402Challenge {
  version: '2' | '1';
  scheme: 'exact' | 'soroban-auth';
  network: StellarNetworkId;
  asset: string;
  payTo: string;
  amountStroops: bigint;
  amountFormatted: string;
  resourceUrl: string;
  description: string;
  maxTimeoutSeconds: number;
  validUntilLedger?: number;
  idempotencyKey: string;
  challengeHash: string;
}

export interface AuthorizationReceipt {
  agent: string;
  recipient: string;
  token: string;
  amountStroops: bigint;
  amountFormatted: string;
  nonce: bigint;
  ledger: number;
  remainingWindowStroops: bigint;
  remainingWindowFormatted: string;
  vaultBalanceAfterStroops: bigint;
  vaultBalanceAfterFormatted: string;
  challengeHash: string;
  receiptHash: string;
  idempotencyKey: string;
  network: StellarNetworkId;
  contractId?: string;
  txHash?: string;
}

export interface PolicyDecision {
  allowed: boolean;
  reasonCode: 'AUTHORIZED' | PolicyErrorName;
  sorobanErrorCode: number;
  message: string;
  receipt?: AuthorizationReceipt;
  circuitBreakerTripped?: boolean;
  auditChainHash?: string;
}

export interface CircuitBreakerConfig {
  maxConsecutiveDenials: number;
  maxRequestsPerWindow: number;
  rateWindowMs: number;
  cooldownMs: number;
}

export interface CircuitBreakerStatus {
  open: boolean;
  reason: string | null;
  consecutiveDenials: number;
  recentRequestCount: number;
  openedAtMs: number | null;
}

export interface AuditChainEntry {
  seq: number;
  idempotencyKey: string;
  agent: string;
  recipient: string;
  amountStroops: string;
  nonce: string;
  ledger: number;
  decision: 'ALLOW' | 'DENY' | 'REVOKE' | 'PAUSE' | 'DEPOSIT' | 'WITHDRAW';
  reasonCode: string;
  challengeHash: string;
  receiptHash: string;
  txHash: string;
  prevChainHash: string;
  chainHash: string;
  createdAt: string;
}

export interface AuditChainVerification {
  valid: boolean;
  entryCount: number;
  headHash: string;
  brokenAtSeq?: number;
  error?: string;
}
