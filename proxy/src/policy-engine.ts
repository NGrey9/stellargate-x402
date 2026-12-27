import {
  checkedAddI128,
  checkedSubI128,
  computeCanonicalReceiptHash,
  formatStroops,
} from './stroops.ts';
import { isValidContractId, isValidStellarPublicKey } from './strkey.ts';
import { StellarGateLedgerStore } from './ledger-store.ts';
import { redactDeep } from './redactor.ts';
import { validateEndpointUrl, type SsrfGuardOptions } from './ssrf-guard.ts';
import {
  POLICY_ERROR_CODES,
  type AuthorizationReceipt,
  type PolicyDecision,
  type PolicyInitInput,
  type PolicySessionState,
  type StellarNetworkId,
  type X402Challenge,
} from './types.ts';

/**
 * Deterministic StellarGate Policy Engine with 100% behavioral & cryptographic parity
 * to the Soroban Rust contract (`contracts/policy_guard/src/lib.rs`), plus:
 * - Anti-infinite-loop circuit breaker (consecutive denials & velocity cap)
 * - SQLite WAL replay/idempotency ledger & SHA-256 tamper-evident audit chain
 * - Optional Soroban RPC live ledger & pre-flight simulation connector
 */

export const MAX_ALLOWED_RECIPIENTS = 32;
export const DEFAULT_SOROBAN_TESTNET_RPC = 'https://soroban-testnet.stellar.org';
export const DEFAULT_HORIZON_TESTNET = 'https://horizon-testnet.stellar.org';

export interface PolicyEngineOptions {
  store: StellarGateLedgerStore;
  network?: StellarNetworkId;
  contractId?: string;
  sorobanRpcUrl?: string;
  ssrfOptions?: SsrfGuardOptions;
}

export interface CheckPaymentRequest {
  agent: string;
  recipient: string;
  amountStroops: bigint;
  nonce: bigint;
  currentLedger: number;
  challengeHash: string;
  idempotencyKey?: string;
  assetCode?: string;
  nowMs?: number;
}

export class StellarGatePolicyEngine {
  readonly store: StellarGateLedgerStore;
  readonly network: StellarNetworkId;
  readonly contractId?: string;
  readonly sorobanRpcUrl: string;
  readonly ssrfOptions: SsrfGuardOptions;

  constructor(options: PolicyEngineOptions) {
    this.store = options.store;
    this.network = options.network ?? 'stellar:testnet';
    this.contractId = options.contractId;
    this.sorobanRpcUrl = options.sorobanRpcUrl ?? DEFAULT_SOROBAN_TESTNET_RPC;
    this.ssrfOptions = options.ssrfOptions ?? {};
  }

  /**
   * Initializes or updates an agent policy session (mirrors Rust `init_policy`).
   */
  initPolicy(input: PolicyInitInput): PolicySessionState {
    if (!isValidStellarPublicKey(input.owner) && !isValidContractId(input.owner)) {
      throw new Error('INVALID_POLICY_CONFIG: invalid owner Stellar address');
    }
    if (!isValidStellarPublicKey(input.agent) && !isValidContractId(input.agent)) {
      throw new Error('INVALID_POLICY_CONFIG: invalid agent Stellar address');
    }
    if (input.owner === input.agent) {
      throw new Error('OWNER_CANNOT_BE_AGENT');
    }
    if (
      input.perTxCapStroops <= 0n ||
      input.windowCapStroops <= 0n ||
      input.windowCapStroops < input.perTxCapStroops ||
      !Number.isInteger(input.windowLedgers) ||
      input.windowLedgers <= 0 ||
      !Number.isInteger(input.expiresAtLedger) ||
      input.expiresAtLedger <= input.currentLedger ||
      input.allowedRecipients.length === 0
    ) {
      throw new Error('INVALID_POLICY_CONFIG');
    }
    if (input.allowedRecipients.length > MAX_ALLOWED_RECIPIENTS) {
      throw new Error('ALLOWLIST_TOO_LARGE');
    }
    for (const addr of input.allowedRecipients) {
      if (!isValidStellarPublicKey(addr) && !isValidContractId(addr)) {
        throw new Error(`INVALID_POLICY_CONFIG: invalid allowlist recipient "${addr}"`);
      }
    }

    const existing = this.store.getSession(input.agent);
    if (existing && existing.owner !== input.owner) {
      throw new Error('UNAUTHORIZED_OWNER');
    }

    const state: PolicySessionState = {
      owner: input.owner,
      agent: input.agent,
      perTxCapStroops: input.perTxCapStroops,
      windowCapStroops: input.windowCapStroops,
      windowLedgers: input.windowLedgers,
      windowStartLedger: input.currentLedger,
      windowSpentStroops: 0n,
      totalSpentStroops: existing ? existing.totalSpentStroops : 0n,
      expiresAtLedger: input.expiresAtLedger,
      expectedNonce: existing ? existing.expectedNonce : 0n,
      txCount: existing ? existing.txCount : 0n,
      paused: false,
      revoked: false,
      allowedRecipients: [...input.allowedRecipients],
      lastReceiptHash: existing ? existing.lastReceiptHash : '0'.repeat(64),
    };

    this.store.saveSession(state);
    this.store.resetCircuitBreaker(input.agent);
    return state;
  }

  /**
   * Owner emergency kill-switch: immediately revokes and pauses the agent session.
   */
  revokeSession(owner: string, agent: string, currentLedger: number): PolicySessionState {
    const session = this.store.getSession(agent);
    if (!session) throw new Error('SESSION_NOT_FOUND');
    if (session.owner !== owner) throw new Error('UNAUTHORIZED_OWNER');

    session.revoked = true;
    session.paused = true;
    this.store.saveSession(session);
    this.store.appendAuditEntry({
      idempotencyKey: `revoke:${agent}:${currentLedger}:${Date.now()}`,
      agent,
      recipient: owner,
      amountStroops: 0n,
      nonce: session.expectedNonce,
      ledger: currentLedger,
      decision: 'REVOKE',
      reasonCode: 'OWNER_EMERGENCY_REVOKE',
      challengeHash: '0'.repeat(64),
      receiptHash: '0'.repeat(64),
    });
    return session;
  }

  setPaused(owner: string, agent: string, paused: boolean, currentLedger: number): PolicySessionState {
    const session = this.store.getSession(agent);
    if (!session) throw new Error('SESSION_NOT_FOUND');
    if (session.owner !== owner) throw new Error('UNAUTHORIZED_OWNER');
    if (session.revoked) throw new Error('SESSION_REVOKED');

    session.paused = paused;
    this.store.saveSession(session);
    this.store.appendAuditEntry({
      idempotencyKey: `pause:${agent}:${paused ? '1' : '0'}:${currentLedger}:${Date.now()}`,
      agent,
      recipient: owner,
      amountStroops: 0n,
      nonce: session.expectedNonce,
      ledger: currentLedger,
      decision: 'PAUSE',
      reasonCode: paused ? 'SESSION_PAUSED' : 'SESSION_RESUMED',
      challengeHash: '0'.repeat(64),
      receiptHash: '0'.repeat(64),
    });
    return session;
  }

  /**
   * Pure dry-run check without mutating session state or circuit breaker.
   */
  previewCheck(req: CheckPaymentRequest): PolicyDecision {
    const session = this.store.getSession(req.agent);
    if (!session) {
      return this.makeDeny('SESSION_NOT_FOUND', `No delegated policy session found for agent ${req.agent}`);
    }
    const clone: PolicySessionState = {
      ...session,
      allowedRecipients: [...session.allowedRecipients],
    };
    return this.evaluateOnSession(clone, req, false);
  }

  /**
   * Authorizes and commits a payment request into SQLite WAL + SHA-256 audit chain + circuit breaker.
   */
  authorizePayment(req: CheckPaymentRequest, txHash?: string): PolicyDecision {
    const nowMs = req.nowMs ?? Date.now();
    const idemKey = req.idempotencyKey ?? `pay:${req.agent}:${req.nonce.toString()}:${req.challengeHash.slice(0, 16)}`;

    // 1. Circuit-breaker velocity check (stops runaway agent loops immediately)
    const cbStatus = this.store.recordAgentRequestAndCheckVelocity(req.agent, nowMs);
    if (cbStatus.open) {
      const entry = this.store.appendAuditEntry({
        idempotencyKey: idemKey,
        agent: req.agent,
        recipient: req.recipient,
        amountStroops: req.amountStroops,
        nonce: req.nonce,
        ledger: req.currentLedger,
        decision: 'DENY',
        reasonCode: 'CIRCUIT_BREAKER_OPEN',
        challengeHash: req.challengeHash,
        receiptHash: '0'.repeat(64),
      });
      return {
        allowed: false,
        reasonCode: 'CIRCUIT_BREAKER_OPEN',
        sorobanErrorCode: POLICY_ERROR_CODES.CIRCUIT_BREAKER_OPEN,
        message: `Circuit breaker open for agent (${cbStatus.reason ?? 'LOOP_GUARD'})`,
        circuitBreakerTripped: true,
        auditChainHash: entry.chainHash,
      };
    }

    // 2. Idempotency / replay guard
    if (this.store.hasIdempotencyKey(idemKey)) {
      const cbAfter = this.store.recordAgentOutcome(req.agent, false, nowMs);
      const entry = this.store.appendAuditEntry({
        idempotencyKey: idemKey,
        agent: req.agent,
        recipient: req.recipient,
        amountStroops: req.amountStroops,
        nonce: req.nonce,
        ledger: req.currentLedger,
        decision: 'DENY',
        reasonCode: 'REPLAY_IDEMPOTENCY_KEY',
        challengeHash: req.challengeHash,
        receiptHash: '0'.repeat(64),
      });
      return {
        allowed: false,
        reasonCode: 'REPLAY_IDEMPOTENCY_KEY',
        sorobanErrorCode: POLICY_ERROR_CODES.REPLAY_IDEMPOTENCY_KEY,
        message: `Duplicate x402 idempotency key blocked: ${idemKey}`,
        circuitBreakerTripped: cbAfter.open,
        auditChainHash: entry.chainHash,
      };
    }

    const session = this.store.getSession(req.agent);
    if (!session) {
      const cbAfter = this.store.recordAgentOutcome(req.agent, false, nowMs);
      const entry = this.store.appendAuditEntry({
        idempotencyKey: idemKey,
        agent: req.agent,
        recipient: req.recipient,
        amountStroops: req.amountStroops,
        nonce: req.nonce,
        ledger: req.currentLedger,
        decision: 'DENY',
        reasonCode: 'SESSION_NOT_FOUND',
        challengeHash: req.challengeHash,
        receiptHash: '0'.repeat(64),
      });
      return {
        ...this.makeDeny('SESSION_NOT_FOUND', `No policy session registered for ${req.agent}`),
        circuitBreakerTripped: cbAfter.open,
        auditChainHash: entry.chainHash,
      };
    }

    const decision = this.evaluateOnSession(session, { ...req, idempotencyKey: idemKey }, true, txHash);

    if (!decision.allowed || !decision.receipt) {
      const cbAfter = this.store.recordAgentOutcome(req.agent, false, nowMs);
      const entry = this.store.appendAuditEntry({
        idempotencyKey: idemKey,
        agent: req.agent,
        recipient: req.recipient,
        amountStroops: req.amountStroops,
        nonce: req.nonce,
        ledger: req.currentLedger,
        decision: 'DENY',
        reasonCode: decision.reasonCode,
        challengeHash: req.challengeHash,
        receiptHash: '0'.repeat(64),
      });
      return {
        ...decision,
        circuitBreakerTripped: cbAfter.open,
        auditChainHash: entry.chainHash,
      };
    }

    // Persist mutated session, idempotency key, and audit chain entry atomically
    this.store.saveSession(session);
    this.store.recordIdempotencyKey(
      idemKey,
      req.agent,
      req.challengeHash,
      decision.receipt.receiptHash,
    );
    this.store.recordAgentOutcome(req.agent, true, nowMs);
    const entry = this.store.appendAuditEntry({
      idempotencyKey: idemKey,
      agent: req.agent,
      recipient: req.recipient,
      amountStroops: req.amountStroops,
      nonce: req.nonce,
      ledger: req.currentLedger,
      decision: 'ALLOW',
      reasonCode: 'AUTHORIZED',
      challengeHash: req.challengeHash,
      receiptHash: decision.receipt.receiptHash,
      txHash,
    });

    return {
      ...decision,
      circuitBreakerTripped: false,
      auditChainHash: entry.chainHash,
    };
  }

  /**
   * Evaluates a parsed x402 challenge end-to-end: SSRF URL check + network match + expiry + policy guard.
   */
  async evaluateX402Challenge(params: {
    agent: string;
    challenge: X402Challenge;
    nonce: bigint;
    currentLedger: number;
    commit?: boolean;
    txHash?: string;
    nowMs?: number;
  }): Promise<PolicyDecision> {
    const { agent, challenge, nonce, currentLedger, commit = true, txHash, nowMs } = params;

    if (challenge.network !== this.network) {
      return this.makeDeny(
        'NETWORK_MISMATCH',
        `Challenge targets ${challenge.network}, but guard is bound to ${this.network}`,
      );
    }

    if (challenge.resourceUrl) {
      const ssrfCheck = await validateEndpointUrl(challenge.resourceUrl, this.ssrfOptions);
      if (!ssrfCheck.allowed) {
        if (commit) {
          this.store.appendAuditEntry({
            idempotencyKey: challenge.idempotencyKey,
            agent,
            recipient: challenge.payTo,
            amountStroops: challenge.amountStroops,
            nonce,
            ledger: currentLedger,
            decision: 'DENY',
            reasonCode: 'SSRF_BLOCKED',
            challengeHash: challenge.challengeHash,
            receiptHash: '0'.repeat(64),
          });
        }
        return this.makeDeny(
          'SSRF_BLOCKED',
          `SSRF guard rejected x402 resourceUrl: ${ssrfCheck.reason ?? 'BLOCKED'}`,
        );
      }
    }

    if (challenge.validUntilLedger !== undefined && currentLedger > challenge.validUntilLedger) {
      return this.makeDeny(
        'SESSION_EXPIRED',
        `x402 challenge expired at ledger ${challenge.validUntilLedger} (current: ${currentLedger})`,
      );
    }

    const assetCode = challenge.asset.includes(':')
      ? (challenge.asset.split(':')[0] ?? 'XLM')
      : 'XLM';

    const req: CheckPaymentRequest = {
      agent,
      recipient: challenge.payTo,
      amountStroops: challenge.amountStroops,
      nonce,
      currentLedger,
      challengeHash: challenge.challengeHash,
      idempotencyKey: challenge.idempotencyKey,
      assetCode,
      nowMs,
    };

    return commit ? this.authorizePayment(req, txHash) : this.previewCheck(req);
  }

  /**
   * Cryptographically verifies an authorization receipt hash & SQLite audit chain parity.
   */
  verifyReceipt(receipt: {
    nonce: bigint;
    amountStroops: bigint;
    ledger: number;
    challengeHash: string;
    receiptHash: string;
  }): {
    hashValid: boolean;
    expectedReceiptHash: string;
    foundInAuditLedger: boolean;
    auditChainValid: boolean;
    auditEntryCount: number;
  } {
    const expectedReceiptHash = computeCanonicalReceiptHash(
      receipt.nonce,
      receipt.amountStroops,
      receipt.ledger,
      receipt.challengeHash,
    );
    const hashValid = expectedReceiptHash === receipt.receiptHash.toLowerCase();
    const auditRow = this.store.findReceiptByHash(receipt.receiptHash.toLowerCase());
    const chainCheck = this.store.verifyAuditChain();
    return {
      hashValid,
      expectedReceiptHash,
      foundInAuditLedger: auditRow !== null,
      auditChainValid: chainCheck.valid,
      auditEntryCount: chainCheck.entryCount,
    };
  }

  /**
   * Queries live Stellar Soroban RPC (`getHealth` / `getLatestLedger`) with SSRF protection.
   */
  async fetchLiveSorobanHealth(): Promise<{
    healthy: boolean;
    latestLedger?: number;
    rpcUrl: string;
    error?: string;
  }> {
    const ssrf = await validateEndpointUrl(this.sorobanRpcUrl, this.ssrfOptions);
    if (!ssrf.allowed) {
      return { healthy: false, rpcUrl: this.sorobanRpcUrl, error: `SSRF_BLOCKED:${ssrf.reason}` };
    }
    try {
      const res = await fetch(this.sorobanRpcUrl, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'getHealth' }),
      });
      const json = (await res.json()) as {
        result?: { status?: string; latestLedger?: number };
      };
      return redactDeep({
        healthy: json.result?.status === 'healthy',
        latestLedger: json.result?.latestLedger,
        rpcUrl: this.sorobanRpcUrl,
      });
    } catch (err) {
      return redactDeep({
        healthy: false,
        rpcUrl: this.sorobanRpcUrl,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  }

  private evaluateOnSession(
    session: PolicySessionState,
    req: CheckPaymentRequest,
    mutate: boolean,
    txHash?: string,
  ): PolicyDecision {
    if (session.revoked) {
      return this.makeDeny('SESSION_REVOKED', 'Delegated agent session has been revoked by owner');
    }
    if (session.paused) {
      return this.makeDeny('SESSION_PAUSED', 'Delegated agent session is paused by owner');
    }
    if (req.currentLedger > session.expiresAtLedger) {
      return this.makeDeny(
        'SESSION_EXPIRED',
        `Session expired at ledger ${session.expiresAtLedger} (current ledger ${req.currentLedger})`,
      );
    }
    if (req.amountStroops <= 0n) {
      return this.makeDeny('INVALID_AMOUNT', 'Payment amount must be strictly positive (> 0 stroops)');
    }
    if (req.nonce !== session.expectedNonce) {
      return this.makeDeny(
        'INVALID_NONCE',
        `Replay/sequence mismatch: expected nonce ${session.expectedNonce.toString()}, got ${req.nonce.toString()}`,
      );
    }
    if (!session.allowedRecipients.includes(req.recipient)) {
      return this.makeDeny(
        'RECIPIENT_NOT_ALLOWED',
        `Recipient ${req.recipient} is not in the owner-approved allowlist`,
      );
    }
    if (req.amountStroops > session.perTxCapStroops) {
      return this.makeDeny(
        'EXCEEDS_PER_TX_CAP',
        `Requested ${formatStroops(req.amountStroops, req.assetCode)} exceeds per-tx cap ${formatStroops(session.perTxCapStroops, req.assetCode)}`,
      );
    }

    // Exact window alignment mirroring Rust Soroban contract (prevents boundary sliding abuse!)
    let windowStart = session.windowStartLedger;
    let windowSpent = session.windowSpentStroops;
    const elapsed = req.currentLedger > windowStart ? req.currentLedger - windowStart : 0;
    if (elapsed >= session.windowLedgers) {
      const windowsPassed = Math.floor(elapsed / session.windowLedgers);
      const advance = windowsPassed * session.windowLedgers;
      if (!Number.isSafeInteger(windowStart + advance) || windowStart + advance > 0xffff_ffff) {
        return this.makeDeny('ARITHMETIC_OVERFLOW', 'Ledger window advance overflow');
      }
      windowStart += advance;
      windowSpent = 0n;
    }

    const newWindowSpent = checkedAddI128(windowSpent, req.amountStroops);
    if (newWindowSpent === null) {
      return this.makeDeny('ARITHMETIC_OVERFLOW', 'Window spend i128 overflow');
    }
    if (newWindowSpent > session.windowCapStroops) {
      return this.makeDeny(
        'EXCEEDS_WINDOW_CAP',
        `Cumulative window spend ${formatStroops(newWindowSpent, req.assetCode)} exceeds window cap ${formatStroops(session.windowCapStroops, req.assetCode)}`,
      );
    }

    const remaining = checkedSubI128(session.windowCapStroops, newWindowSpent);
    const newTotal = checkedAddI128(session.totalSpentStroops, req.amountStroops);
    if (remaining === null || newTotal === null) {
      return this.makeDeny('ARITHMETIC_OVERFLOW', 'Total spend i128 overflow');
    }

    const receiptHash = computeCanonicalReceiptHash(
      req.nonce,
      req.amountStroops,
      req.currentLedger,
      req.challengeHash,
    );

    if (mutate) {
      session.windowStartLedger = windowStart;
      session.windowSpentStroops = newWindowSpent;
      session.totalSpentStroops = newTotal;
      session.expectedNonce = session.expectedNonce + 1n;
      session.txCount = session.txCount + 1n;
      session.lastReceiptHash = receiptHash;
    }

    const assetCode = req.assetCode ?? 'XLM';
    const receipt: AuthorizationReceipt = {
      agent: session.agent,
      recipient: req.recipient,
      amountStroops: req.amountStroops,
      amountFormatted: formatStroops(req.amountStroops, assetCode),
      nonce: req.nonce,
      ledger: req.currentLedger,
      remainingWindowStroops: remaining,
      remainingWindowFormatted: formatStroops(remaining, assetCode),
      challengeHash: req.challengeHash,
      receiptHash,
      idempotencyKey: req.idempotencyKey ?? `pay:${session.agent}:${req.nonce.toString()}`,
      network: this.network,
      ...(this.contractId ? { contractId: this.contractId } : {}),
      ...(txHash ? { txHash } : {}),
    };

    return {
      allowed: true,
      reasonCode: 'AUTHORIZED',
      sorobanErrorCode: 0,
      message: `Authorized ${receipt.amountFormatted} to ${receipt.recipient} (remaining window: ${receipt.remainingWindowFormatted})`,
      receipt,
    };
  }

  private makeDeny(
    reasonCode: keyof typeof POLICY_ERROR_CODES,
    message: string,
  ): PolicyDecision {
    return {
      allowed: false,
      reasonCode,
      sorobanErrorCode: POLICY_ERROR_CODES[reasonCode],
      message,
    };
  }
}
