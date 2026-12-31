import {
  checkedAddI128,
  checkedSubI128,
  computeCanonicalReceiptHash,
  formatStroops,
} from './stroops.ts';
import { isValidContractId, isValidStellarPublicKey } from './strkey.ts';
import { StellarGateLedgerStore } from './ledger-store.ts';
import { validateEndpointUrl, type SsrfGuardOptions } from './ssrf-guard.ts';
import {
  DEFAULT_HORIZON_TESTNET,
  DEFAULT_SOROBAN_TESTNET_RPC,
  NATIVE_XLM_TESTNET_SAC,
} from './soroban-client.ts';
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
 * to the Soroban Rust Protocol 30 SAC Vault contract (`contracts/policy_guard/src/lib.rs`), plus:
 * - Segregated SEP-41 vault balance accounting (`#15 InsufficientVaultBalance`)
 * - On-chain parity exactly-once settled challenge lock (`#16 ChallengeAlreadySettled`)
 * - On-chain parity burst velocity guard (`#17 BurstRateLimitExceeded`)
 * - Anti-infinite-loop circuit breaker (consecutive denials & velocity cap)
 * - SQLite WAL replay/idempotency ledger & SHA-256 tamper-evident audit chain
 */

export const MAX_ALLOWED_RECIPIENTS = 32;
export { DEFAULT_SOROBAN_TESTNET_RPC, DEFAULT_HORIZON_TESTNET, NATIVE_XLM_TESTNET_SAC };

export interface PolicyEngineOptions {
  store: StellarGateLedgerStore;
  network?: StellarNetworkId;
  contractId?: string;
  sorobanRpcUrl?: string;
  horizonUrl?: string;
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
  readonly horizonUrl: string;
  readonly ssrfOptions: SsrfGuardOptions;

  constructor(options: PolicyEngineOptions) {
    this.store = options.store;
    this.network = options.network ?? 'stellar:testnet';
    this.contractId = options.contractId;
    this.sorobanRpcUrl = options.sorobanRpcUrl ?? DEFAULT_SOROBAN_TESTNET_RPC;
    this.horizonUrl = options.horizonUrl ?? DEFAULT_HORIZON_TESTNET;
    this.ssrfOptions = options.ssrfOptions ?? {};
  }

  /**
   * Initializes or updates an agent policy session (mirrors Rust `init_policy`).
   * Enforces immutable vault `token` on owner re-config (Guardrail 3).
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
    const token = input.token ?? NATIVE_XLM_TESTNET_SAC;
    if (!isValidContractId(token) && !isValidStellarPublicKey(token)) {
      throw new Error(`INVALID_POLICY_CONFIG: invalid vault token address "${token}"`);
    }
    const burstWindowSecs = input.burstWindowSecs ?? 60;
    const maxBurstTxs = input.maxBurstTxs ?? 25;

    if (
      input.perTxCapStroops <= 0n ||
      input.windowCapStroops <= 0n ||
      input.windowCapStroops < input.perTxCapStroops ||
      !Number.isInteger(input.windowLedgers) ||
      input.windowLedgers <= 0 ||
      !Number.isInteger(input.expiresAtLedger) ||
      input.expiresAtLedger <= input.currentLedger ||
      !Number.isInteger(burstWindowSecs) ||
      burstWindowSecs <= 0 ||
      !Number.isInteger(maxBurstTxs) ||
      maxBurstTxs <= 0 ||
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
    if (existing && existing.token !== token) {
      throw new Error('INVALID_POLICY_CONFIG: immutable vault token cannot be changed on re-init');
    }

    const initialBalance =
      existing !== null
        ? existing.vaultBalanceStroops
        : input.initialVaultBalanceStroops !== undefined
          ? input.initialVaultBalanceStroops
          : input.windowCapStroops * 10n;

    if (initialBalance < 0n) {
      throw new Error('INVALID_POLICY_CONFIG: negative vault balance');
    }

    const state: PolicySessionState = {
      owner: input.owner,
      agent: input.agent,
      token,
      vaultBalanceStroops: initialBalance,
      perTxCapStroops: input.perTxCapStroops,
      windowCapStroops: input.windowCapStroops,
      windowLedgers: input.windowLedgers,
      windowStartLedger: input.currentLedger,
      windowSpentStroops: 0n,
      totalSpentStroops: existing ? existing.totalSpentStroops : 0n,
      expiresAtLedger: input.expiresAtLedger,
      expectedNonce: existing ? existing.expectedNonce : 0n,
      txCount: existing ? existing.txCount : 0n,
      burstWindowSecs,
      maxBurstTxs,
      burstWindowStartTs: input.currentTimestampSecs ?? Math.floor(Date.now() / 1000),
      burstTxCount: 0,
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
   * Mirrors Rust `deposit(owner, agent, amount_stroops)`.
   */
  deposit(
    owner: string,
    agent: string,
    amountStroops: bigint,
    currentLedger: number,
    txHash?: string,
  ): PolicySessionState {
    if (amountStroops <= 0n) throw new Error('INVALID_AMOUNT');
    const session = this.store.getSession(agent);
    if (!session) throw new Error('SESSION_NOT_FOUND');
    if (session.owner !== owner) throw new Error('UNAUTHORIZED_OWNER');

    const newBalance = checkedAddI128(session.vaultBalanceStroops, amountStroops);
    if (newBalance === null) throw new Error('ARITHMETIC_OVERFLOW');
    session.vaultBalanceStroops = newBalance;
    this.store.saveSession(session);
    this.store.appendAuditEntry({
      idempotencyKey: `deposit:${agent}:${currentLedger}:${Date.now()}`,
      agent,
      recipient: session.token,
      amountStroops,
      nonce: session.expectedNonce,
      ledger: currentLedger,
      decision: 'DEPOSIT',
      reasonCode: 'VAULT_DEPOSITED',
      challengeHash: '0'.repeat(64),
      receiptHash: '0'.repeat(64),
      txHash,
    });
    return session;
  }

  /**
   * Mirrors Rust `withdraw_owner(owner, agent, amount_stroops)`.
   * Intentionally permitted even when revoked or paused so owner can always recover 100% of funds.
   */
  withdrawOwner(
    owner: string,
    agent: string,
    amountStroops: bigint,
    currentLedger: number,
    txHash?: string,
  ): PolicySessionState {
    if (amountStroops <= 0n) throw new Error('INVALID_AMOUNT');
    const session = this.store.getSession(agent);
    if (!session) throw new Error('SESSION_NOT_FOUND');
    if (session.owner !== owner) throw new Error('UNAUTHORIZED_OWNER');
    if (amountStroops > session.vaultBalanceStroops) {
      throw new Error('INSUFFICIENT_VAULT_BALANCE');
    }

    const newBalance = checkedSubI128(session.vaultBalanceStroops, amountStroops);
    if (newBalance === null) throw new Error('ARITHMETIC_OVERFLOW');
    session.vaultBalanceStroops = newBalance;
    this.store.saveSession(session);
    this.store.appendAuditEntry({
      idempotencyKey: `withdraw:${agent}:${currentLedger}:${Date.now()}`,
      agent,
      recipient: owner,
      amountStroops,
      nonce: session.expectedNonce,
      ledger: currentLedger,
      decision: 'WITHDRAW',
      reasonCode: 'VAULT_OWNER_WITHDRAWN',
      challengeHash: '0'.repeat(64),
      receiptHash: '0'.repeat(64),
      txHash,
    });
    return session;
  }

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

  previewCheck(req: CheckPaymentRequest): PolicyDecision {
    const session = this.store.getSession(req.agent);
    if (!session) {
      return this.makeDeny(
        'SESSION_NOT_FOUND',
        `No delegated policy session found for agent ${req.agent}`,
      );
    }
    const clone: PolicySessionState = {
      ...session,
      allowedRecipients: [...session.allowedRecipients],
    };
    return this.evaluateOnSession(clone, req, false);
  }

  authorizePayment(req: CheckPaymentRequest, txHash?: string): PolicyDecision {
    const nowMs = req.nowMs ?? Date.now();
    const idemKey =
      req.idempotencyKey ?? `pay:${req.agent}:${req.nonce.toString()}:${req.challengeHash.slice(0, 16)}`;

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

    const decision = this.evaluateOnSession(
      session,
      { ...req, idempotencyKey: idemKey, nowMs },
      true,
      txHash,
    );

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

    this.store.saveSession(session);
    this.store.recordIdempotencyKey(
      idemKey,
      req.agent,
      req.challengeHash,
      decision.receipt.receiptHash,
    );
    this.store.recordSettledChallenge({
      agent: req.agent,
      challengeHash: req.challengeHash,
      receiptHash: decision.receipt.receiptHash,
      settledLedger: req.currentLedger,
      txHash,
    });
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

    // Exactly-once anti-double-pay challenge lock (#16)
    if (this.store.hasSettledChallenge(session.agent, req.challengeHash)) {
      return this.makeDeny(
        'CHALLENGE_ALREADY_SETTLED',
        `Challenge ${req.challengeHash.slice(0, 16)}... was already settled on-chain`,
      );
    }

    // On-chain parity burst velocity guard (#17)
    const nowTs = Math.floor((req.nowMs ?? Date.now()) / 1000);
    let burstStart = session.burstWindowStartTs;
    let burstCount = session.burstTxCount;
    if (nowTs >= burstStart + session.burstWindowSecs) {
      burstStart = nowTs;
      burstCount = 0;
    }
    if (burstCount >= session.maxBurstTxs) {
      return this.makeDeny(
        'BURST_RATE_LIMIT_EXCEEDED',
        `Burst velocity cap reached (${burstCount}/${session.maxBurstTxs} txs in ${session.burstWindowSecs}s)`,
      );
    }

    // Vault custody solvency check (#15)
    if (req.amountStroops > session.vaultBalanceStroops) {
      return this.makeDeny(
        'INSUFFICIENT_VAULT_BALANCE',
        `Requested ${formatStroops(req.amountStroops, req.assetCode)} exceeds custodied vault balance ${formatStroops(session.vaultBalanceStroops, req.assetCode)}`,
      );
    }

    const vaultAfter = checkedSubI128(session.vaultBalanceStroops, req.amountStroops);
    const remaining = checkedSubI128(session.windowCapStroops, newWindowSpent);
    const newTotal = checkedAddI128(session.totalSpentStroops, req.amountStroops);
    if (vaultAfter === null || remaining === null || newTotal === null) {
      return this.makeDeny('ARITHMETIC_OVERFLOW', 'Vault or total spend i128 overflow');
    }

    const receiptHash = computeCanonicalReceiptHash(
      req.nonce,
      req.amountStroops,
      req.currentLedger,
      req.challengeHash,
    );

    if (mutate) {
      session.vaultBalanceStroops = vaultAfter;
      session.windowStartLedger = windowStart;
      session.windowSpentStroops = newWindowSpent;
      session.totalSpentStroops = newTotal;
      session.expectedNonce = session.expectedNonce + 1n;
      session.txCount = session.txCount + 1n;
      session.burstWindowStartTs = burstStart;
      session.burstTxCount = burstCount + 1;
      session.lastReceiptHash = receiptHash;
    }

    const assetCode = req.assetCode ?? 'XLM';
    const receipt: AuthorizationReceipt = {
      agent: session.agent,
      recipient: req.recipient,
      token: session.token,
      amountStroops: req.amountStroops,
      amountFormatted: formatStroops(req.amountStroops, assetCode),
      nonce: req.nonce,
      ledger: req.currentLedger,
      remainingWindowStroops: remaining,
      remainingWindowFormatted: formatStroops(remaining, assetCode),
      vaultBalanceAfterStroops: vaultAfter,
      vaultBalanceAfterFormatted: formatStroops(vaultAfter, assetCode),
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
      message: `Authorized ${receipt.amountFormatted} to ${receipt.recipient} (vault remaining: ${receipt.vaultBalanceAfterFormatted})`,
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
