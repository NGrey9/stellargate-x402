import { DatabaseSync } from 'node:sqlite';
import { canonicalJson, sha256Hex } from './stroops.ts';
import { redactDeep, redactText } from './redactor.ts';
import { NATIVE_XLM_TESTNET_SAC } from './soroban-client.ts';
import type {
  AuditChainEntry,
  AuditChainVerification,
  CircuitBreakerConfig,
  CircuitBreakerStatus,
  PolicySessionState,
} from './types.ts';

/**
 * Tamper-Evident SQLite WAL Ledger, Replay/Idempotency Guard, On-Chain Challenge Lock,
 * Verified Tx Replay Protection, and Anti-Loop Circuit Breaker.
 * Uses Node 24's built-in `node:sqlite` (`DatabaseSync`) with zero external dependencies.
 */

export const GENESIS_CHAIN_HASH = '0'.repeat(64);

export const DEFAULT_CIRCUIT_BREAKER: CircuitBreakerConfig = {
  maxConsecutiveDenials: 3,
  maxRequestsPerWindow: 25,
  rateWindowMs: 60_000,
  cooldownMs: 300_000,
};

interface SessionRow {
  agent: string;
  owner: string;
  token: string;
  vault_balance_stroops: string;
  per_tx_cap_stroops: string;
  window_cap_stroops: string;
  window_ledgers: number;
  window_start_ledger: number;
  window_spent_stroops: string;
  total_spent_stroops: string;
  expires_at_ledger: number;
  expected_nonce: string;
  tx_count: string;
  burst_window_secs: number;
  max_burst_txs: number;
  burst_window_start_ts: number;
  burst_tx_count: number;
  paused: number;
  revoked: number;
  allowed_recipients_json: string;
  last_receipt_hash: string;
}

interface AuditRow {
  seq: number;
  idempotency_key: string;
  agent: string;
  recipient: string;
  amount_stroops: string;
  nonce: string;
  ledger: number;
  decision: AuditChainEntry['decision'];
  reason_code: string;
  challenge_hash: string;
  receipt_hash: string;
  tx_hash: string;
  prev_chain_hash: string;
  chain_hash: string;
  created_at: string;
}

interface CircuitRow {
  agent: string;
  consecutive_denials: number;
  opened_at_ms: number | null;
  open_reason: string | null;
}

export class StellarGateLedgerStore {
  readonly db: DatabaseSync;
  readonly dbPath: string;
  readonly breakerConfig: CircuitBreakerConfig;

  constructor(dbPath = ':memory:', breakerConfig: Partial<CircuitBreakerConfig> = {}) {
    this.dbPath = dbPath;
    this.breakerConfig = { ...DEFAULT_CIRCUIT_BREAKER, ...breakerConfig };
    this.db = new DatabaseSync(dbPath);
    this.initSchema();
  }

  private initSchema(): void {
    if (this.dbPath !== ':memory:') {
      this.db.exec('PRAGMA journal_mode = WAL;');
      this.db.exec('PRAGMA synchronous = FULL;');
    }
    this.db.exec('PRAGMA foreign_keys = ON;');

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS policy_sessions (
        agent TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        token TEXT NOT NULL,
        vault_balance_stroops TEXT NOT NULL DEFAULT '0',
        per_tx_cap_stroops TEXT NOT NULL,
        window_cap_stroops TEXT NOT NULL,
        window_ledgers INTEGER NOT NULL,
        window_start_ledger INTEGER NOT NULL,
        window_spent_stroops TEXT NOT NULL,
        total_spent_stroops TEXT NOT NULL,
        expires_at_ledger INTEGER NOT NULL,
        expected_nonce TEXT NOT NULL,
        tx_count TEXT NOT NULL,
        burst_window_secs INTEGER NOT NULL DEFAULT 60,
        max_burst_txs INTEGER NOT NULL DEFAULT 10,
        burst_window_start_ts INTEGER NOT NULL DEFAULT 0,
        burst_tx_count INTEGER NOT NULL DEFAULT 0,
        paused INTEGER NOT NULL DEFAULT 0,
        revoked INTEGER NOT NULL DEFAULT 0,
        allowed_recipients_json TEXT NOT NULL,
        last_receipt_hash TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS idempotency_keys (
        idempotency_key TEXT PRIMARY KEY,
        agent TEXT NOT NULL,
        challenge_hash TEXT NOT NULL,
        receipt_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settled_challenges (
        agent TEXT NOT NULL,
        challenge_hash TEXT NOT NULL,
        receipt_hash TEXT NOT NULL,
        tx_hash TEXT NOT NULL DEFAULT '',
        settled_ledger INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (agent, challenge_hash)
      );

      CREATE TABLE IF NOT EXISTS verified_settlement_txs (
        tx_hash TEXT PRIMARY KEY,
        contract_id TEXT NOT NULL DEFAULT '',
        receipt_hash TEXT NOT NULL DEFAULT '',
        ledger INTEGER,
        verified_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS audit_chain (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        idempotency_key TEXT NOT NULL,
        agent TEXT NOT NULL,
        recipient TEXT NOT NULL,
        amount_stroops TEXT NOT NULL,
        nonce TEXT NOT NULL,
        ledger INTEGER NOT NULL,
        decision TEXT NOT NULL,
        reason_code TEXT NOT NULL,
        challenge_hash TEXT NOT NULL,
        receipt_hash TEXT NOT NULL,
        tx_hash TEXT NOT NULL,
        prev_chain_hash TEXT NOT NULL,
        chain_hash TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS circuit_state (
        agent TEXT PRIMARY KEY,
        consecutive_denials INTEGER NOT NULL DEFAULT 0,
        opened_at_ms INTEGER,
        open_reason TEXT
      );

      CREATE TABLE IF NOT EXISTS agent_request_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        agent TEXT NOT NULL,
        ts_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_agent_req_ts ON agent_request_log(agent, ts_ms);
    `);
  }

  getJournalMode(): string {
    const row = this.db.prepare('PRAGMA journal_mode;').get() as
      | { journal_mode?: string }
      | undefined;
    return String(row?.journal_mode ?? 'unknown').toLowerCase();
  }

  saveSession(session: PolicySessionState): void {
    this.db
      .prepare(
        `
      INSERT INTO policy_sessions (
        agent, owner, token, vault_balance_stroops, per_tx_cap_stroops, window_cap_stroops,
        window_ledgers, window_start_ledger, window_spent_stroops, total_spent_stroops,
        expires_at_ledger, expected_nonce, tx_count, burst_window_secs, max_burst_txs,
        burst_window_start_ts, burst_tx_count, paused, revoked,
        allowed_recipients_json, last_receipt_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(agent) DO UPDATE SET
        owner = excluded.owner,
        token = excluded.token,
        vault_balance_stroops = excluded.vault_balance_stroops,
        per_tx_cap_stroops = excluded.per_tx_cap_stroops,
        window_cap_stroops = excluded.window_cap_stroops,
        window_ledgers = excluded.window_ledgers,
        window_start_ledger = excluded.window_start_ledger,
        window_spent_stroops = excluded.window_spent_stroops,
        total_spent_stroops = excluded.total_spent_stroops,
        expires_at_ledger = excluded.expires_at_ledger,
        expected_nonce = excluded.expected_nonce,
        tx_count = excluded.tx_count,
        burst_window_secs = excluded.burst_window_secs,
        max_burst_txs = excluded.max_burst_txs,
        burst_window_start_ts = excluded.burst_window_start_ts,
        burst_tx_count = excluded.burst_tx_count,
        paused = excluded.paused,
        revoked = excluded.revoked,
        allowed_recipients_json = excluded.allowed_recipients_json,
        last_receipt_hash = excluded.last_receipt_hash
      `,
      )
      .run(
        session.agent,
        session.owner,
        session.token,
        session.vaultBalanceStroops.toString(),
        session.perTxCapStroops.toString(),
        session.windowCapStroops.toString(),
        session.windowLedgers,
        session.windowStartLedger,
        session.windowSpentStroops.toString(),
        session.totalSpentStroops.toString(),
        session.expiresAtLedger,
        session.expectedNonce.toString(),
        session.txCount.toString(),
        session.burstWindowSecs,
        session.maxBurstTxs,
        session.burstWindowStartTs,
        session.burstTxCount,
        session.paused ? 1 : 0,
        session.revoked ? 1 : 0,
        JSON.stringify(session.allowedRecipients),
        session.lastReceiptHash,
      );
  }

  getSession(agent: string): PolicySessionState | null {
    const row = this.db
      .prepare('SELECT * FROM policy_sessions WHERE agent = ?')
      .get(agent) as SessionRow | undefined;
    if (!row) return null;
    return {
      agent: row.agent,
      owner: row.owner,
      token: row.token || NATIVE_XLM_TESTNET_SAC,
      vaultBalanceStroops: BigInt(row.vault_balance_stroops),
      perTxCapStroops: BigInt(row.per_tx_cap_stroops),
      windowCapStroops: BigInt(row.window_cap_stroops),
      windowLedgers: row.window_ledgers,
      windowStartLedger: row.window_start_ledger,
      windowSpentStroops: BigInt(row.window_spent_stroops),
      totalSpentStroops: BigInt(row.total_spent_stroops),
      expiresAtLedger: row.expires_at_ledger,
      expectedNonce: BigInt(row.expected_nonce),
      txCount: BigInt(row.tx_count),
      burstWindowSecs: row.burst_window_secs,
      maxBurstTxs: row.max_burst_txs,
      burstWindowStartTs: row.burst_window_start_ts,
      burstTxCount: row.burst_tx_count,
      paused: row.paused === 1,
      revoked: row.revoked === 1,
      allowedRecipients: JSON.parse(row.allowed_recipients_json) as string[],
      lastReceiptHash: row.last_receipt_hash,
    };
  }

  getLatestKnownSessionLedger(): number | null {
    const row = this.db
      .prepare('SELECT MAX(window_start_ledger) AS max_ledger FROM policy_sessions')
      .get() as { max_ledger?: number | null } | undefined;
    return typeof row?.max_ledger === 'number' && row.max_ledger > 0 ? row.max_ledger : null;
  }

  hasIdempotencyKey(idempotencyKey: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS hit FROM idempotency_keys WHERE idempotency_key = ?')
      .get(idempotencyKey) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  recordIdempotencyKey(
    idempotencyKey: string,
    agent: string,
    challengeHash: string,
    receiptHash: string,
  ): void {
    this.db
      .prepare(
        `INSERT INTO idempotency_keys (idempotency_key, agent, challenge_hash, receipt_hash, created_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        redactText(idempotencyKey),
        agent,
        challengeHash,
        receiptHash,
        new Date().toISOString(),
      );
  }

  hasSettledChallenge(agent: string, challengeHash: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS hit FROM settled_challenges WHERE agent = ? AND challenge_hash = ?')
      .get(agent, challengeHash.toLowerCase()) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  recordSettledChallenge(params: {
    agent: string;
    challengeHash: string;
    receiptHash: string;
    settledLedger: number;
    txHash?: string;
  }): void {
    this.db
      .prepare(
        `INSERT INTO settled_challenges (agent, challenge_hash, receipt_hash, tx_hash, settled_ledger, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.agent,
        params.challengeHash.toLowerCase(),
        params.receiptHash.toLowerCase(),
        params.txHash ?? '',
        params.settledLedger,
        new Date().toISOString(),
      );
  }

  hasVerifiedTxHash(txHash: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS hit FROM verified_settlement_txs WHERE tx_hash = ?')
      .get(txHash.toLowerCase()) as { hit?: number } | undefined;
    return row?.hit === 1;
  }

  recordVerifiedTxHash(params: {
    txHash: string;
    contractId?: string;
    receiptHash?: string;
    ledger?: number | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO verified_settlement_txs (tx_hash, contract_id, receipt_hash, ledger, verified_at)
         VALUES (?, ?, ?, ?, ?)`,
      )
      .run(
        params.txHash.toLowerCase(),
        params.contractId ?? '',
        params.receiptHash ?? '',
        params.ledger ?? null,
        new Date().toISOString(),
      );
  }

  getCircuitBreakerStatus(agent: string, nowMs = Date.now()): CircuitBreakerStatus {
    const cutoff = nowMs - this.breakerConfig.rateWindowMs;
    this.db
      .prepare('DELETE FROM agent_request_log WHERE agent = ? AND ts_ms < ?')
      .run(agent, cutoff);

    const countRow = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM agent_request_log WHERE agent = ? AND ts_ms >= ?')
      .get(agent, cutoff) as { cnt?: number } | undefined;
    const recentRequestCount = Number(countRow?.cnt ?? 0);

    const row = this.db
      .prepare('SELECT * FROM circuit_state WHERE agent = ?')
      .get(agent) as CircuitRow | undefined;

    if (!row) {
      return {
        open: false,
        reason: null,
        consecutiveDenials: 0,
        recentRequestCount,
        openedAtMs: null,
      };
    }

    const isOpen =
      row.opened_at_ms !== null && nowMs - row.opened_at_ms < this.breakerConfig.cooldownMs;

    return {
      open: isOpen,
      reason: isOpen ? row.open_reason : null,
      consecutiveDenials: row.consecutive_denials,
      recentRequestCount,
      openedAtMs: isOpen ? row.opened_at_ms : null,
    };
  }

  recordAgentRequestAndCheckVelocity(agent: string, nowMs = Date.now()): CircuitBreakerStatus {
    this.db
      .prepare('INSERT INTO agent_request_log (agent, ts_ms) VALUES (?, ?)')
      .run(agent, nowMs);

    const status = this.getCircuitBreakerStatus(agent, nowMs);
    if (status.open) return status;

    if (status.recentRequestCount > this.breakerConfig.maxRequestsPerWindow) {
      const reason = `RATE_LIMIT_LOOP_GUARD:${status.recentRequestCount}/${this.breakerConfig.maxRequestsPerWindow}`;
      this.tripCircuitBreaker(agent, reason, status.consecutiveDenials, nowMs);
      return {
        ...status,
        open: true,
        reason,
        openedAtMs: nowMs,
      };
    }

    return status;
  }

  recordAgentOutcome(agent: string, allowed: boolean, nowMs = Date.now()): CircuitBreakerStatus {
    const current = this.getCircuitBreakerStatus(agent, nowMs);
    if (allowed) {
      this.db
        .prepare(
          `INSERT INTO circuit_state (agent, consecutive_denials, opened_at_ms, open_reason)
           VALUES (?, 0, NULL, NULL)
           ON CONFLICT(agent) DO UPDATE SET
             consecutive_denials = 0,
             opened_at_ms = NULL,
             open_reason = NULL`,
        )
        .run(agent);
      return { ...current, open: false, consecutiveDenials: 0, reason: null, openedAtMs: null };
    }

    const denials = current.consecutiveDenials + 1;
    if (denials >= this.breakerConfig.maxConsecutiveDenials) {
      const reason = `CONSECUTIVE_DENIALS_THRESHOLD:${denials}/${this.breakerConfig.maxConsecutiveDenials}`;
      this.tripCircuitBreaker(agent, reason, denials, nowMs);
      return {
        ...current,
        open: true,
        consecutiveDenials: denials,
        reason,
        openedAtMs: nowMs,
      };
    }

    this.db
      .prepare(
        `INSERT INTO circuit_state (agent, consecutive_denials, opened_at_ms, open_reason)
         VALUES (?, ?, NULL, NULL)
         ON CONFLICT(agent) DO UPDATE SET consecutive_denials = excluded.consecutive_denials`,
      )
      .run(agent, denials);

    return { ...current, consecutiveDenials: denials };
  }

  resetCircuitBreaker(agent: string): void {
    this.db.prepare('DELETE FROM circuit_state WHERE agent = ?').run(agent);
    this.db.prepare('DELETE FROM agent_request_log WHERE agent = ?').run(agent);
  }

  private tripCircuitBreaker(
    agent: string,
    reason: string,
    consecutiveDenials: number,
    nowMs: number,
  ): void {
    this.db
      .prepare(
        `INSERT INTO circuit_state (agent, consecutive_denials, opened_at_ms, open_reason)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(agent) DO UPDATE SET
           consecutive_denials = excluded.consecutive_denials,
           opened_at_ms = excluded.opened_at_ms,
           open_reason = excluded.open_reason`,
      )
      .run(agent, consecutiveDenials, nowMs, reason);
  }

  appendAuditEntry(entry: {
    idempotencyKey: string;
    agent: string;
    recipient: string;
    amountStroops: bigint;
    nonce: bigint;
    ledger: number;
    decision: AuditChainEntry['decision'];
    reasonCode: string;
    challengeHash: string;
    receiptHash: string;
    txHash?: string;
  }): AuditChainEntry {
    const last = this.db
      .prepare('SELECT chain_hash FROM audit_chain ORDER BY seq DESC LIMIT 1')
      .get() as { chain_hash?: string } | undefined;
    const prevChainHash = last?.chain_hash ?? GENESIS_CHAIN_HASH;
    const createdAt = new Date().toISOString();

    const safePayload = redactDeep({
      idempotencyKey: entry.idempotencyKey,
      agent: entry.agent,
      recipient: entry.recipient,
      amountStroops: entry.amountStroops.toString(),
      nonce: entry.nonce.toString(),
      ledger: entry.ledger,
      decision: entry.decision,
      reasonCode: entry.reasonCode,
      challengeHash: entry.challengeHash,
      receiptHash: entry.receiptHash,
      txHash: entry.txHash ?? '',
      prevChainHash,
      createdAt,
    });

    const chainHash = computeAuditChainHash(safePayload);

    const res = this.db
      .prepare(
        `INSERT INTO audit_chain (
          idempotency_key, agent, recipient, amount_stroops, nonce, ledger,
          decision, reason_code, challenge_hash, receipt_hash, tx_hash,
          prev_chain_hash, chain_hash, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        safePayload.idempotencyKey,
        safePayload.agent,
        safePayload.recipient,
        safePayload.amountStroops,
        safePayload.nonce,
        safePayload.ledger,
        safePayload.decision,
        safePayload.reasonCode,
        safePayload.challengeHash,
        safePayload.receiptHash,
        safePayload.txHash,
        safePayload.prevChainHash,
        chainHash,
        safePayload.createdAt,
      );

    return {
      seq: Number(res.lastInsertRowid),
      ...safePayload,
      chainHash,
    };
  }

  listAuditEntries(limit = 100): AuditChainEntry[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_chain ORDER BY seq ASC LIMIT ?')
      .all(limit) as unknown as AuditRow[];
    return rows.map(mapAuditRow);
  }

  findReceiptByHash(receiptHash: string): AuditChainEntry | null {
    const row = this.db
      .prepare('SELECT * FROM audit_chain WHERE receipt_hash = ? ORDER BY seq DESC LIMIT 1')
      .get(receiptHash) as AuditRow | undefined;
    return row ? mapAuditRow(row) : null;
  }

  verifyAuditChain(): AuditChainVerification {
    const rows = this.db
      .prepare('SELECT * FROM audit_chain ORDER BY seq ASC')
      .all() as unknown as AuditRow[];

    let expectedPrev = GENESIS_CHAIN_HASH;
    for (const row of rows) {
      if (row.prev_chain_hash !== expectedPrev) {
        return {
          valid: false,
          entryCount: rows.length,
          headHash: expectedPrev,
          brokenAtSeq: row.seq,
          error: `PREV_HASH_MISMATCH at seq=${row.seq}`,
        };
      }
      const recomputed = computeAuditChainHash({
        idempotencyKey: row.idempotency_key,
        agent: row.agent,
        recipient: row.recipient,
        amountStroops: row.amount_stroops,
        nonce: row.nonce,
        ledger: row.ledger,
        decision: row.decision,
        reasonCode: row.reason_code,
        challengeHash: row.challenge_hash,
        receiptHash: row.receipt_hash,
        txHash: row.tx_hash,
        prevChainHash: row.prev_chain_hash,
        createdAt: row.created_at,
      });
      if (recomputed !== row.chain_hash) {
        return {
          valid: false,
          entryCount: rows.length,
          headHash: expectedPrev,
          brokenAtSeq: row.seq,
          error: `TAMPERED_ENTRY_HASH at seq=${row.seq}`,
        };
      }
      expectedPrev = row.chain_hash;
    }

    return {
      valid: true,
      entryCount: rows.length,
      headHash: expectedPrev,
    };
  }

  close(): void {
    this.db.close();
  }
}

function mapAuditRow(row: AuditRow): AuditChainEntry {
  return {
    seq: row.seq,
    idempotencyKey: row.idempotency_key,
    agent: row.agent,
    recipient: row.recipient,
    amountStroops: row.amount_stroops,
    nonce: row.nonce,
    ledger: row.ledger,
    decision: row.decision,
    reasonCode: row.reason_code,
    challengeHash: row.challenge_hash,
    receiptHash: row.receipt_hash,
    txHash: row.tx_hash,
    prevChainHash: row.prev_chain_hash,
    chainHash: row.chain_hash,
    createdAt: row.created_at,
  };
}

export function computeAuditChainHash(payload: {
  idempotencyKey: string;
  agent: string;
  recipient: string;
  amountStroops: string;
  nonce: string;
  ledger: number;
  decision: string;
  reasonCode: string;
  challengeHash: string;
  receiptHash: string;
  txHash: string;
  prevChainHash: string;
  createdAt: string;
}): string {
  return sha256Hex(`STELLARGATE_AUDIT_CHAIN_V1:${canonicalJson(payload)}`);
}
