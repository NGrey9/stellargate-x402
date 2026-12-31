#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { StellarGateLedgerStore } from './ledger-store.ts';
import { StellarGatePolicyEngine } from './policy-engine.ts';
import { parseStroopsExact, parseXlmToStroops } from './stroops.ts';
import { encodePaymentSignatureHeader, parseX402Challenge } from './x402.ts';
import { assertZeroLeak, redactDeep } from './redactor.ts';
import { keypairFromRawSeed } from './strkey.ts';
import {
  NATIVE_XLM_TESTNET_SAC,
  getSorobanHealth,
  verifyOnChainX402Settlement,
  type SorobanClientOptions,
} from './soroban-client.ts';

/**
 * Native stdio JSON-RPC 2.0 MCP Server for StellarGate x402 Policy Guard v2.0.
 *
 * Zero runtime dependencies. Supports BOTH Content-Length framing and NDJSON framing.
 * Exposes 5 tools:
 *   1. `stellargate_check_policy`       — Dry-run Soroban spending cap, allowlist, expiry, vault solvency & burst check
 *   2. `stellargate_evaluate_x402_quote`— Parse HTTP 402 PAYMENT-REQUIRED/X-PAYMENT, run SSRF + policy + WAL audit
 *   3. `stellargate_verify_receipt`     — Cryptographically verify 78-byte SHA-256 receipt hash + SQLite audit chain
 *   4. `stellargate_revoke_session`     — Owner emergency kill-switch revoking an AI agent session immediately
 *   5. `stellargate_verify_testnet_tx`  — Live Stellar Testnet Soroban RPC / Horizon on-chain settlement verifier
 *
 * Security Guarantee: Every outbound MCP frame passes through the 3-layer Zero-Leak Redactor
 * and `assertZeroLeak()` before touching stdout!
 */

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..', '..');

const SERVER_INFO = {
  name: 'stellargate-x402-policy-guard',
  version: '2.0.0',
};

const MCP_TOOLS = [
  {
    name: 'stellargate_check_policy',
    description:
      'Dry-run checks whether an AI agent payment satisfies the delegated Soroban SEP-41 SAC Vault policy (per-tx cap, rolling ledger window cap, vault balance solvency #15, exactly-once challenge lock #16, burst velocity #17, recipient allowlist, expiry ledger, monotonic nonce, pause/revoke, and circuit breaker). Uses exact BigInt stroop math.',
    inputSchema: {
      type: 'object',
      properties: {
        agent: { type: 'string', description: 'Delegated AI agent Stellar public key (G...)' },
        recipient: { type: 'string', description: 'Recipient Stellar address (G... or C...)' },
        amountStroops: { type: 'string', description: 'Exact payment amount in integer stroops (1 XLM = 10000000)' },
        amountXlm: { type: 'string', description: 'Alternative decimal XLM amount string (max 7 decimals)' },
        nonce: { type: 'string', description: 'Expected monotonic uint64 nonce (string integer)' },
        currentLedger: { type: 'number', description: 'Current Stellar ledger sequence number (optional: defaults to live/session ledger)' },
        challengeHash: { type: 'string', description: 'Optional 32-byte hex x402 challenge digest' },
      },
      required: ['agent', 'recipient', 'nonce'],
    },
  },
  {
    name: 'stellargate_evaluate_x402_quote',
    description:
      'Parses an HTTP 402 PAYMENT-REQUIRED / X-PAYMENT challenge, enforces SSRF guard on resourceUrl, runs Soroban SAC Vault policy + exactly-once challenge lock + idempotency + anti-loop circuit breaker, records a SHA-256 hash-chained SQLite WAL audit entry, and returns a redacted authorization receipt.',
    inputSchema: {
      type: 'object',
      properties: {
        agent: { type: 'string', description: 'Delegated AI agent Stellar public key (G...)' },
        paymentRequiredHeader: {
          type: 'string',
          description: 'Raw JSON or Base64URL PAYMENT-REQUIRED / X-PAYMENT HTTP header value',
        },
        quote: {
          type: 'object',
          description: 'Structured x402 quote object (alternative to paymentRequiredHeader)',
        },
        nonce: { type: 'string', description: 'Monotonic uint64 nonce' },
        currentLedger: { type: 'number', description: 'Current Stellar ledger sequence number (optional)' },
        commit: {
          type: 'boolean',
          description: 'Whether to commit spend & audit entry (default: true)',
        },
      },
      required: ['agent', 'nonce'],
    },
  },
  {
    name: 'stellargate_verify_receipt',
    description:
      'Verifies an x402 authorization receipt by recomputing the exact 78-byte Soroban-parity SHA-256 receipt hash (STELLARGATE_X402V1) and auditing the tamper-evident SQLite WAL SHA-256 hash chain.',
    inputSchema: {
      type: 'object',
      properties: {
        nonce: { type: 'string', description: 'Receipt uint64 nonce' },
        amountStroops: { type: 'string', description: 'Receipt integer stroops' },
        ledger: { type: 'number', description: 'Receipt ledger sequence number' },
        challengeHash: { type: 'string', description: '64-char hex challenge SHA-256' },
        receiptHash: { type: 'string', description: '64-char hex receipt SHA-256 to verify' },
      },
      required: ['nonce', 'amountStroops', 'ledger', 'challengeHash', 'receiptHash'],
    },
  },
  {
    name: 'stellargate_revoke_session',
    description:
      'Emergency owner kill-switch: immediately revokes and pauses an AI agent session so all further x402 payments fail with SESSION_REVOKED while owner can recover 100% of remaining vault funds.',
    inputSchema: {
      type: 'object',
      properties: {
        owner: { type: 'string', description: 'Session owner Stellar public key (G...)' },
        agent: { type: 'string', description: 'Delegated AI agent Stellar public key (G...)' },
        currentLedger: { type: 'number', description: 'Current Stellar ledger sequence number (optional)' },
      },
      required: ['owner', 'agent'],
    },
  },
  {
    name: 'stellargate_verify_testnet_tx',
    description:
      'Queries live Stellar Testnet Soroban RPC (getHealth / getTransaction) and Horizon (/transactions/{hash}) with SSRF protection & 3-Layer Zero-Leak redaction to verify on-chain Protocol 30 SAC Vault settlement finality.',
    inputSchema: {
      type: 'object',
      properties: {
        txHash: {
          type: 'string',
          description: 'Optional 64-char hex Stellar Testnet transaction hash to verify on-chain (omit to check live Soroban Testnet RPC health & ledger)',
        },
        expectedContractId: {
          type: 'string',
          description: 'Optional expected Soroban Vault Contract ID (C...)',
        },
        expectedRecipient: {
          type: 'string',
          description: 'Optional expected allowlisted merchant Stellar address (G... or C...)',
        },
        expectedAmountStroops: {
          type: 'string',
          description: 'Optional expected settled integer stroops amount',
        },
        expectedReceiptHash: {
          type: 'string',
          description: 'Optional 64-char hex expected canonical STELLARGATE_X402V1 receipt hash',
        },
      },
    },
  },
] as const;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

function loadProofContractId(): string | undefined {
  try {
    const proofPath = path.join(ROOT_DIR, 'proofs', 'testnet-proof.json');
    if (!fs.existsSync(proofPath)) return undefined;
    const raw = JSON.parse(fs.readFileSync(proofPath, 'utf8')) as { contractId?: string };
    return typeof raw.contractId === 'string' && raw.contractId.startsWith('C')
      ? raw.contractId
      : undefined;
  } catch {
    return undefined;
  }
}

export function createDemoSeededEngine(dbPath = ':memory:'): {
  engine: StellarGatePolicyEngine;
  demoOwner: string;
  demoAgent: string;
  demoMerchant: string;
  demoAttacker: string;
} {
  const ownerKp = keypairFromRawSeed(Buffer.alloc(32, 0x11));
  const agentKp = keypairFromRawSeed(Buffer.alloc(32, 0x22));
  const merchantKp = keypairFromRawSeed(Buffer.alloc(32, 0x33));
  const attackerKp = keypairFromRawSeed(Buffer.alloc(32, 0x44));

  const store = new StellarGateLedgerStore(dbPath);
  const engine = new StellarGatePolicyEngine({
    store,
    network: 'stellar:testnet',
    contractId: loadProofContractId(),
    ssrfOptions: {
      resolveHost: async (hostname: string) => {
        if (hostname === 'api.stellar-data.example' || hostname === 'x402.stellargate.dev') {
          return [{ address: '93.184.216.34', family: 4 }];
        }
        const dns = await import('node:dns/promises');
        return dns.lookup(hostname, { all: true, verbatim: true });
      },
    },
  });

  if (!store.getSession(agentKp.publicKey)) {
    engine.initPolicy({
      owner: ownerKp.publicKey,
      agent: agentKp.publicKey,
      token: NATIVE_XLM_TESTNET_SAC,
      initialVaultBalanceStroops: 250_000_000n, // 25.0 XLM custodied SAC vault
      perTxCapStroops: 50_000_000n, // 5.0 XLM
      windowCapStroops: 150_000_000n, // 15.0 XLM
      windowLedgers: 17_280,
      currentLedger: 6_460_000,
      expiresAtLedger: 7_500_000,
      allowedRecipients: [merchantKp.publicKey],
      burstWindowSecs: 60,
      maxBurstTxs: 10,
    });
  }

  return {
    engine,
    demoOwner: ownerKp.publicKey,
    demoAgent: agentKp.publicKey,
    demoMerchant: merchantKp.publicKey,
    demoAttacker: attackerKp.publicKey,
  };
}

async function resolveCurrentLedger(
  engine: StellarGatePolicyEngine,
  agent: string,
  provided: unknown,
  rpcOptions?: SorobanClientOptions,
): Promise<number> {
  if (typeof provided === 'number' && Number.isInteger(provided) && provided > 0) {
    return provided;
  }
  if (process.env['STELLARGATE_LIVE_RPC'] === '1') {
    try {
      const h = await getSorobanHealth(
        rpcOptions ?? {
          sorobanRpcUrl: engine.sorobanRpcUrl,
          horizonUrl: engine.horizonUrl,
          ssrfOptions: engine.ssrfOptions,
        },
      );
      if (Number.isInteger(h.latestLedger) && h.latestLedger > 0) return h.latestLedger;
    } catch {
      // Fallback to local session ledger when offline
    }
  }
  const session = engine.store.getSession(agent);
  if (session) return session.windowStartLedger + 6;
  return (engine.store.getLatestKnownSessionLedger() ?? 6_500_000) + 6;
}

export async function handleMcpRequest(
  engine: StellarGatePolicyEngine,
  req: JsonRpcRequest,
  rpcOptions?: SorobanClientOptions,
): Promise<Record<string, unknown> | null> {
  const { id, method, params = {} } = req;

  if (method === 'notifications/initialized' || method === 'initialized') {
    return null;
  }

  if (method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id: id ?? null,
      result: {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }

  if (method === 'ping') {
    return { jsonrpc: '2.0', id: id ?? null, result: {} };
  }

  if (method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id: id ?? null,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === 'tools/call') {
    const toolName = String(params['name'] ?? '');
    const args = (params['arguments'] ?? {}) as Record<string, unknown>;

    try {
      const output = await dispatchTool(engine, toolName, args, rpcOptions);
      const safeOutput = redactDeep(output);
      const text = JSON.stringify(safeOutput, null, 2);
      assertZeroLeak(text);

      return {
        jsonrpc: '2.0',
        id: id ?? null,
        result: {
          content: [{ type: 'text', text }],
          structuredContent: safeOutput,
          isError: false,
        },
      };
    } catch (err) {
      const safeErr = redactDeep({
        error: err instanceof Error ? err.message : String(err),
      });
      const text = JSON.stringify(safeErr);
      assertZeroLeak(text);
      return {
        jsonrpc: '2.0',
        id: id ?? null,
        result: {
          content: [{ type: 'text', text }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: '2.0',
    id: id ?? null,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

async function dispatchTool(
  engine: StellarGatePolicyEngine,
  toolName: string,
  args: Record<string, unknown>,
  rpcOptions?: SorobanClientOptions,
): Promise<Record<string, unknown>> {
  const clientOpts: SorobanClientOptions = rpcOptions ?? {
    sorobanRpcUrl: engine.sorobanRpcUrl,
    horizonUrl: engine.horizonUrl,
    ssrfOptions: engine.ssrfOptions,
  };

  if (toolName === 'stellargate_check_policy') {
    const agent = String(args['agent'] ?? '');
    const recipient = String(args['recipient'] ?? '');
    const amountStroops =
      args['amountStroops'] !== undefined
        ? parseStroopsExact(String(args['amountStroops']))
        : parseXlmToStroops(String(args['amountXlm'] ?? '0'));
    const nonce = BigInt(String(args['nonce'] ?? '0'));
    const currentLedger = await resolveCurrentLedger(engine, agent, args['currentLedger'], clientOpts);
    const challengeHash = String(args['challengeHash'] ?? '42'.repeat(32));

    const decision = engine.previewCheck({
      agent,
      recipient,
      amountStroops,
      nonce,
      currentLedger,
      challengeHash,
    });
    const cb = engine.store.getCircuitBreakerStatus(agent);
    return { tool: toolName, decision, circuitBreaker: cb };
  }

  if (toolName === 'stellargate_evaluate_x402_quote') {
    const agent = String(args['agent'] ?? '');
    const nonce = BigInt(String(args['nonce'] ?? '0'));
    const currentLedger = await resolveCurrentLedger(engine, agent, args['currentLedger'], clientOpts);
    const commit = args['commit'] !== false;
    const rawInput =
      typeof args['paymentRequiredHeader'] === 'string'
        ? args['paymentRequiredHeader']
        : (args['quote'] as Record<string, unknown>);

    if (!rawInput) {
      throw new Error('Provide either paymentRequiredHeader or quote');
    }

    const challenge = parseX402Challenge(rawInput as Record<string, string | undefined>);
    const decision = await engine.evaluateX402Challenge({
      agent,
      challenge,
      nonce,
      currentLedger,
      commit,
    });
    const paymentSignatureHeader = decision.receipt
      ? encodePaymentSignatureHeader(decision.receipt)
      : null;

    return {
      tool: toolName,
      challenge,
      decision,
      paymentSignatureHeader,
    };
  }

  if (toolName === 'stellargate_verify_receipt') {
    const nonce = BigInt(String(args['nonce'] ?? '0'));
    const amountStroops = parseStroopsExact(String(args['amountStroops'] ?? '0'));
    const ledger = Number(args['ledger'] ?? 0);
    const challengeHash = String(args['challengeHash'] ?? '');
    const receiptHash = String(args['receiptHash'] ?? '');
    const verification = engine.verifyReceipt({
      nonce,
      amountStroops,
      ledger,
      challengeHash,
      receiptHash,
    });
    return { tool: toolName, verification };
  }

  if (toolName === 'stellargate_revoke_session') {
    const owner = String(args['owner'] ?? '');
    const agent = String(args['agent'] ?? '');
    const currentLedger = await resolveCurrentLedger(engine, agent, args['currentLedger'], clientOpts);
    const session = engine.revokeSession(owner, agent, currentLedger);
    return { tool: toolName, revoked: true, session };
  }

  if (toolName === 'stellargate_verify_testnet_tx') {
    const txHash = typeof args['txHash'] === 'string' ? args['txHash'].trim() : '';
    if (!txHash) {
      const health = await getSorobanHealth(clientOpts);
      return {
        tool: toolName,
        mode: 'health',
        rpcUrl: clientOpts.sorobanRpcUrl ?? engine.sorobanRpcUrl,
        contractId: engine.contractId ?? null,
        health,
      };
    }

    const expectedContractId =
      typeof args['expectedContractId'] === 'string' && args['expectedContractId'].trim()
        ? args['expectedContractId'].trim()
        : engine.contractId;
    const expectedRecipient =
      typeof args['expectedRecipient'] === 'string' && args['expectedRecipient'].trim()
        ? args['expectedRecipient'].trim()
        : undefined;
    const expectedAmountStroops =
      args['expectedAmountStroops'] !== undefined
        ? parseStroopsExact(String(args['expectedAmountStroops']))
        : undefined;
    const expectedReceiptHash =
      typeof args['expectedReceiptHash'] === 'string' && args['expectedReceiptHash'].trim()
        ? args['expectedReceiptHash'].trim().toLowerCase()
        : undefined;

    const verification = await verifyOnChainX402Settlement({
      txHash,
      expectedContractId,
      expectedRecipient,
      expectedAmountStroops,
      expectedReceiptHash,
      options: clientOpts,
    });
    return { tool: toolName, mode: 'transaction', verification };
  }

  throw new Error(`Unknown MCP tool: ${toolName}`);
}

export function startStdioMcpServer(engine: StellarGatePolicyEngine): void {
  let buffer = Buffer.alloc(0);
  let detectedMode: 'framed' | 'ndjson' | null = null;

  function writeMessage(msg: Record<string, unknown>, mode: 'framed' | 'ndjson'): void {
    const safe = redactDeep(msg);
    const json = JSON.stringify(safe);
    assertZeroLeak(json);
    if (mode === 'ndjson') {
      process.stdout.write(`${json}\n`);
    } else {
      const byteLen = Buffer.byteLength(json, 'utf8');
      process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
    }
  }

  async function processIncoming(): Promise<void> {
    while (buffer.length > 0) {
      if (detectedMode === null) {
        const prefix = buffer.subarray(0, 32).toString('utf8').trimStart();
        if (prefix.length === 0) {
          buffer = Buffer.alloc(0);
          return;
        }
        detectedMode = prefix.startsWith('{') ? 'ndjson' : 'framed';
      }

      if (detectedMode === 'ndjson') {
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx === -1) return;
        const line = buffer.subarray(0, nlIdx).toString('utf8').trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (!line) continue;
        const req = JSON.parse(line) as JsonRpcRequest;
        const resp = await handleMcpRequest(engine, req);
        if (resp) writeMessage(resp, 'ndjson');
      } else {
        const headerEnd = buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) return;
        const headers = buffer.subarray(0, headerEnd).toString('utf8');
        const match = /content-length:\s*(\d+)/i.exec(headers);
        if (!match) {
          buffer = buffer.subarray(headerEnd + 4);
          continue;
        }
        const contentLen = Number(match[1]);
        const bodyStart = headerEnd + 4;
        if (buffer.length < bodyStart + contentLen) return;
        const body = buffer.subarray(bodyStart, bodyStart + contentLen).toString('utf8');
        buffer = buffer.subarray(bodyStart + contentLen);
        const req = JSON.parse(body) as JsonRpcRequest;
        const resp = await handleMcpRequest(engine, req);
        if (resp) writeMessage(resp, 'framed');
      }
    }
  }

  let chain = Promise.resolve();
  process.stdin.on('data', (chunk: Buffer) => {
    buffer = Buffer.concat([buffer, chunk]);
    chain = chain.then(() => processIncoming()).catch((err) => {
      const safeErr = redactDeep({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: err instanceof Error ? err.message : String(err) },
      });
      writeMessage(safeErr, detectedMode ?? 'ndjson');
    });
  });
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const dbPath = process.env['STELLARGATE_DB_PATH'] ?? ':memory:';
  const { engine } = createDemoSeededEngine(dbPath);
  startStdioMcpServer(engine);
}
