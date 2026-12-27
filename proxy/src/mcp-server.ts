#!/usr/bin/env node
import process from 'node:process';
import { pathToFileURL } from 'node:url';
import { StellarGateLedgerStore } from './ledger-store.ts';
import { StellarGatePolicyEngine } from './policy-engine.ts';
import { parseStroopsExact, parseXlmToStroops } from './stroops.ts';
import { encodePaymentSignatureHeader, parseX402Challenge } from './x402.ts';
import { assertZeroLeak, redactDeep } from './redactor.ts';
import { keypairFromRawSeed } from './strkey.ts';

/**
 * Native stdio JSON-RPC 2.0 MCP Server for StellarGate x402 Policy Guard.
 *
 * Zero runtime dependencies. Supports BOTH Content-Length framing and NDJSON framing.
 * Exposes:
 *   1. `stellargate_check_policy`       — Dry-run Soroban spending cap, allowlist, expiry & nonce check
 *   2. `stellargate_evaluate_x402_quote`— Parse HTTP 402 PAYMENT-REQUIRED/X-PAYMENT, run SSRF + policy + WAL audit
 *   3. `stellargate_verify_receipt`     — Cryptographically verify 78-byte SHA-256 receipt hash + SQLite audit chain
 *   4. `stellargate_revoke_session`     — Owner emergency kill-switch revoking an AI agent session immediately
 *
 * Security Guarantee: Every outbound MCP frame passes through the 3-layer Zero-Leak Redactor
 * and `assertZeroLeak()` before touching stdout!
 */

const SERVER_INFO = {
  name: 'stellargate-x402-policy-guard',
  version: '1.0.0',
};

const MCP_TOOLS = [
  {
    name: 'stellargate_check_policy',
    description:
      'Dry-run checks whether an AI agent payment satisfies the delegated Soroban spending policy (per-tx cap, rolling ledger window cap, recipient allowlist, expiry ledger, monotonic nonce, pause/revoke, and circuit breaker). Uses exact BigInt stroop math.',
    inputSchema: {
      type: 'object',
      properties: {
        agent: { type: 'string', description: 'Delegated AI agent Stellar public key (G...)' },
        recipient: { type: 'string', description: 'Recipient Stellar address (G... or C...)' },
        amountStroops: { type: 'string', description: 'Exact payment amount in integer stroops (1 XLM = 10000000)' },
        amountXlm: { type: 'string', description: 'Alternative decimal XLM amount string (max 7 decimals)' },
        nonce: { type: 'string', description: 'Expected monotonic uint64 nonce (string integer)' },
        currentLedger: { type: 'number', description: 'Current Stellar ledger sequence number' },
        challengeHash: { type: 'string', description: 'Optional 32-byte hex x402 challenge digest' },
      },
      required: ['agent', 'recipient', 'nonce', 'currentLedger'],
    },
  },
  {
    name: 'stellargate_evaluate_x402_quote',
    description:
      'Parses an HTTP 402 PAYMENT-REQUIRED / X-PAYMENT challenge, enforces SSRF guard on resourceUrl, runs Soroban spending-cap policy + idempotency + anti-loop circuit breaker, records a SHA-256 hash-chained SQLite WAL audit entry, and returns a redacted authorization receipt.',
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
        currentLedger: { type: 'number', description: 'Current Stellar ledger sequence number' },
        commit: {
          type: 'boolean',
          description: 'Whether to commit spend & audit entry (default: true)',
        },
      },
      required: ['agent', 'nonce', 'currentLedger'],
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
      'Emergency owner kill-switch: immediately revokes and pauses an AI agent session so all further x402 payments fail with SESSION_REVOKED.',
    inputSchema: {
      type: 'object',
      properties: {
        owner: { type: 'string', description: 'Session owner Stellar public key (G...)' },
        agent: { type: 'string', description: 'Delegated AI agent Stellar public key (G...)' },
        currentLedger: { type: 'number', description: 'Current Stellar ledger sequence number' },
      },
      required: ['owner', 'agent', 'currentLedger'],
    },
  },
] as const;

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export function createDemoSeededEngine(dbPath = ':memory:'): {
  engine: StellarGatePolicyEngine;
  demoOwner: string;
  demoAgent: string;
  demoMerchant: string;
  demoAttacker: string;
} {
  // Deterministic non-secret test public keys derived from fixed demo indices (seeds never stored or exported)
  const ownerKp = keypairFromRawSeed(Buffer.alloc(32, 0x11));
  const agentKp = keypairFromRawSeed(Buffer.alloc(32, 0x22));
  const merchantKp = keypairFromRawSeed(Buffer.alloc(32, 0x33));
  const attackerKp = keypairFromRawSeed(Buffer.alloc(32, 0x44));

  const store = new StellarGateLedgerStore(dbPath);
  const engine = new StellarGatePolicyEngine({
    store,
    network: 'stellar:testnet',
    ssrfOptions: {
      // Deterministic offline DNS resolver for default demo MCP host unless live network enabled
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
      perTxCapStroops: 50_000_000n, // 5.0 XLM
      windowCapStroops: 150_000_000n, // 15.0 XLM
      windowLedgers: 17_280,
      currentLedger: 6_461_700,
      expiresAtLedger: 6_600_000,
      allowedRecipients: [merchantKp.publicKey],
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

export async function handleMcpRequest(
  engine: StellarGatePolicyEngine,
  req: JsonRpcRequest,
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
      const output = await dispatchTool(engine, toolName, args);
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
): Promise<Record<string, unknown>> {
  if (toolName === 'stellargate_check_policy') {
    const agent = String(args['agent'] ?? '');
    const recipient = String(args['recipient'] ?? '');
    const amountStroops =
      args['amountStroops'] !== undefined
        ? parseStroopsExact(String(args['amountStroops']))
        : parseXlmToStroops(String(args['amountXlm'] ?? '0'));
    const nonce = BigInt(String(args['nonce'] ?? '0'));
    const currentLedger = Number(args['currentLedger'] ?? 6_461_706);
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
    const currentLedger = Number(args['currentLedger'] ?? 6_461_706);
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
    const currentLedger = Number(args['currentLedger'] ?? 6_461_706);
    const session = engine.revokeSession(owner, agent, currentLedger);
    return { tool: toolName, revoked: true, session };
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
      // Auto-detect Content-Length framed vs newline-delimited JSON-RPC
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

// Run when invoked directly via `node proxy/src/mcp-server.ts`
const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  const dbPath = process.env['STELLARGATE_DB_PATH'] ?? ':memory:';
  const { engine } = createDemoSeededEngine(dbPath);
  startStdioMcpServer(engine);
}
