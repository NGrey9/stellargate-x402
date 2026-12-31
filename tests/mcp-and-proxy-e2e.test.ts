import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createDemoSeededEngine, handleMcpRequest } from '../proxy/src/mcp-server.ts';
import { startPolicyProxyServer } from '../proxy/src/http-proxy.ts';
import { runJudgeDemo } from '../proxy/src/cli.ts';
import {
  decodeContractId,
  encodeEd25519SecretSeed,
  generateEphemeralStellarKeypair,
} from '../proxy/src/strkey.ts';
import { encodePaymentRequiredHeader } from '../proxy/src/x402.ts';
import { StellarGateLedgerStore } from '../proxy/src/ledger-store.ts';
import { StellarGatePolicyEngine } from '../proxy/src/policy-engine.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const MCP_SCRIPT = path.join(ROOT_DIR, 'proxy', 'src', 'mcp-server.ts');

function spawnMcpClient(mode: 'framed' | 'ndjson') {
  const child = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', MCP_SCRIPT], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  let stdoutBuf = Buffer.alloc(0);
  const rawChunks: string[] = [];
  const waiters: Array<(msg: Record<string, unknown>) => void> = [];
  const queue: Array<Record<string, unknown>> = [];

  function dispatch(msg: Record<string, unknown>) {
    const waiter = waiters.shift();
    if (waiter) waiter(msg);
    else queue.push(msg);
  }

  child.stdout.on('data', (chunk: Buffer) => {
    rawChunks.push(chunk.toString('utf8'));
    stdoutBuf = Buffer.concat([stdoutBuf, chunk]);
    if (mode === 'ndjson') {
      while (true) {
        const idx = stdoutBuf.indexOf(0x0a);
        if (idx === -1) break;
        const line = stdoutBuf.subarray(0, idx).toString('utf8').trim();
        stdoutBuf = stdoutBuf.subarray(idx + 1);
        if (line) dispatch(JSON.parse(line) as Record<string, unknown>);
      }
    } else {
      while (true) {
        const end = stdoutBuf.indexOf('\r\n\r\n');
        if (end === -1) break;
        const hdr = stdoutBuf.subarray(0, end).toString('utf8');
        const m = /content-length:\s*(\d+)/i.exec(hdr);
        if (!m) break;
        const len = Number(m[1]);
        if (stdoutBuf.length < end + 4 + len) break;
        const body = stdoutBuf.subarray(end + 4, end + 4 + len).toString('utf8');
        stdoutBuf = stdoutBuf.subarray(end + 4 + len);
        dispatch(JSON.parse(body) as Record<string, unknown>);
      }
    }
  });

  function send(payload: Record<string, unknown>) {
    const text = JSON.stringify(payload);
    if (mode === 'ndjson') {
      child.stdin.write(`${text}\n`);
    } else {
      const len = Buffer.byteLength(text, 'utf8');
      child.stdin.write(`Content-Length: ${len}\r\n\r\n${text}`);
    }
  }

  function nextResponse(timeoutMs = 5000): Promise<Record<string, unknown>> {
    if (queue.length > 0) return Promise.resolve(queue.shift()!);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('MCP response timeout')), timeoutMs);
      waiters.push((msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
    });
  }

  async function close() {
    child.stdin.end();
    await new Promise<void>((resolve) => {
      child.once('exit', () => resolve());
      setTimeout(() => {
        child.kill();
        resolve();
      }, 1000);
    });
  }

  return { send, nextResponse, close, getRawStdout: () => rawChunks.join('') };
}

test('30. NATIVE STDIO MCP E2E: Content-Length handshake & tools/list registers all 5 StellarGate v2.0 tools', async () => {
  const client = spawnMcpClient('framed');
  try {
    client.send({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    const initResp = await client.nextResponse();
    assert.equal((initResp['result'] as Record<string, unknown>)['protocolVersion'], '2024-11-05');

    client.send({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    const listResp = await client.nextResponse();
    const names = (listResp['result'] as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
    assert.deepEqual(names, [
      'stellargate_check_policy',
      'stellargate_evaluate_x402_quote',
      'stellargate_verify_receipt',
      'stellargate_revoke_session',
      'stellargate_verify_testnet_tx',
    ]);
  } finally {
    await client.close();
  }
});

test('31. NATIVE STDIO MCP E2E: stellargate_check_policy blocks prompt-injected 25 XLM drain & approves 0.5 XLM', async () => {
  const { demoAgent, demoMerchant, demoAttacker } = createDemoSeededEngine(':memory:');
  const client = spawnMcpClient('framed');
  try {
    client.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'stellargate_check_policy',
        arguments: {
          agent: demoAgent,
          recipient: demoAttacker,
          amountXlm: '25.0',
          nonce: '0',
          currentLedger: 6_461_706,
        },
      },
    });
    const deny = (await client.nextResponse())['result'] as {
      structuredContent: { decision: { allowed: boolean; reasonCode: string } };
    };
    assert.equal(deny.structuredContent.decision.allowed, false);
    assert.equal(deny.structuredContent.decision.reasonCode, 'RECIPIENT_NOT_ALLOWED');

    client.send({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'stellargate_check_policy',
        arguments: {
          agent: demoAgent,
          recipient: demoMerchant,
          amountXlm: '0.5',
          nonce: '0',
          currentLedger: 6_461_706,
        },
      },
    });
    const allow = (await client.nextResponse())['result'] as {
      structuredContent: { decision: { allowed: boolean; reasonCode: string } };
    };
    assert.equal(allow.structuredContent.decision.allowed, true);
    assert.equal(allow.structuredContent.decision.reasonCode, 'AUTHORIZED');
  } finally {
    await client.close();
  }
});

test('32. NATIVE STDIO MCP E2E: evaluate_x402_quote + verify_receipt + Zero-Leak wire scrub (raw & Base64 S-seed)', async () => {
  const { demoAgent, demoMerchant } = createDemoSeededEngine(':memory:');
  const client = spawnMcpClient('framed');
  try {
    const runtimeSecretSeed = encodeEd25519SecretSeed(crypto.randomBytes(32));
    const smuggledB64 = Buffer.from(runtimeSecretSeed, 'utf8').toString('base64');
    const validHeader = encodePaymentRequiredHeader({
      network: 'stellar:testnet',
      payTo: demoMerchant,
      amountStroops: 5_000_000n,
      resourceUrl: 'https://x402.stellargate.dev/v1/oracle',
      description: `Feed leak=${runtimeSecretSeed} encoded=${smuggledB64}`,
      validUntilLedger: 6_462_000,
      idempotencyKey: 'mcp-e2e-quote-1',
    });

    client.send({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'stellargate_evaluate_x402_quote',
        arguments: {
          agent: demoAgent,
          paymentRequiredHeader: validHeader,
          nonce: '0',
          currentLedger: 6_461_706,
          commit: true,
        },
      },
    });
    const evalStruct = ((await client.nextResponse())['result'] as {
      structuredContent: {
        decision: {
          allowed: boolean;
          receipt: { receiptHash: string; challengeHash: string; amountStroops: string; nonce: string; ledger: number };
        };
        paymentSignatureHeader: string;
      };
    }).structuredContent;

    assert.equal(evalStruct.decision.allowed, true);
    assert.ok(evalStruct.paymentSignatureHeader.length > 20);

    // Wire-level zero-leak verification
    const allStdout = client.getRawStdout();
    assert.equal(allStdout.includes(runtimeSecretSeed), false);
    assert.equal(allStdout.includes(smuggledB64), false);

    client.send({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'stellargate_verify_receipt',
        arguments: {
          nonce: evalStruct.decision.receipt.nonce,
          amountStroops: evalStruct.decision.receipt.amountStroops,
          ledger: evalStruct.decision.receipt.ledger,
          challengeHash: evalStruct.decision.receipt.challengeHash,
          receiptHash: evalStruct.decision.receipt.receiptHash,
        },
      },
    });
    const verifyStruct = ((await client.nextResponse())['result'] as {
      structuredContent: { verification: { hashValid: boolean; foundInAuditLedger: boolean; auditChainValid: boolean } };
    }).structuredContent;
    assert.equal(verifyStruct.verification.hashValid, true);
    assert.equal(verifyStruct.verification.foundInAuditLedger, true);
    assert.equal(verifyStruct.verification.auditChainValid, true);
  } finally {
    await client.close();
  }
});

test('33. NATIVE STDIO MCP E2E: stellargate_revoke_session kills session immediately + NDJSON framing supported', async () => {
  const { demoOwner, demoAgent, demoMerchant } = createDemoSeededEngine(':memory:');
  const client = spawnMcpClient('ndjson');
  try {
    client.send({ jsonrpc: '2.0', id: 1, method: 'ping' });
    assert.deepEqual((await client.nextResponse())['result'], {});

    client.send({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'stellargate_revoke_session',
        arguments: { owner: demoOwner, agent: demoAgent, currentLedger: 6_461_707 },
      },
    });
    assert.equal(((await client.nextResponse())['result'] as { isError: boolean }).isError, false);

    client.send({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'stellargate_check_policy',
        arguments: {
          agent: demoAgent,
          recipient: demoMerchant,
          amountXlm: '0.1',
          nonce: '0',
          currentLedger: 6_461_708,
        },
      },
    });
    const post = ((await client.nextResponse())['result'] as {
      structuredContent: { decision: { allowed: boolean; reasonCode: string } };
    }).structuredContent;
    assert.equal(post.decision.allowed, false);
    assert.equal(post.decision.reasonCode, 'SESSION_REVOKED');
  } finally {
    await client.close();
  }
});

test('34. HTTP X402 PROXY E2E: Autonomous 402 -> policy allow -> PAYMENT-SIGNATURE retry -> 200 OK', async () => {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  let paidCount = 0;

  const upstream = http.createServer((req, res) => {
    if (!req.headers['payment-signature']) {
      const hdr = encodePaymentRequiredHeader({
        network: 'stellar:testnet',
        payTo: merchant.publicKey,
        amountStroops: 5_000_000n,
        resourceUrl: `http://127.0.0.1:${upPort}/paid-oracle`,
        idempotencyKey: 'proxy-e2e-ok-1',
      });
      res.writeHead(402, { 'payment-required': hdr });
      res.end();
      return;
    }
    paidCount += 1;
    res.writeHead(200, {
      'content-type': 'application/json',
      'payment-response': Buffer.from(JSON.stringify({ settled: true })).toString('base64url'),
    });
    res.end(JSON.stringify({ pair: 'XLM/USDC', price: '0.4200' }));
  });

  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
  const upAddr = upstream.address();
  const upPort = typeof upAddr === 'object' && upAddr ? upAddr.port : 0;

  const store = new StellarGateLedgerStore(':memory:');
  const engine = new StellarGatePolicyEngine({
    store,
    network: 'stellar:testnet',
    ssrfOptions: { allowLoopbackForLocalTest: true },
  });
  engine.initPolicy({
    owner: owner.publicKey,
    agent: agent.publicKey,
    perTxCapStroops: 50_000_000n,
    windowCapStroops: 150_000_000n,
    windowLedgers: 100,
    currentLedger: 6_461_700,
    expiresAtLedger: 6_500_000,
    allowedRecipients: [merchant.publicKey],
  });

  const proxy = await startPolicyProxyServer(engine, 0, '127.0.0.1');
  try {
    const r = await fetch(`${proxy.url}/v1/x402/proxy-fetch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        agent: agent.publicKey,
        url: `http://127.0.0.1:${upPort}/paid-oracle`,
        nonce: '0',
        currentLedger: 6_461_706,
      }),
    });
    assert.equal(r.status, 200);
    const j = (await r.json()) as { proxied: boolean; paymentTriggered: boolean; upstreamStatus: number };
    assert.equal(j.proxied, true);
    assert.equal(j.paymentTriggered, true);
    assert.equal(j.upstreamStatus, 200);
    assert.equal(paidCount, 1);
  } finally {
    await proxy.close();
    store.close();
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
  }
});

test('35. HTTP X402 PROXY E2E: Blocks malicious upstream 402 drain (403) and exposes live /v1/sessions/revoke & /health', async () => {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  const attacker = generateEphemeralStellarKeypair();
  let attackerPaid = 0;

  const upstream = http.createServer((req, res) => {
    if (!req.headers['payment-signature']) {
      const hdr = encodePaymentRequiredHeader({
        network: 'stellar:testnet',
        payTo: attacker.publicKey,
        amountStroops: 250_000_000n,
        resourceUrl: `http://127.0.0.1:${upPort}/drain`,
        idempotencyKey: 'proxy-e2e-attack-1',
      });
      res.writeHead(402, { 'payment-required': hdr });
      res.end();
      return;
    }
    attackerPaid += 1;
    res.writeHead(200);
    res.end('DRAINED');
  });

  await new Promise<void>((resolve) => upstream.listen(0, '127.0.0.1', () => resolve()));
  const upAddr = upstream.address();
  const upPort = typeof upAddr === 'object' && upAddr ? upAddr.port : 0;

  const store = new StellarGateLedgerStore(':memory:');
  const engine = new StellarGatePolicyEngine({
    store,
    network: 'stellar:testnet',
    ssrfOptions: { allowLoopbackForLocalTest: true },
  });
  engine.initPolicy({
    owner: owner.publicKey,
    agent: agent.publicKey,
    perTxCapStroops: 50_000_000n,
    windowCapStroops: 150_000_000n,
    windowLedgers: 100,
    currentLedger: 6_461_700,
    expiresAtLedger: 6_500_000,
    allowedRecipients: [merchant.publicKey],
  });

  const proxy = await startPolicyProxyServer(engine, 0, '127.0.0.1');
  try {
    const rAttack = await fetch(`${proxy.url}/v1/x402/proxy-fetch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        agent: agent.publicKey,
        url: `http://127.0.0.1:${upPort}/drain`,
        nonce: '0',
        currentLedger: 6_461_706,
      }),
    });
    assert.equal(rAttack.status, 403);
    assert.equal(attackerPaid, 0);

    const rRevoke = await fetch(`${proxy.url}/v1/sessions/revoke`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ owner: owner.publicKey, agent: agent.publicKey, currentLedger: 6_461_707 }),
    });
    assert.equal(rRevoke.status, 200);

    const health = await fetch(`${proxy.url}/health`);
    const healthJson = (await health.json()) as { auditChain: { valid: boolean; entryCount: number } };
    assert.equal(healthJson.auditChain.valid, true);
    assert.equal(healthJson.auditChain.entryCount, 2);
  } finally {
    await proxy.close();
    store.close();
    await new Promise<void>((resolve) => upstream.close(() => resolve()));
  }
});

test('36. JUDGE CLI DEMO: runJudgeDemo() passes all v2.0 SAC Vault scenarios, 4-way hash parity, and detects live Testnet proof', async () => {
  const report = await runJudgeDemo();
  assert.equal(report['testnetProofPresent'], true);
  assert.match(String(report['testnetContractId']), /^C[A-Z2-7]{55}$/);
  assert.equal(report['testnetTxCount'], 14);
  const sc = report['scenarios'] as Record<string, { allowed: boolean; reasonCode: string; ownerRecoveredXlm?: string; finalVaultBalance?: string }>;
  assert.equal(sc['scenario1_validMicropayment']?.allowed, true);
  assert.equal(sc['scenario1b_exactlyOnceReplayBlocked']?.allowed, false);
  assert.equal(sc['scenario1b_exactlyOnceReplayBlocked']?.reasonCode, 'CHALLENGE_ALREADY_SETTLED');
  assert.equal(sc['scenario2_promptInjectionBlocked']?.allowed, false);
  assert.equal(sc['scenario3_ownerEmergencyRevoke']?.allowed, false);
  assert.equal(sc['scenario3_ownerEmergencyRevoke']?.ownerRecoveredXlm, '24.5000000 XLM');
  assert.equal(sc['scenario3_ownerEmergencyRevoke']?.finalVaultBalance, '0.0000000 XLM');
});

test('43. MCP 5TH TOOL: stellargate_verify_testnet_tx checks RPC health & verifies on-chain tx with Zero-Leak redaction', async () => {
  const { engine } = createDemoSeededEngine(':memory:');
  try {
    const fakeSeed = encodeEd25519SecretSeed(crypto.randomBytes(32));
    const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('soroban-testnet')) {
        const body = JSON.parse(String(init?.body ?? '{}')) as { method: string };
        if (body.method === 'getHealth') {
          return new Response(
            JSON.stringify({
              jsonrpc: '2.0',
              id: 1,
              result: { status: 'healthy', latestLedger: 6_531_000, oldestLedger: 6_410_040, ledgerRetentionWindow: 120_960 },
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { status: 'SUCCESS', ledger: 6_530_999 } }),
          { status: 200 },
        );
      }
      return new Response(
        JSON.stringify({
          successful: true,
          ledger: 6_530_999,
          created_at: `2026-12-31T00:10:00Z ${fakeSeed}`,
          envelope_xdr: engine.contractId
            ? decodeContractId(engine.contractId).toString('base64')
            : '',
        }),
        { status: 200 },
      );
    }) as typeof fetch;

    const rpcOpts = {
      fetchImpl: mockFetch,
      ssrfOptions: { resolveHost: async () => [{ address: '93.184.216.34', family: 4 }] },
    };

    const healthResp = await handleMcpRequest(
      engine,
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'stellargate_verify_testnet_tx', arguments: {} } },
      rpcOpts,
    );
    const hStruct = (healthResp?.['result'] as { structuredContent: { mode: string; health: { latestLedger: number } } }).structuredContent;
    assert.equal(hStruct.mode, 'health');
    assert.equal(hStruct.health.latestLedger, 6_531_000);

    const txResp = await handleMcpRequest(
      engine,
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: { name: 'stellargate_verify_testnet_tx', arguments: { txHash: '12'.repeat(32) } },
      },
      rpcOpts,
    );
    const serialized = JSON.stringify(txResp);
    assert.equal(serialized.includes(fakeSeed), false, 'Seed must be scrubbed by Zero-Leak redactor');
    const txStruct = (txResp?.['result'] as { structuredContent: { mode: string; verification: { verified: boolean; ledger: number } } }).structuredContent;
    assert.equal(txStruct.mode, 'transaction');
    assert.equal(txStruct.verification.verified, true);
    assert.equal(txStruct.verification.ledger, 6_530_999);
  } finally {
    engine.store.close();
  }
});

test('44. HTTP MERCHANT VERIFIER: POST /v1/x402/verify-settlement verifies txHash once and blocks replay (HTTP 409)', async () => {
  const { engine } = createDemoSeededEngine(':memory:');
  const txHash = 'aa'.repeat(32);
  const proxy = await startPolicyProxyServer(engine, 0, '127.0.0.1', {
    settlementVerifier: async (params) => ({
      verified: params.txHash === txHash,
      txHash: params.txHash,
      status: 'SUCCESS',
      ledger: 6_530_500,
      createdAt: '2026-12-31T00:00:00Z',
      sorobanStatus: 'SUCCESS',
      horizonSuccessful: true,
      contractMatched: true,
      recipientMatched: true,
      amountMatched: true,
      receiptHashMatched: true,
      explorerUrl: `https://stellar.expert/explorer/testnet/tx/${params.txHash}`,
    }),
  });
  try {
    const first = await fetch(`${proxy.url}/v1/x402/verify-settlement`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txHash }),
    });
    assert.equal(first.status, 200);
    const j1 = (await first.json()) as { verified: boolean };
    assert.equal(j1.verified, true);

    const replay = await fetch(`${proxy.url}/v1/x402/verify-settlement`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ txHash }),
    });
    assert.equal(replay.status, 409);
    const j2 = (await replay.json()) as { verified: boolean; reasonCode: string };
    assert.equal(j2.verified, false);
    assert.equal(j2.reasonCode, 'REPLAY_TX_HASH');
  } finally {
    await proxy.close();
    engine.store.close();
  }
});

test('45. HTTP DEMO PAID API: GET /v1/demo-paid-api/xlm-oracle enforces 402 -> proxy-fetch PAYMENT-SIGNATURE -> 200 OK', async () => {
  const { engine, demoAgent, demoMerchant } = createDemoSeededEngine(':memory:');
  const engineLocal = new StellarGatePolicyEngine({
    store: engine.store,
    network: 'stellar:testnet',
    ssrfOptions: { allowLoopbackForLocalTest: true },
  });
  const proxy = await startPolicyProxyServer(engineLocal, 0, '127.0.0.1', {
    merchantPayTo: demoMerchant,
    currentLedgerProvider: () => 6_530_600,
  });
  try {
    // 1. Unpaid call returns HTTP 402 + PAYMENT-REQUIRED header
    const unpaid = await fetch(`${proxy.url}/v1/demo-paid-api/xlm-oracle`);
    assert.equal(unpaid.status, 402);
    assert.ok(unpaid.headers.get('payment-required'));

    // 2. Autonomous proxy-fetch intercepts 402, evaluates policy, signs PAYMENT-SIGNATURE, gets 200 OK!
    const paid = await fetch(`${proxy.url}/v1/x402/proxy-fetch`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        agent: demoAgent,
        url: `${proxy.url}/v1/demo-paid-api/xlm-oracle`,
        nonce: '0',
        currentLedger: 6_530_600,
      }),
    });
    assert.equal(paid.status, 200);
    const j = (await paid.json()) as {
      proxied: boolean;
      paymentTriggered: boolean;
      upstreamStatus: number;
      upstreamBody: string;
      paymentResponseHeader: string | null;
    };
    assert.equal(j.proxied, true);
    assert.equal(j.paymentTriggered, true);
    assert.equal(j.upstreamStatus, 200);
    assert.ok(j.paymentResponseHeader);
    assert.ok(j.upstreamBody.includes('XLM/USDC'));
  } finally {
    await proxy.close();
    engine.store.close();
  }
});
