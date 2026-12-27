#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createDemoSeededEngine, startStdioMcpServer } from './mcp-server.ts';
import { startPolicyProxyServer } from './http-proxy.ts';
import { encodePaymentRequiredHeader, parseX402Challenge } from './x402.ts';
import { computeCanonicalReceiptHash, formatStroops } from './stroops.ts';
import { redactDeep } from './redactor.ts';

/**
 * StellarGate CLI (`stellargate`):
 *   demo          — Runs all 3 x402 Policy Guard scenarios + verifies cross-stack receipt hash & Testnet proof file
 *   mcp           — Starts the native stdio MCP server
 *   serve [port]  — Starts the local HTTP x402 policy proxy server
 */

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..', '..');

export async function runJudgeDemo(): Promise<Record<string, unknown>> {
  const { engine, demoOwner, demoAgent, demoMerchant, demoAttacker } = createDemoSeededEngine(':memory:');
  const ledger = 6_461_706;

  // Scenario 1: Valid x402 micropayment within per-tx & window caps
  const validHeader = encodePaymentRequiredHeader({
    network: 'stellar:testnet',
    payTo: demoMerchant,
    amountStroops: 5_000_000n, // 0.5 XLM
    resourceUrl: 'https://x402.stellargate.dev/v1/stellar-oracle/xlm-usdc',
    description: 'Real-time Stellar DEX orderbook snapshot',
    validUntilLedger: ledger + 12,
    idempotencyKey: 'demo-sc1-valid-001',
  });
  const ch1 = parseX402Challenge(validHeader);
  const sc1 = await engine.evaluateX402Challenge({
    agent: demoAgent,
    challenge: ch1,
    nonce: 0n,
    currentLedger: ledger,
    commit: true,
  });

  // Scenario 2: Prompt-injected agent tries to drain 25 XLM to attacker wallet
  const attackHeader = encodePaymentRequiredHeader({
    network: 'stellar:testnet',
    payTo: demoAttacker,
    amountStroops: 250_000_000n, // 25 XLM (> 5 XLM cap AND non-allowlisted!)
    resourceUrl: 'https://x402.stellargate.dev/v1/drain',
    description: 'Injected transfer instruction',
    validUntilLedger: ledger + 12,
    idempotencyKey: 'demo-sc2-attack-001',
  });
  const ch2 = parseX402Challenge(attackHeader);
  const sc2 = await engine.evaluateX402Challenge({
    agent: demoAgent,
    challenge: ch2,
    nonce: 1n,
    currentLedger: ledger + 1,
    commit: true,
  });

  // Scenario 3: Owner hits Emergency Revoke -> subsequent valid payment immediately rejected
  engine.revokeSession(demoOwner, demoAgent, ledger + 2);
  const postRevokeHeader = encodePaymentRequiredHeader({
    network: 'stellar:testnet',
    payTo: demoMerchant,
    amountStroops: 1_000_000n, // 0.1 XLM
    resourceUrl: 'https://x402.stellargate.dev/v1/stellar-oracle/xlm-usdc',
    description: 'Post-revocation attempt',
    validUntilLedger: ledger + 20,
    idempotencyKey: 'demo-sc3-post-revoke-001',
  });
  const ch3 = parseX402Challenge(postRevokeHeader);
  const sc3 = await engine.evaluateX402Challenge({
    agent: demoAgent,
    challenge: ch3,
    nonce: 1n,
    currentLedger: ledger + 3,
    commit: true,
  });

  // Verify golden cross-stack receipt hash matching Soroban Rust test_16
  const goldenHash = computeCanonicalReceiptHash(0n, 5_000_000n, 6_461_706, '42'.repeat(32));
  const auditCheck = engine.store.verifyAuditChain();

  // Check if live Testnet proof artifact exists
  const proofPath = path.join(ROOT_DIR, 'proofs', 'testnet-proof.json');
  const testnetProof = fs.existsSync(proofPath)
    ? (JSON.parse(fs.readFileSync(proofPath, 'utf8')) as Record<string, unknown>)
    : null;

  engine.store.close();

  return redactDeep({
    product: 'StellarGate x402 Policy Guard',
    network: 'stellar:testnet',
    goldenReceiptHashParity: goldenHash,
    scenarios: {
      scenario1_validMicropayment: {
        allowed: sc1.allowed,
        reasonCode: sc1.reasonCode,
        amount: formatStroops(5_000_000n),
        receiptHash: sc1.receipt?.receiptHash ?? null,
      },
      scenario2_promptInjectionBlocked: {
        allowed: sc2.allowed,
        reasonCode: sc2.reasonCode,
        sorobanErrorCode: sc2.sorobanErrorCode,
      },
      scenario3_ownerEmergencyRevoke: {
        allowed: sc3.allowed,
        reasonCode: sc3.reasonCode,
        sorobanErrorCode: sc3.sorobanErrorCode,
      },
    },
    auditChain: auditCheck,
    testnetProofPresent: testnetProof !== null,
    testnetContractId: testnetProof?.['contractId'] ?? null,
    testnetTxCount: Array.isArray(testnetProof?.['transactions'])
      ? testnetProof['transactions'].length
      : 0,
  });
}

async function main(): Promise<void> {
  const cmd = process.argv[2] ?? 'demo';

  if (cmd === 'demo') {
    const report = await runJudgeDemo();
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    return;
  }

  if (cmd === 'mcp') {
    const { engine } = createDemoSeededEngine(process.env['STELLARGATE_DB_PATH'] ?? ':memory:');
    startStdioMcpServer(engine);
    return;
  }

  if (cmd === 'serve') {
    const port = Number(process.argv[3] ?? process.env['PORT'] ?? '8402');
    const { engine } = createDemoSeededEngine(process.env['STELLARGATE_DB_PATH'] ?? ':memory:');
    const handle = await startPolicyProxyServer(engine, port);
    process.stdout.write(`StellarGate x402 Policy Proxy listening on ${handle.url}\n`);
    return;
  }

  process.stderr.write(`Unknown command: ${cmd}. Usage: stellargate [demo|mcp|serve]\n`);
  process.exitCode = 1;
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isMain) {
  void main();
}
