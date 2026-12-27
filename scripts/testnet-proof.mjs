#!/usr/bin/env node
/**
 * StellarGate Live Stellar Testnet Proof Runner (Zero Runtime Dependencies).
 *
 * Executes a full end-to-end verifiable proof against LIVE Stellar Testnet:
 *   1. Generates ephemeral Ed25519 keypairs (owner, agent, merchant, attacker) in RAM only.
 *      Secret keys are NEVER printed, logged, or persisted to disk.
 *   2. Funds owner, agent, and merchant via Stellar Testnet Friendbot.
 *   3. Uploads compiled Protocol 30 Soroban WASM (`stellargate_policy_guard.wasm`) to Testnet
 *      via Soroban RPC (`simulateTransaction` + `sendTransaction`).
 *   4. Deploys `StellarGatePolicyGuard` smart contract -> live Testnet Contract ID (`C...`).
 *   5. Invokes `init_policy` (owner-signed), `authorize_payment` (agent-signed), simulates a
 *      blocked prompt-injection attack (`RecipientNotAllowed` / `ExceedsPerTxCap`), and
 *      invokes `revoke_session` (owner emergency kill-switch) on live Testnet.
 *   6. Settles an x402 authorized `0.5000000 XLM` micropayment on Horizon Testnet with
 *      `MemoHash = receiptHash` matching Soroban Rust & TypeScript byte-for-byte.
 *   7. Writes zero-secret, verifiable proof evidence to `proofs/testnet-proof.json`.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  TESTNET_NETWORK_PASSPHRASE,
  ScVal,
  buildCreateContractOpXdr,
  buildInvokeContractOpXdr,
  buildManageDataOpXdr,
  buildPaymentOpXdr,
  buildTransactionBodyXdr,
  buildUploadWasmOpXdr,
  deriveContractIdFromAddress,
  generateEphemeralStellarKeypair,
  signTransactionEnvelope,
} from '../proxy/src/strkey.ts';
import {
  computeCanonicalReceiptHash,
  formatStroops,
  sha256Hex,
} from '../proxy/src/stroops.ts';
import { assertZeroLeak, redactDeep } from '../proxy/src/redactor.ts';
import { encodePaymentRequiredHeader, parseX402Challenge } from '../proxy/src/x402.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const HORIZON_URL = 'https://horizon-testnet.stellar.org';
const SOROBAN_RPC_URL = 'https://soroban-testnet.stellar.org';
const FRIENDBOT_URL = 'https://friendbot.stellar.org';

const WASM_PATH = path.join(
  ROOT_DIR,
  'contracts',
  'policy_guard',
  'target',
  'wasm32v1-none',
  'release',
  'stellargate_policy_guard.wasm',
);
const PROOF_OUT_PATH = path.join(ROOT_DIR, 'proofs', 'testnet-proof.json');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function sorobanRpc(method, params = undefined) {
  const body = params === undefined
    ? { jsonrpc: '2.0', id: 1, method }
    : { jsonrpc: '2.0', id: 1, method, params };
  const res = await fetch(SOROBAN_RPC_URL, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const json = await res.json();
  if (json.error) {
    throw new Error(`Soroban RPC ${method} error: ${JSON.stringify(json.error)}`);
  }
  return json.result;
}

async function fetchAccountSequence(publicKeyG) {
  const res = await fetch(`${HORIZON_URL}/accounts/${publicKeyG}`);
  if (!res.ok) {
    throw new Error(`Horizon account lookup failed (${res.status}) for ${publicKeyG}`);
  }
  const json = await res.json();
  return BigInt(json.sequence);
}

async function fundViaFriendbot(publicKeyG) {
  const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKeyG)}`);
  const json = await res.json();
  if (!res.ok) {
    throw new Error(`Friendbot failed (${res.status}): ${JSON.stringify(json)}`);
  }
  return {
    hash: json.hash,
    ledger: json.ledger,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${json.hash}`,
  };
}

async function pollSorobanTx(txHash, maxAttempts = 25) {
  for (let i = 0; i < maxAttempts; i++) {
    const res = await sorobanRpc('getTransaction', { hash: txHash });
    if (res.status === 'SUCCESS') {
      return res;
    }
    if (res.status === 'FAILED') {
      throw new Error(`Soroban tx FAILED (${txHash}): ${JSON.stringify(res)}`);
    }
    await sleep(1500);
  }
  throw new Error(`Timed out waiting for Soroban tx ${txHash}`);
}

/**
 * Simulates a Soroban HostFunction operation, patches footprint + resource fee + auth entries
 * verbatim from Soroban RPC `simulateTransaction`, signs with `sourceKp`, submits, and waits for finality.
 */
async function simulateAndSubmitSorobanOp({
  sourceKp,
  buildOpWithAuth,
  label,
}) {
  const seq = (await fetchAccountSequence(sourceKp.publicKey)) + 1n;

  // Step 1: Build unsigned simulation envelope with empty auth
  const simTxBody = buildTransactionBodyXdr({
    sourceG: sourceKp.publicKey,
    feeStroops: 100,
    sequence: seq,
    operations: [buildOpWithAuth([])],
  });
  const simEnv = signTransactionEnvelope(simTxBody, TESTNET_NETWORK_PASSPHRASE, []);
  const sim = await sorobanRpc('simulateTransaction', {
    transaction: simEnv.envelopeXdrBase64,
  });

  if (sim.error) {
    throw new Error(`Simulation failed for ${label}: ${sim.error}`);
  }

  const txDataBytes = Buffer.from(sim.transactionData, 'base64');
  const minResourceFee = Number(sim.minResourceFee ?? '0');
  const totalFee = 10_000 + minResourceFee;

  // Extract simulated auth entries (for sourceAccount invoker these use SOROBAN_CREDENTIALS_SOURCE_ACCOUNT)
  const rawAuthB64 = sim.results?.[0]?.auth ?? [];
  const authBuffers = rawAuthB64.map((b64) => Buffer.from(b64, 'base64'));

  // Step 2: Rebuild transaction with simulated auth + SorobanTransactionData + fee, then sign
  const finalTxBody = buildTransactionBodyXdr({
    sourceG: sourceKp.publicKey,
    feeStroops: totalFee,
    sequence: seq,
    operations: [buildOpWithAuth(authBuffers)],
    sorobanTransactionDataXdr: txDataBytes,
  });
  const signed = signTransactionEnvelope(finalTxBody, TESTNET_NETWORK_PASSPHRASE, [sourceKp]);

  const sendRes = await sorobanRpc('sendTransaction', {
    transaction: signed.envelopeXdrBase64,
  });
  if (sendRes.status === 'ERROR') {
    throw new Error(`sendTransaction ERROR for ${label}: ${JSON.stringify(sendRes)}`);
  }

  const finalized = await pollSorobanTx(sendRes.hash);
  return {
    label,
    txHash: sendRes.hash,
    ledger: finalized.ledger,
    feeStroops: totalFee,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${sendRes.hash}`,
    simReturnValueXdr: sim.results?.[0]?.xdr ?? null,
  };
}

async function submitHorizonTx({ sourceKp, operations, memoHash32, label }) {
  const seq = (await fetchAccountSequence(sourceKp.publicKey)) + 1n;
  const txBody = buildTransactionBodyXdr({
    sourceG: sourceKp.publicKey,
    feeStroops: 1000 * operations.length,
    sequence: seq,
    operations,
    memoHash32,
  });
  const signed = signTransactionEnvelope(txBody, TESTNET_NETWORK_PASSPHRASE, [sourceKp]);

  const body = new URLSearchParams({ tx: signed.envelopeXdrBase64 });
  const res = await fetch(`${HORIZON_URL}/transactions`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
  });
  const json = await res.json();
  if (!res.ok) {
    throw new Error(`Horizon submit failed for ${label} (${res.status}): ${JSON.stringify(json)}`);
  }
  return {
    label,
    txHash: json.hash,
    ledger: json.ledger,
    explorerUrl: `https://stellar.expert/explorer/testnet/tx/${json.hash}`,
  };
}

async function main() {
  console.log('=== StellarGate x402 Policy Guard — LIVE Stellar Testnet Proof Runner ===');

  const health = await sorobanRpc('getHealth');
  console.log(`Soroban Testnet RPC healthy @ ledger ${health.latestLedger}`);

  // 1. Ephemeral RAM-only keypairs (secrets never leave memory!)
  const ownerKp = generateEphemeralStellarKeypair();
  const agentKp = generateEphemeralStellarKeypair();
  const merchantKp = generateEphemeralStellarKeypair();
  const attackerKp = generateEphemeralStellarKeypair();

  console.log(`Owner    (ephemeral public): ${ownerKp.publicKey}`);
  console.log(`Agent    (ephemeral public): ${agentKp.publicKey}`);
  console.log(`Merchant (ephemeral public): ${merchantKp.publicKey}`);

  // 2. Fund accounts on Testnet via Friendbot
  const [ownerFund, agentFund, merchantFund] = await Promise.all([
    fundViaFriendbot(ownerKp.publicKey),
    fundViaFriendbot(agentKp.publicKey),
    fundViaFriendbot(merchantKp.publicKey),
  ]);
  console.log(`Friendbot funded 3 ephemeral accounts (owner tx: ${ownerFund.hash.slice(0, 12)}...)`);

  const transactions = [
    { step: 'friendbot_fund_owner', ...ownerFund },
    { step: 'friendbot_fund_agent', ...agentFund },
    { step: 'friendbot_fund_merchant', ...merchantFund },
  ];

  let wasmSha256Hex = null;
  let wasmBytesLen = 0;
  let contractId = null;
  let attackSimulationProof = null;
  let onChainReceiptLedger = health.latestLedger;

  // 3. Upload & deploy compiled Soroban WASM if present
  if (fs.existsSync(WASM_PATH)) {
    const wasmBytes = fs.readFileSync(WASM_PATH);
    wasmBytesLen = wasmBytes.length;
    wasmSha256Hex = sha256Hex(wasmBytes);
    const wasmHashBuf = Buffer.from(wasmSha256Hex, 'hex');
    console.log(`Loaded compiled Protocol 30 WASM (${wasmBytesLen} bytes, sha256=${wasmSha256Hex})`);

    // 3a. Upload Contract WASM
    const uploadRes = await simulateAndSubmitSorobanOp({
      sourceKp: ownerKp,
      label: 'soroban_upload_wasm',
      buildOpWithAuth: () => buildUploadWasmOpXdr(wasmBytes),
    });
    console.log(`Uploaded WASM on Testnet -> tx ${uploadRes.txHash}`);
    transactions.push({ step: 'soroban_upload_wasm', ...uploadRes });

    // 3b. Deploy PolicyGuard Contract Instance
    const salt32 = crypto.randomBytes(32);
    contractId = deriveContractIdFromAddress(
      TESTNET_NETWORK_PASSPHRASE,
      ownerKp.publicKey,
      salt32,
    );
    const deployRes = await simulateAndSubmitSorobanOp({
      sourceKp: ownerKp,
      label: 'soroban_deploy_policy_guard',
      buildOpWithAuth: (auth) =>
        buildCreateContractOpXdr(ownerKp.publicKey, salt32, wasmHashBuf, auth),
    });
    console.log(`Deployed PolicyGuard Contract ID: ${contractId} -> tx ${deployRes.txHash}`);
    transactions.push({ step: 'soroban_deploy_policy_guard', ...deployRes });

    // 3c. Invoke `init_policy` (owner-authorized)
    const expiresAtLedger = deployRes.ledger + 100_000;
    const initArgs = [
      ScVal.address(ownerKp.publicKey),
      ScVal.address(agentKp.publicKey),
      ScVal.i128(50_000_000n), // 5.0 XLM per-tx cap
      ScVal.i128(150_000_000n), // 15.0 XLM window cap
      ScVal.u32(17_280), // ~24h window
      ScVal.u32(expiresAtLedger),
      ScVal.vec([ScVal.address(merchantKp.publicKey)]),
    ];
    const initRes = await simulateAndSubmitSorobanOp({
      sourceKp: ownerKp,
      label: 'soroban_init_policy',
      buildOpWithAuth: (auth) =>
        buildInvokeContractOpXdr(contractId, 'init_policy', initArgs, auth),
    });
    console.log(`Invoked init_policy -> tx ${initRes.txHash}`);
    transactions.push({ step: 'soroban_init_policy', ...initRes });

    // 3d. Build x402 challenge & invoke `authorize_payment` (agent-authorized, 0.5 XLM)
    const x402Header = encodePaymentRequiredHeader({
      network: 'stellar:testnet',
      payTo: merchantKp.publicKey,
      amountStroops: 5_000_000n,
      resourceUrl: 'https://x402.stellargate.dev/v1/testnet-oracle',
      description: 'Live Testnet x402 authorized micropayment',
      validUntilLedger: expiresAtLedger,
      idempotencyKey: `testnet-live-${deployRes.ledger}`,
    });
    const x402Challenge = parseX402Challenge(x402Header);
    const challengeHash32 = Buffer.from(x402Challenge.challengeHash, 'hex');

    const authArgs = [
      ScVal.address(agentKp.publicKey),
      ScVal.address(merchantKp.publicKey),
      ScVal.i128(5_000_000n),
      ScVal.u64(0n),
      ScVal.bytes(challengeHash32),
    ];
    const authRes = await simulateAndSubmitSorobanOp({
      sourceKp: agentKp,
      label: 'soroban_authorize_payment',
      buildOpWithAuth: (auth) =>
        buildInvokeContractOpXdr(contractId, 'authorize_payment', authArgs, auth),
    });
    onChainReceiptLedger = authRes.ledger;
    console.log(`Invoked authorize_payment (0.5 XLM) -> tx ${authRes.txHash} @ ledger ${authRes.ledger}`);
    transactions.push({ step: 'soroban_authorize_payment', ...authRes });

    // 3e. Simulate prompt-injection attack (25 XLM to unauthorized attacker wallet) on LIVE Testnet VM
    const agentSeq = (await fetchAccountSequence(agentKp.publicKey)) + 1n;
    const attackSimTx = buildTransactionBodyXdr({
      sourceG: agentKp.publicKey,
      feeStroops: 100,
      sequence: agentSeq,
      operations: [
        buildInvokeContractOpXdr(
          contractId,
          'preview_authorize',
          [
            ScVal.address(agentKp.publicKey),
            ScVal.address(attackerKp.publicKey),
            ScVal.i128(250_000_000n),
            ScVal.u64(1n),
            ScVal.bytes(challengeHash32),
          ],
          [],
        ),
      ],
    });
    const attackEnv = signTransactionEnvelope(attackSimTx, TESTNET_NETWORK_PASSPHRASE, []);
    const attackSim = await sorobanRpc('simulateTransaction', {
      transaction: attackEnv.envelopeXdrBase64,
    });
    attackSimulationProof = {
      attackScenario: 'Prompt-injected 25.0 XLM drain to non-allowlisted attacker address',
      expectedPolicyError: 'Error(Contract, #9) [RecipientNotAllowed]',
      sorobanRpcError: attackSim.error ?? 'UNEXPECTED_SUCCESS',
      blockedOnChain: typeof attackSim.error === 'string' && attackSim.error.includes('#9'),
    };
    console.log(`Live Soroban VM Attack Simulation Result: ${attackSimulationProof.sorobanRpcError}`);

    // 3f. Invoke `revoke_session` (owner emergency kill-switch) on LIVE Testnet
    const revokeRes = await simulateAndSubmitSorobanOp({
      sourceKp: ownerKp,
      label: 'soroban_revoke_session',
      buildOpWithAuth: (auth) =>
        buildInvokeContractOpXdr(
          contractId,
          'revoke_session',
          [ScVal.address(ownerKp.publicKey), ScVal.address(agentKp.publicKey)],
          auth,
        ),
    });
    console.log(`Invoked revoke_session (Emergency Kill-Switch) -> tx ${revokeRes.txHash}`);
    transactions.push({ step: 'soroban_revoke_session', ...revokeRes });

    // 3g. Settle matching 0.5 XLM x402 Payment on Horizon Testnet anchored with MemoHash = receiptHash!
    const canonicalReceiptHash = computeCanonicalReceiptHash(
      0n,
      5_000_000n,
      onChainReceiptLedger,
      x402Challenge.challengeHash,
    );
    const paymentRes = await submitHorizonTx({
      sourceKp: agentKp,
      label: 'horizon_x402_payment_settlement',
      memoHash32: Buffer.from(canonicalReceiptHash, 'hex'),
      operations: [
        buildManageDataOpXdr(
          'stellargate_contract',
          Buffer.from(contractId, 'ascii'),
        ),
        buildPaymentOpXdr(merchantKp.publicKey, 5_000_000n),
      ],
    });
    console.log(`Settled Horizon x402 Payment (0.5 XLM, MemoHash=receiptHash) -> tx ${paymentRes.txHash}`);
    transactions.push({ step: 'horizon_x402_payment_settlement', ...paymentRes });

    const proofDoc = redactDeep({
      schemaVersion: '1.0.0',
      generatedAtUtc: new Date().toISOString(),
      network: 'stellar:testnet',
      networkPassphrase: TESTNET_NETWORK_PASSPHRASE,
      sorobanRpcUrl: SOROBAN_RPC_URL,
      horizonUrl: HORIZON_URL,
      protocolVersion: 30,
      wasmArtifact: {
        file: 'contracts/policy_guard/target/wasm32v1-none/release/stellargate_policy_guard.wasm',
        bytes: wasmBytesLen,
        sha256: wasmSha256Hex,
      },
      contractId,
      contractExplorerUrl: `https://stellar.expert/explorer/testnet/contract/${contractId}`,
      ephemeralPublicAccounts: {
        owner: ownerKp.publicKey,
        agent: agentKp.publicKey,
        merchant: merchantKp.publicKey,
        attackerBlocked: attackerKp.publicKey,
        secretKeyHandling: 'RAM-only ephemeral Ed25519 signers; zero secret seeds persisted or logged',
      },
      authorizedMicropayment: {
        amountStroops: '5000000',
        amountFormatted: formatStroops(5_000_000n),
        nonce: '0',
        ledger: onChainReceiptLedger,
        x402ChallengeHash: x402Challenge.challengeHash,
        canonicalReceiptHash,
      },
      attackSimulationProof,
      transactions,
    });

    const jsonText = `${JSON.stringify(proofDoc, null, 2)}\n`;
    assertZeroLeak(jsonText);
    fs.mkdirSync(path.dirname(PROOF_OUT_PATH), { recursive: true });
    fs.writeFileSync(PROOF_OUT_PATH, jsonText, 'utf8');
    console.log(`\nWrote verified live Testnet proof -> ${PROOF_OUT_PATH}`);
  } else {
    throw new Error(`Compiled WASM not found at ${WASM_PATH}. Build contract first.`);
  }
}

main().catch((err) => {
  console.error('Testnet proof error:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
