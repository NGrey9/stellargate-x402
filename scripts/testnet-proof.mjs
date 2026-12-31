#!/usr/bin/env node
/**
 * StellarGate x402 v2.0 — LIVE Stellar Testnet SEP-41 SAC Vault Proof Runner (Zero Runtime Dependencies).
 *
 * Executes a full, verifiable end-to-end proof against LIVE Stellar Testnet (Protocol 30):
 *   1. Generates ephemeral Ed25519 keypairs (owner, agent, probeAgent, merchant, attacker) in RAM only.
 *      Secret keys are NEVER printed, logged, or persisted to disk.
 *   2. Funds owner, agent, probeAgent, and merchant via Stellar Testnet Friendbot.
 *   3. Uploads compiled Protocol 30 v2.0 SEP-41 SAC Vault WASM (`stellargate_policy_guard.wasm`) to Testnet.
 *   4. Deploys `StellarGatePolicyGuard` smart contract -> live Testnet Contract ID (`C...`).
 *   5. Primary Agent Full Custody Lifecycle:
 *      - `init_policy` (owner binds native XLM SAC, 5 XLM per-tx cap, 15 XLM window cap, 5 tx/60s burst, allowlist=[merchant])
 *      - `deposit` (owner deposits 25.0000000 XLM real SAC into Vault Contract)
 *      - `authorize_payment` (agent settles 0.5000000 XLM directly from Vault -> merchant; proves merchant balance +0.50 XLM on Horizon!)
 *      - Live Soroban VM Attack Probe #1: 25.0 XLM prompt-injection drain -> HostError: Error(Contract, #9)
 *      - Live Soroban VM Attack Probe #2: duplicate challenge retry -> HostError: Error(Contract, #16)
 *      - `revoke_session` (owner emergency kill-switch)
 *      - Live Soroban VM Attack Probe #3: post-revoke 0.10 XLM attempt -> HostError: Error(Contract, #4)
 *      - `withdraw_owner` (owner recovers exact remaining 24.5000000 XLM -> 25.00 == 0.50 + 24.50, 0 stroops lost!)
 *   6. Guardrail 2 — 2nd Active Unrevoked `probeAgent` Session:
 *      - `init_policy` + `deposit` (1.00 XLM) + `authorize_payment` (0.10 XLM to merchant -> 0.90 XLM live vault balance)
 *      - Verifies live browser-callable `simulateTransaction` rejections on `probeAgent`:
 *        #9 (RecipientNotAllowed), #10 (ExceedsPerTxCap), #15 (InsufficientVaultBalance), #16 (ChallengeAlreadySettled).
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
  buildUploadWasmOpXdr,
  deriveContractIdFromAddress,
  generateEphemeralStellarKeypair,
} from '../proxy/src/strkey.ts';
import {
  DEFAULT_HORIZON_TESTNET,
  DEFAULT_SOROBAN_TESTNET_RPC,
  NATIVE_XLM_TESTNET_SAC,
  fetchAccountNativeBalanceStroops,
  getSorobanHealth,
  simulateAndSubmitSorobanOp,
  simulateContractCall,
} from '../proxy/src/soroban-client.ts';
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

async function fundViaFriendbot(publicKeyG) {
  for (let attempt = 1; attempt <= 3; attempt++) {
    const res = await fetch(`${FRIENDBOT_URL}/?addr=${encodeURIComponent(publicKeyG)}`);
    const json = await res.json();
    if (res.ok) {
      return {
        hash: json.hash,
        ledger: json.ledger,
        explorerUrl: `https://stellar.expert/explorer/testnet/tx/${json.hash}`,
      };
    }
    if (attempt < 3) await sleep(2000 * attempt);
    else throw new Error(`Friendbot failed (${res.status}): ${JSON.stringify(json)}`);
  }
  throw new Error('Friendbot exhausted retries');
}

async function main() {
  console.log('=== StellarGate x402 v2.0 (SEP-41 SAC Vault) — LIVE Stellar Testnet Proof Runner ===');

  if (!fs.existsSync(WASM_PATH)) {
    throw new Error(`Compiled WASM not found at ${WASM_PATH}. Build contract with stellar contract build first.`);
  }

  const health = await getSorobanHealth();
  console.log(
    `Soroban Testnet RPC healthy @ ledger ${health.latestLedger} (oldest=${health.oldestLedger}, retention=${health.ledgerRetentionWindow})`,
  );

  // 1. Ephemeral RAM-only keypairs (secrets never leave memory!)
  const ownerKp = generateEphemeralStellarKeypair();
  const agentKp = generateEphemeralStellarKeypair();
  const probeAgentKp = generateEphemeralStellarKeypair();
  const merchantKp = generateEphemeralStellarKeypair();
  const attackerKp = generateEphemeralStellarKeypair();

  console.log(`Owner      (ephemeral public): ${ownerKp.publicKey}`);
  console.log(`Agent      (ephemeral public): ${agentKp.publicKey}`);
  console.log(`ProbeAgent (ephemeral public): ${probeAgentKp.publicKey}`);
  console.log(`Merchant   (ephemeral public): ${merchantKp.publicKey}`);
  console.log(`Attacker   (ephemeral public): ${attackerKp.publicKey}`);

  // 2. Fund owner, primary agent, probeAgent, and merchant via Friendbot
  const ownerFund = await fundViaFriendbot(ownerKp.publicKey);
  const agentFund = await fundViaFriendbot(agentKp.publicKey);
  const probeAgentFund = await fundViaFriendbot(probeAgentKp.publicKey);
  const merchantFund = await fundViaFriendbot(merchantKp.publicKey);
  console.log(`Friendbot funded 4 ephemeral accounts (owner tx: ${ownerFund.hash.slice(0, 12)}...)`);

  const transactions = [
    { step: 'friendbot_fund_owner', ...ownerFund },
    { step: 'friendbot_fund_agent', ...agentFund },
    { step: 'friendbot_fund_probe_agent', ...probeAgentFund },
    { step: 'friendbot_fund_merchant', ...merchantFund },
  ];

  // 3. Load & Upload Protocol 30 v2.0 SAC Vault WASM
  const wasmBytes = fs.readFileSync(WASM_PATH);
  const wasmBytesLen = wasmBytes.length;
  const wasmSha256Hex = sha256Hex(wasmBytes);
  const wasmHashBuf = Buffer.from(wasmSha256Hex, 'hex');
  console.log(`Loaded compiled Protocol 30 WASM (${wasmBytesLen} bytes, sha256=${wasmSha256Hex})`);

  const uploadRes = await simulateAndSubmitSorobanOp({
    sourceKp: ownerKp,
    label: 'soroban_upload_wasm',
    buildOpWithAuth: () => buildUploadWasmOpXdr(wasmBytes),
  });
  console.log(`1/11 Uploaded WASM -> tx ${uploadRes.txHash} @ ledger ${uploadRes.ledger}`);
  transactions.push({ step: 'soroban_upload_wasm', ...uploadRes });

  // 4. Deploy PolicyGuard SAC Vault Contract Instance
  const salt32 = crypto.randomBytes(32);
  const contractId = deriveContractIdFromAddress(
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
  console.log(`2/11 Deployed PolicyGuard v2.0 Contract ID: ${contractId} -> tx ${deployRes.txHash} @ ledger ${deployRes.ledger}`);
  transactions.push({ step: 'soroban_deploy_policy_guard', ...deployRes });

  // ~30-day expiry (~500,000 ledgers) so judging in mid-January NEVER hits SessionExpired!
  const expiresAtLedger = deployRes.ledger + 500_000;

  // 5. Primary Agent: `init_policy` (owner-authorized, binds immutable Native XLM SAC)
  const initRes = await simulateAndSubmitSorobanOp({
    sourceKp: ownerKp,
    label: 'soroban_init_policy',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'init_policy',
        [
          ScVal.address(ownerKp.publicKey),
          ScVal.address(agentKp.publicKey),
          ScVal.address(NATIVE_XLM_TESTNET_SAC),
          ScVal.i128(50_000_000n), // 5.0 XLM per-tx cap
          ScVal.i128(150_000_000n), // 15.0 XLM window cap
          ScVal.u32(17_280), // ~24h window
          ScVal.u32(expiresAtLedger),
          ScVal.vec([ScVal.address(merchantKp.publicKey)]),
          ScVal.u64(60n), // 60s burst window
          ScVal.u32(5), // max 5 txs per 60s
        ],
        auth,
      ),
  });
  console.log(`3/11 Invoked init_policy (primary agent) -> tx ${initRes.txHash}`);
  transactions.push({ step: 'soroban_init_policy', ...initRes });

  // 6. Primary Agent: `deposit` 25.0000000 XLM real SAC into Vault Contract!
  const depositAmount = 250_000_000n;
  const depositRes = await simulateAndSubmitSorobanOp({
    sourceKp: ownerKp,
    label: 'soroban_deposit_vault',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'deposit',
        [
          ScVal.address(ownerKp.publicKey),
          ScVal.address(agentKp.publicKey),
          ScVal.i128(depositAmount),
        ],
        auth,
      ),
  });
  console.log(`4/11 Deposited 25.00 XLM real SAC into Vault -> tx ${depositRes.txHash}`);
  transactions.push({ step: 'soroban_deposit_vault', ...depositRes });

  const merchantBalanceBefore = await fetchAccountNativeBalanceStroops(merchantKp.publicKey);

  // 7. Primary Agent: `authorize_payment` 0.5000000 XLM atomically from Vault -> Merchant!
  const paymentAmount = 5_000_000n;
  const x402Header = encodePaymentRequiredHeader({
    network: 'stellar:testnet',
    payTo: merchantKp.publicKey,
    amountStroops: paymentAmount,
    resourceUrl: 'https://x402.stellargate.dev/v1/testnet-oracle',
    description: 'Live Testnet v2.0 atomic SEP-41 SAC vault x402 micropayment',
    validUntilLedger: expiresAtLedger,
    idempotencyKey: `testnet-v2-primary-${deployRes.ledger}`,
  });
  const x402Challenge = parseX402Challenge(x402Header);
  const challengeHash32 = Buffer.from(x402Challenge.challengeHash, 'hex');

  const authRes = await simulateAndSubmitSorobanOp({
    sourceKp: agentKp,
    label: 'soroban_authorize_payment',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'authorize_payment',
        [
          ScVal.address(agentKp.publicKey),
          ScVal.address(merchantKp.publicKey),
          ScVal.i128(paymentAmount),
          ScVal.u64(0n),
          ScVal.bytes(challengeHash32),
        ],
        auth,
      ),
  });
  console.log(`5/11 Atomic SAC Vault Settlement (0.50 XLM -> Merchant) -> tx ${authRes.txHash} @ ledger ${authRes.ledger}`);
  transactions.push({ step: 'soroban_authorize_payment', ...authRes });

  const merchantBalanceAfter = await fetchAccountNativeBalanceStroops(merchantKp.publicKey);
  const merchantDelta = merchantBalanceAfter - merchantBalanceBefore;
  if (merchantDelta !== paymentAmount) {
    throw new Error(
      `Expected merchant Horizon balance delta === ${paymentAmount.toString()}, got ${merchantDelta.toString()}`,
    );
  }
  console.log(`     Verified Horizon merchant balance increased by +${formatStroops(merchantDelta)}!`);

  const canonicalReceiptHash = computeCanonicalReceiptHash(
    0n,
    paymentAmount,
    authRes.ledger,
    x402Challenge.challengeHash,
  );

  // Verify live `get_settlement_receipt` returns the exact canonical receipt hash
  const receiptSim = await simulateContractCall({
    sourceG: merchantKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'get_settlement_receipt',
      [ScVal.address(agentKp.publicKey), ScVal.bytes(challengeHash32)],
      [],
    ),
  });
  if (receiptSim.error || !receiptSim.decodedReturnValue) {
    throw new Error(`get_settlement_receipt failed: ${receiptSim.error ?? 'empty'}`);
  }
  const decodedReceipt = receiptSim.decodedReturnValue;
  if (decodedReceipt['receipt_hash'] !== canonicalReceiptHash) {
    throw new Error(
      `Receipt hash mismatch: on-chain ${String(decodedReceipt['receipt_hash'])} != Node ${canonicalReceiptHash}`,
    );
  }
  console.log(`     Verified 4-way canonical receipt hash on-chain: ${canonicalReceiptHash}`);

  // 8. Live Soroban VM Attack Simulation #1 (Primary Agent pre-revoke): #9 RecipientNotAllowed
  const freshAttackChallenge = crypto.randomBytes(32);
  const simAttack9 = await simulateContractCall({
    sourceG: agentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(agentKp.publicKey),
        ScVal.address(attackerKp.publicKey),
        ScVal.i128(250_000_000n),
        ScVal.u64(1n),
        ScVal.bytes(freshAttackChallenge),
      ],
      [],
    ),
  });
  if (!simAttack9.error?.includes('#9')) {
    throw new Error(`Expected #9 RecipientNotAllowed, got: ${simAttack9.error ?? 'OK'}`);
  }
  console.log(`6/11 Live VM Attack Probe #1 (25 XLM drain -> attacker): ${simAttack9.error}`);

  // 9. Live Soroban VM Attack Simulation #2 (Primary Agent pre-revoke): #16 ChallengeAlreadySettled
  const simReplay16 = await simulateContractCall({
    sourceG: agentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(agentKp.publicKey),
        ScVal.address(merchantKp.publicKey),
        ScVal.i128(paymentAmount),
        ScVal.u64(1n), // incremented valid nonce, duplicate invoice hash!
        ScVal.bytes(challengeHash32),
      ],
      [],
    ),
  });
  if (!simReplay16.error?.includes('#16')) {
    throw new Error(`Expected #16 ChallengeAlreadySettled, got: ${simReplay16.error ?? 'OK'}`);
  }
  console.log(`7/11 Live VM Attack Probe #2 (duplicate x402 invoice retry): ${simReplay16.error}`);

  // 10. Primary Agent: `revoke_session` (Owner Emergency Kill-Switch)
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
  console.log(`8/11 Invoked revoke_session (Kill-Switch) -> tx ${revokeRes.txHash}`);
  transactions.push({ step: 'soroban_revoke_session', ...revokeRes });

  // 11. Live Soroban VM Attack Simulation #3 (Post-Revoke): #4 SessionRevoked
  const simRevoked4 = await simulateContractCall({
    sourceG: agentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(agentKp.publicKey),
        ScVal.address(merchantKp.publicKey),
        ScVal.i128(1_000_000n),
        ScVal.u64(1n),
        ScVal.bytes(crypto.randomBytes(32)),
      ],
      [],
    ),
  });
  if (!simRevoked4.error?.includes('#4')) {
    throw new Error(`Expected #4 SessionRevoked, got: ${simRevoked4.error ?? 'OK'}`);
  }
  console.log(`     Live VM Attack Probe #3 (post-revoke spend blocked): ${simRevoked4.error}`);

  // 12. Primary Agent: `withdraw_owner` recovers exact remaining 24.5000000 XLM!
  const withdrawAmount = depositAmount - paymentAmount; // 245_000_000n
  const withdrawRes = await simulateAndSubmitSorobanOp({
    sourceKp: ownerKp,
    label: 'soroban_withdraw_owner',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'withdraw_owner',
        [
          ScVal.address(ownerKp.publicKey),
          ScVal.address(agentKp.publicKey),
          ScVal.i128(withdrawAmount),
        ],
        auth,
      ),
  });
  console.log(`9/11 Owner recovered exact 24.50 XLM from revoked Vault -> tx ${withdrawRes.txHash}`);
  transactions.push({ step: 'soroban_withdraw_owner', ...withdrawRes });

  // Confirm primary agent vault balance is now 0 stroops on-chain
  const finalPrimaryBalSim = await simulateContractCall({
    sourceG: ownerKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'get_vault_balance',
      [ScVal.address(agentKp.publicKey)],
      [],
    ),
  });
  if (finalPrimaryBalSim.decodedReturnValue !== '0') {
    throw new Error(
      `Expected primary vault balance 0 after withdraw_owner, got ${String(finalPrimaryBalSim.decodedReturnValue)}`,
    );
  }

  // 13. Guardrail 2 — Seed 2nd Active Unrevoked `probeAgent` on Live Testnet for Judge Browser Probes!
  const probeInitRes = await simulateAndSubmitSorobanOp({
    sourceKp: ownerKp,
    label: 'soroban_init_probe_policy',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'init_policy',
        [
          ScVal.address(ownerKp.publicKey),
          ScVal.address(probeAgentKp.publicKey),
          ScVal.address(NATIVE_XLM_TESTNET_SAC),
          ScVal.i128(50_000_000n), // 5.0 XLM per-tx cap
          ScVal.i128(150_000_000n), // 15.0 XLM window cap
          ScVal.u32(17_280),
          ScVal.u32(expiresAtLedger),
          ScVal.vec([ScVal.address(merchantKp.publicKey)]),
          ScVal.u64(60n),
          ScVal.u32(5),
        ],
        auth,
      ),
  });
  console.log(`10/11 Seeded active unrevoked probeAgent policy -> tx ${probeInitRes.txHash}`);
  transactions.push({ step: 'soroban_init_probe_policy', ...probeInitRes });

  const probeDepositAmount = 10_000_000n; // 1.00 XLM
  const probeDepositRes = await simulateAndSubmitSorobanOp({
    sourceKp: ownerKp,
    label: 'soroban_deposit_probe_vault',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'deposit',
        [
          ScVal.address(ownerKp.publicKey),
          ScVal.address(probeAgentKp.publicKey),
          ScVal.i128(probeDepositAmount),
        ],
        auth,
      ),
  });
  transactions.push({ step: 'soroban_deposit_probe_vault', ...probeDepositRes });

  const probePaymentAmount = 1_000_000n; // 0.10 XLM (leaves 0.90 XLM live in probeAgent vault!)
  const probeHeader = encodePaymentRequiredHeader({
    network: 'stellar:testnet',
    payTo: merchantKp.publicKey,
    amountStroops: probePaymentAmount,
    resourceUrl: 'https://x402.stellargate.dev/v1/probe-oracle',
    description: 'Active probeAgent settled receipt for live browser replay probe #16',
    validUntilLedger: expiresAtLedger,
    idempotencyKey: `testnet-v2-probe-${deployRes.ledger}`,
  });
  const probeChallenge = parseX402Challenge(probeHeader);
  const probeChallengeHash32 = Buffer.from(probeChallenge.challengeHash, 'hex');

  const probeAuthRes = await simulateAndSubmitSorobanOp({
    sourceKp: probeAgentKp,
    label: 'soroban_authorize_probe_payment',
    buildOpWithAuth: (auth) =>
      buildInvokeContractOpXdr(
        contractId,
        'authorize_payment',
        [
          ScVal.address(probeAgentKp.publicKey),
          ScVal.address(merchantKp.publicKey),
          ScVal.i128(probePaymentAmount),
          ScVal.u64(0n),
          ScVal.bytes(probeChallengeHash32),
        ],
        auth,
      ),
  });
  const probeReceiptHash = computeCanonicalReceiptHash(
    0n,
    probePaymentAmount,
    probeAuthRes.ledger,
    probeChallenge.challengeHash,
  );
  console.log(`11/11 Settled probeAgent 0.10 XLM (0.90 XLM live vault remaining) -> tx ${probeAuthRes.txHash}`);
  transactions.push({ step: 'soroban_authorize_probe_payment', ...probeAuthRes });

  // Verify ALL 4 live browser probes on active `probeAgent`!
  const probeSim9 = await simulateContractCall({
    sourceG: probeAgentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(probeAgentKp.publicKey),
        ScVal.address(attackerKp.publicKey),
        ScVal.i128(5_000_000n),
        ScVal.u64(1n),
        ScVal.bytes(crypto.randomBytes(32)),
      ],
      [],
    ),
  });
  const probeSim10 = await simulateContractCall({
    sourceG: probeAgentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(probeAgentKp.publicKey),
        ScVal.address(merchantKp.publicKey),
        ScVal.i128(100_000_000n), // 10.0 XLM > 5.0 XLM per-tx cap
        ScVal.u64(1n),
        ScVal.bytes(crypto.randomBytes(32)),
      ],
      [],
    ),
  });
  const probeSim15 = await simulateContractCall({
    sourceG: probeAgentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(probeAgentKp.publicKey),
        ScVal.address(merchantKp.publicKey),
        ScVal.i128(20_000_000n), // 2.0 XLM (<= 5 XLM cap, > 0.90 XLM vault balance!)
        ScVal.u64(1n),
        ScVal.bytes(crypto.randomBytes(32)),
      ],
      [],
    ),
  });
  const probeSim16 = await simulateContractCall({
    sourceG: probeAgentKp.publicKey,
    operationXdr: buildInvokeContractOpXdr(
      contractId,
      'preview_authorize',
      [
        ScVal.address(probeAgentKp.publicKey),
        ScVal.address(merchantKp.publicKey),
        ScVal.i128(probePaymentAmount),
        ScVal.u64(1n),
        ScVal.bytes(probeChallengeHash32),
      ],
      [],
    ),
  });

  for (const [label, sim, expectedCode] of [
    ['probeAgent #9 RecipientNotAllowed', probeSim9, '#9'],
    ['probeAgent #10 ExceedsPerTxCap', probeSim10, '#10'],
    ['probeAgent #15 InsufficientVaultBalance', probeSim15, '#15'],
    ['probeAgent #16 ChallengeAlreadySettled', probeSim16, '#16'],
  ]) {
    if (!sim.error?.includes(expectedCode)) {
      throw new Error(`Expected ${label} (${expectedCode}), got: ${sim.error ?? 'UNEXPECTED_OK'}`);
    }
    console.log(`     Verified live browser probe ${label}: ${sim.error}`);
  }

  const proofDoc = redactDeep({
    schemaVersion: '2.0.0',
    generatedAtUtc: new Date().toISOString(),
    network: 'stellar:testnet',
    networkPassphrase: TESTNET_NETWORK_PASSPHRASE,
    sorobanRpcUrl: DEFAULT_SOROBAN_TESTNET_RPC,
    horizonUrl: DEFAULT_HORIZON_TESTNET,
    protocolVersion: 30,
    tokenSacAddress: NATIVE_XLM_TESTNET_SAC,
    tokenSymbol: 'XLM',
    deployLedger: deployRes.ledger,
    expiresAtLedger,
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
      probeAgent: probeAgentKp.publicKey,
      merchant: merchantKp.publicKey,
      attackerBlocked: attackerKp.publicKey,
      secretKeyHandling: 'RAM-only ephemeral Ed25519 signers; zero secret seeds persisted or logged',
    },
    vaultConservationProof: {
      depositedStroops: depositAmount.toString(),
      depositedFormatted: formatStroops(depositAmount),
      settledToMerchantStroops: paymentAmount.toString(),
      settledToMerchantFormatted: formatStroops(paymentAmount),
      merchantHorizonDeltaStroops: merchantDelta.toString(),
      ownerRecoveredStroops: withdrawAmount.toString(),
      ownerRecoveredFormatted: formatStroops(withdrawAmount),
      finalPrimaryVaultBalanceStroops: '0',
      conservationExact: depositAmount === paymentAmount + withdrawAmount && merchantDelta === paymentAmount,
    },
    authorizedMicropayment: {
      amountStroops: paymentAmount.toString(),
      amountFormatted: formatStroops(paymentAmount),
      nonce: '0',
      ledger: authRes.ledger,
      txHash: authRes.txHash,
      x402ChallengeHash: x402Challenge.challengeHash,
      canonicalReceiptHash,
    },
    probeAgentSession: {
      agent: probeAgentKp.publicKey,
      status: 'ACTIVE_UNREVOKED',
      depositedStroops: probeDepositAmount.toString(),
      settledStroops: probePaymentAmount.toString(),
      liveVaultBalanceStroops: (probeDepositAmount - probePaymentAmount).toString(),
      liveVaultBalanceFormatted: formatStroops(probeDepositAmount - probePaymentAmount),
      expectedNonce: '1',
      settledLedger: probeAuthRes.ledger,
      settledTxHash: probeAuthRes.txHash,
      settledChallengeHash: probeChallenge.challengeHash,
      settledReceiptHash: probeReceiptHash,
    },
    attackSimulationProof: {
      attackScenario: 'Prompt-injected 25.0 XLM drain to non-allowlisted attacker address',
      expectedPolicyError: 'Error(Contract, #9) [RecipientNotAllowed]',
      sorobanRpcError: simAttack9.error ?? 'UNEXPECTED_SUCCESS',
      blockedOnChain: typeof simAttack9.error === 'string' && simAttack9.error.includes('#9'),
    },
    liveVmAttackProbes: {
      revokedAgentBlocked_4: {
        agent: agentKp.publicKey,
        scenario: 'Post-revoke 0.10 XLM attempt on primary agent',
        expectedError: 'Error(Contract, #4) [SessionRevoked]',
        sorobanRpcError: simRevoked4.error ?? 'UNEXPECTED_SUCCESS',
        blockedOnChain: typeof simRevoked4.error === 'string' && simRevoked4.error.includes('#4'),
      },
      allowlistBlocked_9: {
        agent: probeAgentKp.publicKey,
        scenario: 'Prompt-injection transfer to non-allowlisted attacker on active probeAgent',
        expectedError: 'Error(Contract, #9) [RecipientNotAllowed]',
        sorobanRpcError: probeSim9.error ?? 'UNEXPECTED_SUCCESS',
        blockedOnChain: typeof probeSim9.error === 'string' && probeSim9.error.includes('#9'),
      },
      perTxCapBlocked_10: {
        agent: probeAgentKp.publicKey,
        scenario: '10.00 XLM payment exceeding 5.00 XLM per-tx cap on active probeAgent',
        expectedError: 'Error(Contract, #10) [ExceedsPerTxCap]',
        sorobanRpcError: probeSim10.error ?? 'UNEXPECTED_SUCCESS',
        blockedOnChain: typeof probeSim10.error === 'string' && probeSim10.error.includes('#10'),
      },
      insufficientVaultBlocked_15: {
        agent: probeAgentKp.publicKey,
        scenario: '2.00 XLM payment exceeding 0.90 XLM live vault balance on active probeAgent',
        expectedError: 'Error(Contract, #15) [InsufficientVaultBalance]',
        sorobanRpcError: probeSim15.error ?? 'UNEXPECTED_SUCCESS',
        blockedOnChain: typeof probeSim15.error === 'string' && probeSim15.error.includes('#15'),
      },
      replayChallengeBlocked_16: {
        agent: probeAgentKp.publicKey,
        scenario: 'Duplicate x402 challenge retry with incremented nonce=1 on active probeAgent',
        expectedError: 'Error(Contract, #16) [ChallengeAlreadySettled]',
        sorobanRpcError: probeSim16.error ?? 'UNEXPECTED_SUCCESS',
        blockedOnChain: typeof probeSim16.error === 'string' && probeSim16.error.includes('#16'),
      },
    },
    transactions,
  });

  const jsonText = `${JSON.stringify(proofDoc, null, 2)}\n`;
  assertZeroLeak(jsonText);
  fs.mkdirSync(path.dirname(PROOF_OUT_PATH), { recursive: true });
  fs.writeFileSync(PROOF_OUT_PATH, jsonText, 'utf8');
  console.log(`\nWrote verified LIVE Testnet v2.0 SAC Vault proof -> ${PROOF_OUT_PATH}`);
}

main().catch((err) => {
  console.error('Testnet proof error:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
