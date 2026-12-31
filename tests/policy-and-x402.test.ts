import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  I128_MAX,
  STROOPS_PER_XLM,
  canonicalJson,
  checkedAddI128,
  checkedSubI128,
  computeCanonicalReceiptHash,
  formatStroops,
  parseStroopsExact,
  parseXlmToStroops,
} from '../proxy/src/stroops.ts';
import {
  TESTNET_NETWORK_PASSPHRASE,
  ScVal,
  buildPaymentOpXdr,
  buildTransactionBodyXdr,
  decodeContractId,
  decodeEd25519PublicKey,
  deriveContractIdFromAddress,
  encodeContractId,
  encodeEd25519PublicKey,
  encodeEd25519SecretSeed,
  generateEphemeralStellarKeypair,
  isValidContractId,
  isValidStellarPublicKey,
  isValidStellarSecretSeed,
  signTransactionEnvelope,
} from '../proxy/src/strkey.ts';
import {
  decodePaymentHeader,
  encodePaymentRequiredHeader,
  encodePaymentSignatureHeader,
  parseX402Challenge,
} from '../proxy/src/x402.ts';
import { StellarGateLedgerStore } from '../proxy/src/ledger-store.ts';
import { StellarGatePolicyEngine } from '../proxy/src/policy-engine.ts';
import {
  NATIVE_XLM_TESTNET_SAC,
  decodeScValBase64,
  getContractEventsSafe,
  verifyOnChainX402Settlement,
} from '../proxy/src/soroban-client.ts';
import { POLICY_ERROR_CODES } from '../proxy/src/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

// Golden hash locked across Soroban Rust (`contracts/policy_guard/src/test.rs` test_16),
// Node 24 TypeScript (`proxy/src/stroops.ts`), and Browser Workbench (`docs/app.js`)!
const EXPECTED_GOLDEN_RECEIPT_HASH =
  'cdff6dff23bb648a55bb339acc7bdcf32cf5bb91bb0a6dee0c09e6a187bb959d';

function makeFixtureEngine(breakerOverrides?: {
  maxConsecutiveDenials?: number;
  maxRequestsPerWindow?: number;
}) {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  const attacker = generateEphemeralStellarKeypair();
  const store = new StellarGateLedgerStore(':memory:', breakerOverrides);
  const engine = new StellarGatePolicyEngine({
    store,
    network: 'stellar:testnet',
    ssrfOptions: {
      resolveHost: async () => [{ address: '93.184.216.34', family: 4 }],
    },
  });
  engine.initPolicy({
    owner: owner.publicKey,
    agent: agent.publicKey,
    perTxCapStroops: 50_000_000n, // 5.0 XLM
    windowCapStroops: 80_000_000n, // 8.0 XLM
    windowLedgers: 100,
    currentLedger: 6_461_700,
    expiresAtLedger: 6_470_000,
    allowedRecipients: [merchant.publicKey],
  });
  return { engine, store, owner, agent, merchant, attacker };
}

test('01. STROOPS MATH: Exact BigInt conversions (1 XLM = 10_000_000n stroops) and 7-decimal formatting', () => {
  assert.equal(STROOPS_PER_XLM, 10_000_000n);
  assert.equal(parseXlmToStroops('0.5'), 5_000_000n);
  assert.equal(parseXlmToStroops('12.3456789'), 123_456_789n);
  assert.equal(parseXlmToStroops('0.0000001'), 1n);
  assert.equal(formatStroops(5_000_000n), '0.5000000 XLM');
  assert.equal(formatStroops(123_456_789n, 'USDC'), '12.3456789 USDC');
  assert.equal(parseStroopsExact('5000000'), 5_000_000n);
  assert.equal(parseStroopsExact(5_000_000), 5_000_000n);
});

test('02. STROOPS MATH: Strictly rejects floats, >7 decimals, negative values, scientific notation, and i128 overflow', () => {
  assert.throws(() => parseXlmToStroops('1.12345678'), RangeError);
  assert.throws(() => parseXlmToStroops('-1.0'), RangeError);
  assert.throws(() => parseXlmToStroops('1e-7'), RangeError);
  assert.throws(() => parseStroopsExact(0.5), RangeError);
  assert.throws(() => parseStroopsExact(-1n), RangeError);
  assert.throws(() => parseStroopsExact('10.5'), RangeError);
  assert.equal(checkedAddI128(I128_MAX, 1n), null);
  assert.equal(checkedAddI128(I128_MAX - 5n, 5n), I128_MAX);
  assert.equal(checkedSubI128(10n, 4n), 6n);
  assert.equal(canonicalJson({ b: 2n, a: 1 }), '{"a":1,"b":"2"}');
});

test('03. CROSS-STACK 4-WAY PARITY: Canonical 78-byte receipt SHA-256 matches Soroban Rust & LIVE Testnet Soroban VM', () => {
  const golden = computeCanonicalReceiptHash(0n, 5_000_000n, 6_461_706, '42'.repeat(32));
  assert.equal(golden, EXPECTED_GOLDEN_RECEIPT_HASH);

  // Also verify LIVE Stellar Testnet Soroban VM return value from proofs/testnet-proof.json!
  const proofPath = path.join(ROOT_DIR, 'proofs', 'testnet-proof.json');
  assert.ok(fs.existsSync(proofPath), 'Expected proofs/testnet-proof.json from live Testnet proof');
  const proof = JSON.parse(fs.readFileSync(proofPath, 'utf8')) as {
    authorizedMicropayment: {
      nonce: string;
      amountStroops: string;
      ledger: number;
      x402ChallengeHash: string;
      canonicalReceiptHash: string;
    };
    transactions: Array<{ step: string; simReturnValueXdr?: string }>;
  };

  const recomputedLive = computeCanonicalReceiptHash(
    BigInt(proof.authorizedMicropayment.nonce),
    BigInt(proof.authorizedMicropayment.amountStroops),
    proof.authorizedMicropayment.ledger,
    proof.authorizedMicropayment.x402ChallengeHash,
  );
  assert.equal(recomputedLive, proof.authorizedMicropayment.canonicalReceiptHash);

  // Confirm live on-chain Soroban Protocol 30 revoke_session PolicyState XDR embeds the exact 32-byte receipt hash!
  const revokeTx = proof.transactions.find((t) => t.step === 'soroban_revoke_session');
  assert.ok(revokeTx?.simReturnValueXdr, 'Missing live Soroban revoke_session return XDR');
  const rawXdrBytes = Buffer.from(revokeTx.simReturnValueXdr, 'base64');
  assert.ok(
    rawXdrBytes.includes(Buffer.from(recomputedLive, 'hex')),
    'Live Soroban Testnet VM PolicyState.last_receipt_hash must match Node 24 TypeScript receipt hash byte-for-byte!',
  );
});

test('04. STRKEY & XDR: CRC16-XModem validation, Contract ID derivation, Ed25519 envelope signing, and non-leaking toJSON()', () => {
  const kp = generateEphemeralStellarKeypair();
  const dest = generateEphemeralStellarKeypair();
  assert.ok(kp.publicKey.startsWith('G') && kp.publicKey.length === 56);
  assert.equal(isValidStellarPublicKey(kp.publicKey), true);
  assert.equal(decodeEd25519PublicKey(kp.publicKey).length, 32);

  // Bit-flip last char must fail CRC16
  const corrupted = kp.publicKey.slice(0, 55) + (kp.publicKey[55] === 'A' ? 'B' : 'A');
  assert.equal(isValidStellarPublicKey(corrupted), false);

  // Contract ID derivation & round-trip
  const cid = deriveContractIdFromAddress(TESTNET_NETWORK_PASSPHRASE, kp.publicKey, Buffer.alloc(32, 0x77));
  assert.ok(cid.startsWith('C') && isValidContractId(cid));
  assert.equal(encodeContractId(decodeContractId(cid)), cid);

  // Non-leaking JSON serialization
  const serialized = JSON.stringify(kp);
  assert.equal(/\bS[A-Z2-7]{55}\b/.test(serialized), false);
  assert.ok(serialized.includes('[REDACTED:IN_MEMORY_ONLY]'));

  // Synthetic runtime seed round-trip + real TransactionEnvelope signing
  const dynamicSeed = encodeEd25519SecretSeed(crypto.randomBytes(32));
  assert.equal(isValidStellarSecretSeed(dynamicSeed), true);
  assert.equal(isValidStellarPublicKey(dynamicSeed), false);
  assert.equal(encodeEd25519PublicKey(kp.rawPublicKey), kp.publicKey);

  const txBody = buildTransactionBodyXdr({
    sourceG: kp.publicKey,
    feeStroops: 1000,
    sequence: 1n,
    operations: [buildPaymentOpXdr(dest.publicKey, 5_000_000n)],
    memoHash32: Buffer.alloc(32, 0xAB),
  });
  const signed = signTransactionEnvelope(txBody, TESTNET_NETWORK_PASSPHRASE, [kp]);
  assert.match(signed.txHashHex, /^[0-9a-f]{64}$/);
  assert.ok(Buffer.from(signed.envelopeXdrBase64, 'base64').length > txBody.length);
  assert.equal(ScVal.i128(5_000_000n).length, 20);
});

test('05. X402 V2 HEADER: Parses Base64URL PAYMENT-REQUIRED with accepts[] array and computes deterministic challengeHash', () => {
  const merchant = generateEphemeralStellarKeypair();
  const headerVal = encodePaymentRequiredHeader({
    network: 'stellar:testnet',
    payTo: merchant.publicKey,
    amountStroops: 7_500_000n,
    asset: 'XLM:native',
    resourceUrl: 'https://x402.stellargate.dev/v1/quote',
    description: 'DEX Quote',
    validUntilLedger: 6_500_000,
    idempotencyKey: 'quote-abc-1',
  });

  const ch1 = parseX402Challenge({ 'PAYMENT-REQUIRED': headerVal });
  assert.equal(ch1.network, 'stellar:testnet');
  assert.equal(ch1.payTo, merchant.publicKey);
  assert.equal(ch1.amountStroops, 7_500_000n);
  assert.equal(ch1.amountFormatted, '0.7500000 XLM');
  assert.equal(ch1.idempotencyKey, 'quote-abc-1');
  assert.match(ch1.challengeHash, /^[0-9a-f]{64}$/);
});

test('06. X402 LEGACY HEADER: Parses raw JSON X-PAYMENT header and rejects malformed StrKey / zero amount / bad network', () => {
  const merchant = generateEphemeralStellarKeypair();
  const legacy = parseX402Challenge({
    'x-payment': JSON.stringify({
      version: '1',
      network: 'stellar:testnet',
      recipient: merchant.publicKey,
      amountXlm: '1.25',
      resourceUrl: 'https://x402.stellargate.dev/v1/legacy',
    }),
  });
  assert.equal(legacy.amountStroops, 12_500_000n);
  assert.equal(legacy.version, '1');

  assert.throws(
    () => parseX402Challenge({ payTo: 'G_INVALID', amountStroops: '1000', network: 'stellar:testnet' }),
    /INVALID_X402_CHALLENGE/,
  );
  assert.throws(
    () => parseX402Challenge({ payTo: merchant.publicKey, amountStroops: '0', network: 'stellar:testnet' }),
    /INVALID_X402_CHALLENGE/,
  );
  assert.throws(
    () => parseX402Challenge({ payTo: merchant.publicKey, amountStroops: '1000', network: 'eip155:1' }),
    /INVALID_X402_CHALLENGE/,
  );
});

test('07. POLICY ENGINE: Happy path authorizes valid micropayment, deducts budget, and verifies PAYMENT-SIGNATURE round-trip', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    const decision = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 30_000_000n,
      nonce: 0n,
      currentLedger: 6_461_706,
      challengeHash: '42'.repeat(32),
      idempotencyKey: 'happy-1',
    });

    assert.equal(decision.allowed, true);
    assert.equal(decision.sorobanErrorCode, 0);
    assert.ok(decision.receipt);
    assert.equal(decision.receipt.remainingWindowStroops, 50_000_000n);

    const sigHeader = encodePaymentSignatureHeader(decision.receipt);
    const decoded = decodePaymentHeader(sigHeader);
    assert.equal(decoded['scheme'], 'soroban-auth');
    assert.equal(
      (decoded['payload'] as Record<string, unknown>)['receiptHash'],
      decision.receipt.receiptHash,
    );

    const verified = engine.verifyReceipt({
      nonce: decision.receipt.nonce,
      amountStroops: decision.receipt.amountStroops,
      ledger: decision.receipt.ledger,
      challengeHash: decision.receipt.challengeHash,
      receiptHash: decision.receipt.receiptHash,
    });
    assert.equal(verified.hashValid, true);
    assert.equal(verified.foundInAuditLedger, true);
    assert.equal(verified.auditChainValid, true);
  } finally {
    store.close();
  }
});

test('08. POLICY ENGINE: Rejects EXCEEDS_PER_TX_CAP (#10) without mutating nonce or window spend', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    const d = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 50_000_001n,
      nonce: 0n,
      currentLedger: 6_461_706,
      challengeHash: 'aa'.repeat(32),
      idempotencyKey: 'err-pertx',
    });
    assert.equal(d.allowed, false);
    assert.equal(d.sorobanErrorCode, POLICY_ERROR_CODES.EXCEEDS_PER_TX_CAP);
    assert.equal(store.getSession(agent.publicKey)?.expectedNonce, 0n);
    assert.equal(store.getSession(agent.publicKey)?.windowSpentStroops, 0n);
  } finally {
    store.close();
  }
});

test('09. POLICY ENGINE: Rejects EXCEEDS_WINDOW_CAP (#11) across cumulative micropayments', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 50_000_000n,
        nonce: 0n,
        currentLedger: 6_461_706,
        challengeHash: 'c1'.repeat(32),
        idempotencyKey: 'cum-1',
      }).allowed,
      true,
    );

    const overWin = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 40_000_000n, // 5 + 4 = 9 > 8 XLM window cap
      nonce: 1n,
      currentLedger: 6_461_707,
      challengeHash: 'c2'.repeat(32),
      idempotencyKey: 'cum-2',
    });
    assert.equal(overWin.allowed, false);
    assert.equal(overWin.sorobanErrorCode, POLICY_ERROR_CODES.EXCEEDS_WINDOW_CAP);
  } finally {
    store.close();
  }
});

test('10. POLICY ENGINE: Rejects RECIPIENT_NOT_ALLOWED (#9) on prompt-injection redirect', () => {
  const { engine, store, agent, attacker } = makeFixtureEngine();
  try {
    const d = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: attacker.publicKey,
      amountStroops: 1_000_000n,
      nonce: 0n,
      currentLedger: 6_461_706,
      challengeHash: 'bb'.repeat(32),
      idempotencyKey: 'err-recipient',
    });
    assert.equal(d.allowed, false);
    assert.equal(d.sorobanErrorCode, POLICY_ERROR_CODES.RECIPIENT_NOT_ALLOWED);
  } finally {
    store.close();
  }
});

test('11. POLICY ENGINE: Rejects replay and skipped nonces with INVALID_NONCE (#8)', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    const skip = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 1n,
      currentLedger: 6_461_706,
      challengeHash: 'd0'.repeat(32),
      idempotencyKey: 'skip-nonce',
    });
    assert.equal(skip.sorobanErrorCode, POLICY_ERROR_CODES.INVALID_NONCE);

    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 1_000_000n,
        nonce: 0n,
        currentLedger: 6_461_706,
        challengeHash: 'd1'.repeat(32),
        idempotencyKey: 'ok-nonce-0',
      }).allowed,
      true,
    );

    const replay = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 0n,
      currentLedger: 6_461_707,
      challengeHash: 'd2'.repeat(32),
      idempotencyKey: 'replay-nonce-0',
    });
    assert.equal(replay.sorobanErrorCode, POLICY_ERROR_CODES.INVALID_NONCE);
  } finally {
    store.close();
  }
});

test('12. POLICY ENGINE: Rejects SESSION_EXPIRED (#6) past expiresAtLedger and allows exact boundary ledger', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    const atBoundary = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 0n,
      currentLedger: 6_470_000,
      challengeHash: 'e1'.repeat(32),
      idempotencyKey: 'exp-ok',
    });
    assert.equal(atBoundary.allowed, true);

    const pastExpiry = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 1n,
      currentLedger: 6_470_001,
      challengeHash: 'e2'.repeat(32),
      idempotencyKey: 'exp-fail',
    });
    assert.equal(pastExpiry.allowed, false);
    assert.equal(pastExpiry.sorobanErrorCode, POLICY_ERROR_CODES.SESSION_EXPIRED);
  } finally {
    store.close();
  }
});

test('13. POLICY ENGINE: Exact ledger window rollover prevents cap bypass at boundary', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 50_000_000n,
        nonce: 0n,
        currentLedger: 6_461_700,
        challengeHash: '11'.repeat(32),
        idempotencyKey: 'win-1',
      }).allowed,
      true,
    );
    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 30_000_000n,
        nonce: 1n,
        currentLedger: 6_461_799,
        challengeHash: '12'.repeat(32),
        idempotencyKey: 'win-2',
      }).allowed,
      true,
    );

    // Jump to ledger 6_461_950 -> aligned windowStart = 6_461_900 (exact multiple, not 6_461_950!)
    const okNext = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 50_000_000n,
      nonce: 2n,
      currentLedger: 6_461_950,
      challengeHash: '13'.repeat(32),
      idempotencyKey: 'win-3',
    });
    assert.equal(okNext.allowed, true);
    assert.equal(store.getSession(agent.publicKey)?.windowStartLedger, 6_461_900);

    // Inside [6_461_900, 6_462_000) at ledger 6_461_999, 4 XLM still exceeds 8 XLM window cap
    const blocked = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 40_000_000n,
      nonce: 3n,
      currentLedger: 6_461_999,
      challengeHash: '14'.repeat(32),
      idempotencyKey: 'win-4',
    });
    assert.equal(blocked.sorobanErrorCode, POLICY_ERROR_CODES.EXCEEDS_WINDOW_CAP);
  } finally {
    store.close();
  }
});

test('14. POLICY ENGINE: Pause/resume lifecycle and owner-only emergency revoke (#4)', () => {
  const { engine, store, owner, agent, merchant, attacker } = makeFixtureEngine();
  try {
    engine.setPaused(owner.publicKey, agent.publicKey, true, 6_461_705);
    const paused = engine.previewCheck({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 0n,
      currentLedger: 6_461_705,
      challengeHash: '21'.repeat(32),
    });
    assert.equal(paused.sorobanErrorCode, POLICY_ERROR_CODES.SESSION_PAUSED);

    engine.setPaused(owner.publicKey, agent.publicKey, false, 6_461_705);
    assert.throws(
      () => engine.revokeSession(attacker.publicKey, agent.publicKey, 6_461_706),
      /UNAUTHORIZED_OWNER/,
    );
    engine.revokeSession(owner.publicKey, agent.publicKey, 6_461_707);

    const postRevoke = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 0n,
      currentLedger: 6_461_708,
      challengeHash: '22'.repeat(32),
      idempotencyKey: 'post-revoke',
    });
    assert.equal(postRevoke.sorobanErrorCode, POLICY_ERROR_CODES.SESSION_REVOKED);
  } finally {
    store.close();
  }
});

test('15. CIRCUIT BREAKER: Consecutive denials trip anti-loop breaker (#101) and halt runaway agent', () => {
  const { engine, store, agent, merchant, attacker } = makeFixtureEngine({
    maxConsecutiveDenials: 3,
  });
  try {
    for (let i = 0; i < 3; i++) {
      const denied = engine.authorizePayment({
        agent: agent.publicKey,
        recipient: attacker.publicKey,
        amountStroops: 1_000_000n,
        nonce: 0n,
        currentLedger: 6_461_706,
        challengeHash: '22'.repeat(32),
        idempotencyKey: `cb-attack-${i}`,
      });
      assert.equal(denied.allowed, false);
      if (i === 2) assert.equal(denied.circuitBreakerTripped, true);
    }

    const halted = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 0n,
      currentLedger: 6_461_706,
      challengeHash: '23'.repeat(32),
      idempotencyKey: 'cb-halted',
    });
    assert.equal(halted.sorobanErrorCode, POLICY_ERROR_CODES.CIRCUIT_BREAKER_OPEN);
  } finally {
    store.close();
  }
});

test('16. CIRCUIT BREAKER: High-velocity request burst trips rate-limit loop guard (#101)', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine({
    maxConsecutiveDenials: 10,
    maxRequestsPerWindow: 3,
  });
  try {
    const baseMs = 1_798_332_000_000;
    for (let i = 0; i < 3; i++) {
      const ok = engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 1_000_000n,
        nonce: BigInt(i),
        currentLedger: 6_461_706,
        challengeHash: `${(30 + i).toString(16).padStart(2, '0')}`.repeat(32),
        idempotencyKey: `burst-${i}`,
        nowMs: baseMs + i * 100,
      });
      assert.equal(ok.allowed, true);
    }
    // 4th request inside same 60s window trips velocity breaker!
    const tripped = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 3n,
      currentLedger: 6_461_706,
      challengeHash: '39'.repeat(32),
      idempotencyKey: 'burst-3',
      nowMs: baseMs + 400,
    });
    assert.equal(tripped.allowed, false);
    assert.equal(tripped.sorobanErrorCode, POLICY_ERROR_CODES.CIRCUIT_BREAKER_OPEN);
  } finally {
    store.close();
  }
});

test('17. POLICY ENGINE: Rejects x402 network mismatch (#105), expired validUntilLedger (#6), and self-delegation init', async () => {
  const { engine, store, owner, agent, merchant } = makeFixtureEngine();
  try {
    assert.throws(
      () =>
        engine.initPolicy({
          owner: owner.publicKey,
          agent: owner.publicKey,
          perTxCapStroops: 10n,
          windowCapStroops: 20n,
          windowLedgers: 10,
          currentLedger: 100,
          expiresAtLedger: 200,
          allowedRecipients: [merchant.publicKey],
        }),
      /OWNER_CANNOT_BE_AGENT/,
    );

    const pubnetHeader = encodePaymentRequiredHeader({
      network: 'stellar:pubnet',
      payTo: merchant.publicKey,
      amountStroops: 1_000_000n,
      resourceUrl: 'https://x402.stellargate.dev/v1/mainnet',
    });
    const d1 = await engine.evaluateX402Challenge({
      agent: agent.publicKey,
      challenge: parseX402Challenge(pubnetHeader),
      nonce: 0n,
      currentLedger: 6_461_706,
    });
    assert.equal(d1.sorobanErrorCode, POLICY_ERROR_CODES.NETWORK_MISMATCH);

    const staleHeader = encodePaymentRequiredHeader({
      network: 'stellar:testnet',
      payTo: merchant.publicKey,
      amountStroops: 1_000_000n,
      resourceUrl: 'https://x402.stellargate.dev/v1/stale',
      validUntilLedger: 6_461_705,
    });
    const d2 = await engine.evaluateX402Challenge({
      agent: agent.publicKey,
      challenge: parseX402Challenge(staleHeader),
      nonce: 0n,
      currentLedger: 6_461_706,
    });
    assert.equal(d2.sorobanErrorCode, POLICY_ERROR_CODES.SESSION_EXPIRED);
  } finally {
    store.close();
  }
});

test('38. VAULT CUSTODY (#15): deposit, withdrawOwner (even while revoked), and InsufficientVaultBalance rejection', () => {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  const store = new StellarGateLedgerStore(':memory:');
  try {
    const engine = new StellarGatePolicyEngine({ store, network: 'stellar:testnet' });
    engine.initPolicy({
      owner: owner.publicKey,
      agent: agent.publicKey,
      token: NATIVE_XLM_TESTNET_SAC,
      initialVaultBalanceStroops: 0n,
      perTxCapStroops: 50_000_000n,
      windowCapStroops: 150_000_000n,
      windowLedgers: 100,
      currentLedger: 6_500_000,
      expiresAtLedger: 6_600_000,
      allowedRecipients: [merchant.publicKey],
    });

    // Empty vault rejects 0.5 XLM with #15 InsufficientVaultBalance without mutating nonce
    const emptyDeny = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 5_000_000n,
      nonce: 0n,
      currentLedger: 6_500_001,
      challengeHash: 'a1'.repeat(32),
      idempotencyKey: 'vault-empty-1',
    });
    assert.equal(emptyDeny.allowed, false);
    assert.equal(emptyDeny.sorobanErrorCode, POLICY_ERROR_CODES.INSUFFICIENT_VAULT_BALANCE);
    assert.equal(store.getSession(agent.publicKey)?.expectedNonce, 0n);

    // Owner deposits 25 XLM -> agent spends 0.5 XLM -> owner revokes -> owner recovers 24.5 XLM
    engine.deposit(owner.publicKey, agent.publicKey, 250_000_000n, 6_500_002);
    const paid = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 5_000_000n,
      nonce: 0n,
      currentLedger: 6_500_003,
      challengeHash: 'a2'.repeat(32),
      idempotencyKey: 'vault-pay-1',
    });
    assert.equal(paid.allowed, true);
    assert.equal(paid.receipt?.vaultBalanceAfterStroops, 245_000_000n);

    engine.revokeSession(owner.publicKey, agent.publicKey, 6_500_004);
    const recovered = engine.withdrawOwner(owner.publicKey, agent.publicKey, 245_000_000n, 6_500_005);
    assert.equal(recovered.vaultBalanceStroops, 0n);
    assert.equal(store.verifyAuditChain().valid, true);
  } finally {
    store.close();
  }
});

test('39. EXACTLY-ONCE CHALLENGE LOCK (#16): blocks duplicate challengeHash even with incremented nonce & fresh idempotencyKey', () => {
  const { engine, store, agent, merchant } = makeFixtureEngine();
  try {
    const invoiceHash = '77'.repeat(32);
    const first = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 5_000_000n,
      nonce: 0n,
      currentLedger: 6_461_706,
      challengeHash: invoiceHash,
      idempotencyKey: 'invoice-try-1',
    });
    assert.equal(first.allowed, true);

    // Retry with new idempotencyKey and incremented valid nonce=1 must STILL fail with #16!
    const dupPreview = engine.previewCheck({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 5_000_000n,
      nonce: 1n,
      currentLedger: 6_461_707,
      challengeHash: invoiceHash,
    });
    assert.equal(dupPreview.allowed, false);
    assert.equal(dupPreview.sorobanErrorCode, POLICY_ERROR_CODES.CHALLENGE_ALREADY_SETTLED);

    const dupCommit = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 5_000_000n,
      nonce: 1n,
      currentLedger: 6_461_707,
      challengeHash: invoiceHash,
      idempotencyKey: 'invoice-try-2-different-idem',
    });
    assert.equal(dupCommit.allowed, false);
    assert.equal(dupCommit.sorobanErrorCode, POLICY_ERROR_CODES.CHALLENGE_ALREADY_SETTLED);
  } finally {
    store.close();
  }
});

test('40. ON-CHAIN PARITY BURST GUARD (#17): trips BurstRateLimitExceeded and resets cleanly after burstWindowSecs', () => {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  const store = new StellarGateLedgerStore(':memory:', {
    maxConsecutiveDenials: 10,
    maxRequestsPerWindow: 100,
  });
  try {
    const engine = new StellarGatePolicyEngine({ store, network: 'stellar:testnet' });
    const startTs = 1_798_400_000;
    engine.initPolicy({
      owner: owner.publicKey,
      agent: agent.publicKey,
      perTxCapStroops: 50_000_000n,
      windowCapStroops: 150_000_000n,
      windowLedgers: 100,
      currentLedger: 6_500_000,
      expiresAtLedger: 6_600_000,
      allowedRecipients: [merchant.publicKey],
      burstWindowSecs: 60,
      maxBurstTxs: 2,
      currentTimestampSecs: startTs,
    });

    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 1_000_000n,
        nonce: 0n,
        currentLedger: 6_500_001,
        challengeHash: 'b1'.repeat(32),
        idempotencyKey: 'b-1',
        nowMs: (startTs + 1) * 1000,
      }).allowed,
      true,
    );
    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 1_000_000n,
        nonce: 1n,
        currentLedger: 6_500_002,
        challengeHash: 'b2'.repeat(32),
        idempotencyKey: 'b-2',
        nowMs: (startTs + 10) * 1000,
      }).allowed,
      true,
    );

    const blocked = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 2n,
      currentLedger: 6_500_003,
      challengeHash: 'b3'.repeat(32),
      idempotencyKey: 'b-3',
      nowMs: (startTs + 59) * 1000,
    });
    assert.equal(blocked.allowed, false);
    assert.equal(blocked.sorobanErrorCode, POLICY_ERROR_CODES.BURST_RATE_LIMIT_EXCEEDED);

    const resetOk = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 1_000_000n,
      nonce: 2n,
      currentLedger: 6_500_015,
      challengeHash: 'b3'.repeat(32),
      idempotencyKey: 'b-4',
      nowMs: (startTs + 60) * 1000,
    });
    assert.equal(resetOk.allowed, true);
  } finally {
    store.close();
  }
});

test('41. IMMUTABLE VAULT TOKEN (Guardrail 3): rejects cross-token re-init while preserving balance & nonce on same-token re-init', () => {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  const otherToken = deriveContractIdFromAddress(
    TESTNET_NETWORK_PASSPHRASE,
    owner.publicKey,
    Buffer.alloc(32, 0x99),
  );
  const store = new StellarGateLedgerStore(':memory:');
  try {
    const engine = new StellarGatePolicyEngine({ store, network: 'stellar:testnet' });
    engine.initPolicy({
      owner: owner.publicKey,
      agent: agent.publicKey,
      token: NATIVE_XLM_TESTNET_SAC,
      initialVaultBalanceStroops: 100_000_000n,
      perTxCapStroops: 50_000_000n,
      windowCapStroops: 150_000_000n,
      windowLedgers: 100,
      currentLedger: 6_500_000,
      expiresAtLedger: 6_600_000,
      allowedRecipients: [merchant.publicKey],
    });
    engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 5_000_000n,
      nonce: 0n,
      currentLedger: 6_500_001,
      challengeHash: 'f1'.repeat(32),
      idempotencyKey: 'tok-1',
    });

    assert.throws(
      () =>
        engine.initPolicy({
          owner: owner.publicKey,
          agent: agent.publicKey,
          token: otherToken,
          perTxCapStroops: 50_000_000n,
          windowCapStroops: 150_000_000n,
          windowLedgers: 100,
          currentLedger: 6_500_002,
          expiresAtLedger: 6_700_000,
          allowedRecipients: [merchant.publicKey],
        }),
      /immutable vault token/,
    );

    const renewed = engine.initPolicy({
      owner: owner.publicKey,
      agent: agent.publicKey,
      token: NATIVE_XLM_TESTNET_SAC,
      perTxCapStroops: 60_000_000n,
      windowCapStroops: 180_000_000n,
      windowLedgers: 100,
      currentLedger: 6_500_002,
      expiresAtLedger: 6_700_000,
      allowedRecipients: [merchant.publicKey],
    });
    assert.equal(renewed.vaultBalanceStroops, 95_000_000n);
    assert.equal(renewed.expectedNonce, 1n);
  } finally {
    store.close();
  }
});

test('42. SOROBAN CLIENT: 7-day getEvents retention clamp (Guardrail 1), pure XDR ScVal decoder, and on-chain verifier', async () => {
  // 1. Pure XDR ScVal round-trip decoding
  const encodedI128 = ScVal.i128(245_000_000n).toString('base64');
  assert.equal(decodeScValBase64(encodedI128), '245000000');
  const encodedVec = ScVal.vec([ScVal.symbol('sg_auth'), ScVal.u32(30)]).toString('base64');
  assert.deepEqual(decodeScValBase64(encodedVec), ['sg_auth', 30]);

  // 2. 7-day retention clamp: deployLedger=6_400_000 < oldestLedger=6_500_000 -> clamps to 6_500_005!
  let observedStartLedger = 0;
  const mockFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.includes('soroban-testnet')) {
      const body = JSON.parse(String(init?.body ?? '{}')) as { method: string; params?: { startLedger?: number } };
      if (body.method === 'getHealth') {
        return new Response(
          JSON.stringify({
            jsonrpc: '2.0',
            id: 1,
            result: { status: 'healthy', latestLedger: 6_620_000, oldestLedger: 6_500_000, ledgerRetentionWindow: 120_960 },
          }),
          { status: 200 },
        );
      }
      if (body.method === 'getEvents') {
        observedStartLedger = body.params?.startLedger ?? 0;
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { events: [], latestLedger: 6_620_000 } }),
          { status: 200 },
        );
      }
      if (body.method === 'getTransaction') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { status: 'NOT_FOUND' } }),
          { status: 200 },
        );
      }
    }
    // Horizon fallback with embedded contractId + receiptHash
    const cid = deriveContractIdFromAddress(TESTNET_NETWORK_PASSPHRASE, generateEphemeralStellarKeypair().publicKey, Buffer.alloc(32, 0x11));
    const receipt = 'ab'.repeat(32);
    const fakeEnvelope = Buffer.concat([decodeContractId(cid), Buffer.from(receipt, 'hex')]).toString('base64');
    return new Response(
      JSON.stringify({ successful: true, ledger: 6_530_100, created_at: '2026-12-31T00:00:00Z', envelope_xdr: fakeEnvelope }),
      { status: 200 },
    );
  }) as typeof fetch;

  const eventsRes = await getContractEventsSafe({
    contractId: NATIVE_XLM_TESTNET_SAC,
    deployLedger: 6_400_000,
    options: {
      fetchImpl: mockFetch,
      ssrfOptions: { resolveHost: async () => [{ address: '93.184.216.34', family: 4 }] },
    },
  });
  assert.equal(observedStartLedger, 6_500_005);
  assert.equal(eventsRes.clamped, true);
  assert.equal(eventsRes.clampedStartLedger, 6_500_005);

  // 3. On-chain settlement verification
  const kp = generateEphemeralStellarKeypair();
  const expectedCid = deriveContractIdFromAddress(TESTNET_NETWORK_PASSPHRASE, kp.publicKey, Buffer.alloc(32, 0x22));
  const expectedReceipt = 'cd'.repeat(32);
  const verifyFetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const rawCombined = Buffer.concat([decodeContractId(expectedCid), Buffer.from(expectedReceipt, 'hex')]).toString('base64');
    if (url.includes('soroban-testnet')) {
      const body = JSON.parse(String(init?.body ?? '{}')) as { method: string };
      if (body.method === 'getTransaction') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: { status: 'SUCCESS', ledger: 6_530_200, resultMetaXdr: rawCombined } }),
          { status: 200 },
        );
      }
    }
    return new Response(
      JSON.stringify({ successful: true, ledger: 6_530_200, created_at: '2026-12-31T00:05:00Z', envelope_xdr: rawCombined }),
      { status: 200 },
    );
  }) as typeof fetch;

  const verified = await verifyOnChainX402Settlement({
    txHash: 'ef'.repeat(32),
    expectedContractId: expectedCid,
    expectedReceiptHash: expectedReceipt,
    options: {
      fetchImpl: verifyFetch,
      ssrfOptions: { resolveHost: async () => [{ address: '93.184.216.34', family: 4 }] },
    },
  });
  assert.equal(verified.verified, true);
  assert.equal(verified.contractMatched, true);
  assert.equal(verified.receiptHashMatched, true);
  assert.equal(verified.ledger, 6_530_200);
});
