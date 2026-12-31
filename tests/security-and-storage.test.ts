import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertZeroLeak,
  redactDeep,
  redactText,
  type RedactionReport,
} from '../proxy/src/redactor.ts';
import {
  isPrivateOrReservedIpv4,
  isPrivateOrReservedIpv6,
  ssrfSafeFetch,
  validateEndpointUrl,
  validateEndpointUrlSync,
} from '../proxy/src/ssrf-guard.ts';
import {
  encodeEd25519SecretSeed,
  generateEphemeralStellarKeypair,
} from '../proxy/src/strkey.ts';
import { StellarGateLedgerStore } from '../proxy/src/ledger-store.ts';
import { StellarGatePolicyEngine } from '../proxy/src/policy-engine.ts';
import { POLICY_ERROR_CODES } from '../proxy/src/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

test('18. ZERO-LEAK REDACTOR LAYER 1: Scrubs Stellar S-seeds, GitHub/AWS/Bearer tokens while keeping public G-keys & SHA-256 intact', () => {
  const syntheticStellarSeed = encodeEd25519SecretSeed(crypto.randomBytes(32));
  const syntheticGhToken = ['ghp_', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('');
  const syntheticAwsKey = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
  const syntheticBearer = `Bearer ${'XyZ9'.repeat(8)}`;
  const publicKp = generateEphemeralStellarKeypair();
  const receiptSha = 'cdff6dff23bb648a55bb339acc7bdcf32cf5bb91bb0a6dee0c09e6a187bb959d';

  const report: RedactionReport = { redactedCount: 0, triggeredLayers: [] };
  const raw = `agent=${publicKp.publicKey} hash=${receiptSha} leak=${syntheticStellarSeed} gh=${syntheticGhToken} aws=${syntheticAwsKey} auth=${syntheticBearer}`;
  const cleaned = redactText(raw, report);

  assert.equal(cleaned.includes(syntheticStellarSeed), false);
  assert.equal(cleaned.includes(syntheticGhToken), false);
  assert.equal(cleaned.includes(syntheticAwsKey), false);
  assert.ok(cleaned.includes(publicKp.publicKey));
  assert.ok(cleaned.includes(receiptSha));
  assert.ok(report.redactedCount >= 4);
  assert.doesNotThrow(() => assertZeroLeak(cleaned));
  assert.throws(() => assertZeroLeak(raw), /ZERO_LEAK_VIOLATION/);
});

test('19. ZERO-LEAK REDACTOR LAYER 2: Unwraps Base64 and single-byte URL-encoded (%53...) Stellar S-seeds', () => {
  const syntheticStellarSeed = encodeEd25519SecretSeed(crypto.randomBytes(32));
  const b64Smuggled = Buffer.from(`seed:${syntheticStellarSeed}`, 'utf8').toString('base64');
  const urlSmuggledSingle = `%53${syntheticStellarSeed.slice(1)}`;
  const urlSmuggledFull = syntheticStellarSeed
    .split('')
    .map((ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase().padStart(2, '0')}`)
    .join('');

  const report: RedactionReport = { redactedCount: 0, triggeredLayers: [] };
  const cleaned = redactText(`b64=${b64Smuggled} u1=${urlSmuggledSingle} u2=${urlSmuggledFull}`, report);

  assert.equal(cleaned.includes(b64Smuggled), false);
  assert.equal(cleaned.includes(urlSmuggledSingle), false);
  assert.equal(cleaned.includes(urlSmuggledFull), false);
  assert.ok(cleaned.includes('[REDACTED:BASE64_ENCODED_SECRET]'));
  assert.ok(cleaned.includes('[REDACTED:URL_ENCODED_SECRET]'));
  assert.ok(report.redactedCount >= 3);
});

test('20. ZERO-LEAK REDACTOR LAYER 3: Deeply masks sensitive keys, Error objects, and circular references', () => {
  const syntheticStellarSeed = encodeEd25519SecretSeed(crypto.randomBytes(32));
  const publicKp = generateEphemeralStellarKeypair();
  const nested: Record<string, unknown> = {
    agent: publicKp.publicKey,
    secretSeed: syntheticStellarSeed,
    headers: {
      Authorization: `Bearer ${'Token1234'.repeat(4)}`,
      'x-api-key': 'super-secret-value',
    },
    err: new Error(`Failed signing with ${syntheticStellarSeed}`),
  };
  nested['self'] = nested;

  const safeObj = redactDeep(nested);
  const json = JSON.stringify(safeObj);
  assert.equal(json.includes(syntheticStellarSeed), false);
  assert.equal(json.includes('super-secret-value'), false);
  assert.ok(json.includes('[REDACTED:SENSITIVE_FIELD]'));
  assert.ok(json.includes('[CIRCULAR]'));
  assert.ok(json.includes(publicKp.publicKey));
  assert.doesNotThrow(() => assertZeroLeak(json));
});

test('21. SSRF GUARD: Blocks non-HTTPS schemes, credentials-in-URL, and internal/metadata hostnames', () => {
  const blocked = [
    'http://x402.stellargate.dev/v1/quote',
    'file:///etc/passwd',
    'gopher://127.0.0.1:6379/_INFO',
    'https://user:pass@x402.stellargate.dev/v1',
    'https://localhost/admin',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://vault.internal/keys',
    'https://printer.local/status',
  ];
  for (const url of blocked) {
    assert.equal(validateEndpointUrlSync(url).allowed, false, `Expected block for ${url}`);
  }
});

test('22. SSRF GUARD: Blocks RFC1918, loopback, CGNAT, AWS metadata, IPv6 ULA, IPv4-mapped IPv6, and obfuscated IPs', () => {
  const blocked = [
    'https://127.0.0.1/secret',
    'https://10.0.0.5/internal',
    'https://172.16.4.2/internal',
    'https://192.168.1.10/router',
    'https://100.64.0.1/cgnat',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]/loopback',
    'https://[fd00:ec2::254]/latest/meta-data/',
    'https://[::ffff:127.0.0.1]/v4mapped',
    'https://[::ffff:169.254.169.254]/v4mapped-meta',
    'https://2130706433/decimal-loopback',
    'https://0x7f000001/hex-loopback',
    'https://0177.0.0.1/octal-loopback',
  ];
  for (const url of blocked) {
    assert.equal(validateEndpointUrlSync(url).allowed, false, `Expected block for ${url}`);
  }

  assert.equal(isPrivateOrReservedIpv4('93.184.216.34'), false);
  assert.equal(isPrivateOrReservedIpv4('169.254.169.254'), true);
  assert.equal(isPrivateOrReservedIpv6('2606:2800:220:1:248:1893:25c8:1946'), false);
  assert.equal(isPrivateOrReservedIpv6('::ffff:7f00:1'), true);
});

test('23. SSRF GUARD: Blocks DNS rebinding dual-record smuggling and allows globally routable HTTPS origins', async () => {
  const rebindRes = await validateEndpointUrl('https://evil-rebind.example/v1/x402', {
    resolveHost: async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '10.0.0.99', family: 4 },
    ],
  });
  assert.equal(rebindRes.allowed, false);
  assert.match(rebindRes.reason ?? '', /DNS_RESOLVED_TO_PRIVATE_IP/);

  const publicRes = await validateEndpointUrl('https://x402.stellargate.dev/v1/quote', {
    resolveHost: async () => [{ address: '93.184.216.34', family: 4 }],
  });
  assert.equal(publicRes.allowed, true);
});

test('24. SSRF GUARD: Blocks malicious 302 redirect from allowed host to AWS metadata IP (169.254.169.254)', async () => {
  const srv = http.createServer((_req, res) => {
    res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
    res.end();
  });
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address();
  const port = typeof addr === 'object' && addr ? addr.port : 0;
  try {
    await assert.rejects(
      () =>
        ssrfSafeFetch(
          `http://127.0.0.1:${port}/start`,
          { method: 'GET' },
          { allowLoopbackForLocalTest: true },
        ),
      /SSRF_BLOCKED/,
    );
  } finally {
    await new Promise<void>((resolve) => srv.close(() => resolve()));
  }
});

test('25. SQLITE WAL LEDGER: Enables WAL mode on disk and persists sessions & audit chain across reopen', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'stellargate-wal-'));
  const dbPath = path.join(tmpDir, 'ledger.sqlite');
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();

  try {
    const store1 = new StellarGateLedgerStore(dbPath);
    assert.equal(store1.getJournalMode(), 'wal');
    const engine1 = new StellarGatePolicyEngine({ store: store1, network: 'stellar:testnet' });
    engine1.initPolicy({
      owner: owner.publicKey,
      agent: agent.publicKey,
      perTxCapStroops: 50_000_000n,
      windowCapStroops: 150_000_000n,
      windowLedgers: 100,
      currentLedger: 6_461_700,
      expiresAtLedger: 6_500_000,
      allowedRecipients: [merchant.publicKey],
    });
    engine1.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 10_000_000n,
      nonce: 0n,
      currentLedger: 6_461_706,
      challengeHash: 'aa'.repeat(32),
      idempotencyKey: 'persist-1',
    });
    store1.close();

    // Reopen fresh SQLite connection from disk and verify state + chain survived!
    const store2 = new StellarGateLedgerStore(dbPath);
    const reloaded = store2.getSession(agent.publicKey);
    assert.equal(reloaded?.expectedNonce, 1n);
    assert.equal(reloaded?.windowSpentStroops, 10_000_000n);
    assert.equal(store2.verifyAuditChain().valid, true);
    assert.equal(store2.verifyAuditChain().entryCount, 1);
    store2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('26. SQLITE WAL LEDGER: Idempotency key blocks duplicate x402 charges without double-deducting budget', () => {
  const owner = generateEphemeralStellarKeypair();
  const agent = generateEphemeralStellarKeypair();
  const merchant = generateEphemeralStellarKeypair();
  const store = new StellarGateLedgerStore(':memory:');
  try {
    const engine = new StellarGatePolicyEngine({ store, network: 'stellar:testnet' });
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

    assert.equal(
      engine.authorizePayment({
        agent: agent.publicKey,
        recipient: merchant.publicKey,
        amountStroops: 10_000_000n,
        nonce: 0n,
        currentLedger: 6_461_706,
        challengeHash: 'aa'.repeat(32),
        idempotencyKey: 'idem-unique-1',
      }).allowed,
      true,
    );

    const dup = engine.authorizePayment({
      agent: agent.publicKey,
      recipient: merchant.publicKey,
      amountStroops: 10_000_000n,
      nonce: 1n,
      currentLedger: 6_461_707,
      challengeHash: 'aa'.repeat(32),
      idempotencyKey: 'idem-unique-1',
    });
    assert.equal(dup.allowed, false);
    assert.equal(dup.sorobanErrorCode, POLICY_ERROR_CODES.REPLAY_IDEMPOTENCY_KEY);
    assert.equal(store.getSession(agent.publicKey)?.windowSpentStroops, 10_000_000n);
  } finally {
    store.close();
  }
});

test('27. SQLITE AUDIT CHAIN: Cryptographically detects row amount tampering and broken prev_chain_hash links', () => {
  const store = new StellarGateLedgerStore(':memory:');
  try {
    store.appendAuditEntry({
      idempotencyKey: 'a1',
      agent: 'GAGENT',
      recipient: 'GMERCH',
      amountStroops: 5_000_000n,
      nonce: 0n,
      ledger: 6_461_706,
      decision: 'ALLOW',
      reasonCode: 'AUTHORIZED',
      challengeHash: '11'.repeat(32),
      receiptHash: '22'.repeat(32),
    });
    store.appendAuditEntry({
      idempotencyKey: 'a2',
      agent: 'GAGENT',
      recipient: 'GMERCH',
      amountStroops: 2_000_000n,
      nonce: 1n,
      ledger: 6_461_707,
      decision: 'ALLOW',
      reasonCode: 'AUTHORIZED',
      challengeHash: '33'.repeat(32),
      receiptHash: '44'.repeat(32),
    });
    assert.equal(store.verifyAuditChain().valid, true);

    store.db.prepare('UPDATE audit_chain SET amount_stroops = ? WHERE seq = 1').run('999999999');
    const tampered = store.verifyAuditChain();
    assert.equal(tampered.valid, false);
    assert.equal(tampered.brokenAtSeq, 1);
    assert.match(tampered.error ?? '', /TAMPERED_ENTRY_HASH/);
  } finally {
    store.close();
  }
});

test('28. REPO SECURITY & GH013 HYGIENE: Zero secret literals, zero Stellar S-seeds, zero local paths, zero PII, zero placeholders across entire project', () => {
  const skipDirs = new Set(['node_modules', 'target', '__pycache__', '.git', 'test_snapshots']);
  const scanExts = new Set([
    '.rs',
    '.ts',
    '.mjs',
    '.js',
    '.json',
    '.toml',
    '.md',
    '.html',
    '.css',
    '.svg',
    '.py',
    '.yml',
    '.yaml',
  ]);

  const forbiddenPathFragment = ['pro', '-pack/'].join('');
  const oldTrackSlug = ['stellar-full-', 'orbit-10k'].join('');
  const forbiddenCheckoutHost = ['buy.polar', '.sh'].join('');
  const localPathRe = new RegExp(
    '(?:[A-Za-z]:\\\\(?:Users|projects|Windows)\\\\|\\/(?:Users|home)\\/[A-Za-z0-9._-]+\\/)',
    'i',
  );

  const secretPatterns: Array<[RegExp, string]> = [
    [/\bS[A-Z2-7]{55}\b/, 'Stellar Ed25519 secret seed literal'],
    [/-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/, 'PEM private key'],
    [/\bgh[pousr]_[A-Za-z0-9_]{20,}\b/, 'GitHub token literal'],
    [/\bgithub_pat_[A-Za-z0-9_]{20,}\b/, 'GitHub PAT literal'],
    [/\bAKIA[0-9A-Z]{16}\b/, 'AWS access key literal'],
    [/\bsk-(?:live-|test-|proj-|ant-)?[A-Za-z0-9_-]{20,}\b/, 'Provider secret key literal'],
    [/[a-zA-Z0-9._%+-]+@(?:gmail|yahoo|outlook|hotmail|proton)\.com/i, 'Personal email PII'],
    [localPathRe, 'Workstation local path leak'],
  ];

  const placeholderRe = /\b(?:YOUR_[A-Z0-9_]+|TODO|TBD|FIXME|PLACEHOLDER)\b/;

  function walk(dir: string): string[] {
    const files: string[] = [];
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) files.push(...walk(full));
      else if (scanExts.has(path.extname(entry.name).toLowerCase())) files.push(full);
    }
    return files;
  }

  const allFiles = walk(ROOT_DIR);
  assert.ok(allFiles.length >= 25, `Expected full project tree, found ${allFiles.length} files`);

  for (const file of allFiles) {
    const rel = path.relative(ROOT_DIR, file);
    const content = fs.readFileSync(file, 'utf8');
    if (rel !== path.join('tests', 'security-and-storage.test.ts')) {
      for (const [re, desc] of secretPatterns) {
        assert.equal(re.test(content), false, `GH013/hygiene violation (${desc}) in ${rel}`);
      }
      assert.equal(content.includes(forbiddenPathFragment), false, `Forbidden internal pack ref in ${rel}`);
      assert.equal(content.includes(oldTrackSlug), false, `Stale track slug ref in ${rel}`);
      assert.equal(content.includes(forbiddenCheckoutHost), false, `Forbidden checkout ref in ${rel}`);
      if (rel !== path.join('tests', 'playwright-audit.py')) {
        assert.equal(placeholderRe.test(content), false, `Unresolved placeholder in ${rel}`);
      }
    }
  }
});

test('29. LIVE TESTNET PROOF INTEGRITY: Verifies v2.0 SAC Vault Contract ID, conservation proof, 5 live VM probes, 14 real 64-hex Testnet tx hashes, and no dead code / hardcoded ledger', () => {
  const proofPath = path.join(ROOT_DIR, 'proofs', 'testnet-proof.json');
  assert.ok(fs.existsSync(proofPath), 'Missing proofs/testnet-proof.json');
  const raw = fs.readFileSync(proofPath, 'utf8');
  assert.doesNotThrow(() => assertZeroLeak(raw));

  const proof = JSON.parse(raw) as {
    schemaVersion: string;
    protocolVersion: number;
    tokenSacAddress: string;
    contractId: string;
    wasmArtifact: { bytes: number; sha256: string };
    vaultConservationProof: {
      depositedStroops: string;
      settledToMerchantStroops: string;
      merchantHorizonDeltaStroops: string;
      ownerRecoveredStroops: string;
      finalPrimaryVaultBalanceStroops: string;
      conservationExact: boolean;
    };
    probeAgentSession: {
      agent: string;
      status: string;
      liveVaultBalanceStroops: string;
    };
    attackSimulationProof: { blockedOnChain: boolean; sorobanRpcError: string };
    liveVmAttackProbes: Record<string, { blockedOnChain: boolean; sorobanRpcError: string }>;
    transactions: Array<{ step: string; txHash?: string; hash?: string; explorerUrl: string }>;
  };

  assert.equal(proof.schemaVersion, '2.0.0');
  assert.equal(proof.protocolVersion, 30);
  assert.equal(proof.tokenSacAddress, 'CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC');
  assert.match(proof.contractId, /^C[A-Z2-7]{55}$/);
  assert.ok(proof.wasmArtifact.bytes > 1000);
  assert.match(proof.wasmArtifact.sha256, /^[0-9a-f]{64}$/);
  assert.equal(proof.vaultConservationProof.conservationExact, true);
  assert.equal(proof.vaultConservationProof.finalPrimaryVaultBalanceStroops, '0');
  assert.equal(proof.probeAgentSession.status, 'ACTIVE_UNREVOKED');
  assert.equal(proof.attackSimulationProof.blockedOnChain, true);
  assert.ok(proof.attackSimulationProof.sorobanRpcError.includes('#9'));
  for (const key of [
    'revokedAgentBlocked_4',
    'allowlistBlocked_9',
    'perTxCapBlocked_10',
    'insufficientVaultBlocked_15',
    'replayChallengeBlocked_16',
  ]) {
    assert.equal(proof.liveVmAttackProbes[key]?.blockedOnChain, true, `Expected live VM probe ${key} blocked`);
  }
  assert.equal(proof.transactions.length, 14);

  for (const tx of proof.transactions) {
    const h = tx.txHash ?? tx.hash ?? '';
    assert.match(h, /^[0-9a-f]{64}$/, `Invalid Testnet tx hash for ${tx.step}`);
    assert.equal(tx.explorerUrl, `https://stellar.expert/explorer/testnet/tx/${h}`);
  }

  // Enforce zero hardcoded 6_461_706 in http-proxy.ts / mcp-server.ts and zero dead fetchLiveSorobanHealth
  const httpProxySrc = fs.readFileSync(path.join(ROOT_DIR, 'proxy', 'src', 'http-proxy.ts'), 'utf8');
  const mcpServerSrc = fs.readFileSync(path.join(ROOT_DIR, 'proxy', 'src', 'mcp-server.ts'), 'utf8');
  const policyEngineSrc = fs.readFileSync(path.join(ROOT_DIR, 'proxy', 'src', 'policy-engine.ts'), 'utf8');
  assert.equal(httpProxySrc.includes('6_461_706'), false, 'Hardcoded 6_461_706 found in http-proxy.ts');
  assert.equal(mcpServerSrc.includes('6_461_706'), false, 'Hardcoded 6_461_706 found in mcp-server.ts');
  assert.equal(policyEngineSrc.includes('fetchLiveSorobanHealth'), false, 'Dead fetchLiveSorobanHealth found in policy-engine.ts');
});

test('37. OSS RELEASE & 40-CHAR SHA CI PINNING: Verifies MIT LICENSE, SECURITY.md, CONTRIBUTING.md, Pages metadata & pinned workflow', () => {
  for (const requiredFile of [
    'LICENSE',
    'SECURITY.md',
    'CONTRIBUTING.md',
    '.gitignore',
    '.gitattributes',
    path.join('docs', '.nojekyll'),
    path.join('.github', 'workflows', 'ci.yml'),
  ]) {
    assert.ok(fs.existsSync(path.join(ROOT_DIR, requiredFile)), `Missing OSS file: ${requiredFile}`);
  }

  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'package.json'), 'utf8')) as {
    dependencies: Record<string, string>;
    homepage: string;
    repository: { url: string };
  };
  assert.deepEqual(pkg.dependencies, {});
  assert.equal(pkg.homepage, 'https://ngrey9.github.io/stellargate-x402/');
  assert.equal(pkg.repository.url, 'https://github.com/NGrey9/stellargate-x402.git');

  const license = fs.readFileSync(path.join(ROOT_DIR, 'LICENSE'), 'utf8');
  assert.ok(license.includes('MIT License'));
  assert.ok(license.includes('Nguyen Thanh Nhan / VeriStack Studio (NGrey9)'));

  const ciYml = fs.readFileSync(path.join(ROOT_DIR, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.ok(ciYml.includes('contents: read'), 'CI must declare least-privilege permissions');
  const usesLines = ciYml
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.startsWith('uses:'));
  assert.ok(usesLines.length >= 6, `Expected >= 6 pinned uses: lines, found ${usesLines.length}`);
  for (const line of usesLines) {
    assert.match(
      line,
      /^uses:\s+[A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+@[0-9a-f]{40}(?:\s+#.*)?$/,
      `CI action is not 40-char SHA-pinned: ${line}`,
    );
  }
});
