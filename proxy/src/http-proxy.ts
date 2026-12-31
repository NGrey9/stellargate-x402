import http from 'node:http';
import process from 'node:process';
import { StellarGatePolicyEngine } from './policy-engine.ts';
import {
  decodePaymentHeader,
  encodePaymentRequiredHeader,
  encodePaymentSignatureHeader,
  parseX402Challenge,
} from './x402.ts';
import { computeCanonicalReceiptHash, parseStroopsExact } from './stroops.ts';
import { redactDeep } from './redactor.ts';
import { ssrfSafeFetch } from './ssrf-guard.ts';
import {
  createCachedLedgerProvider,
  verifyOnChainX402Settlement,
  type OnChainSettlementVerification,
} from './soroban-client.ts';
import { keypairFromRawSeed } from './strkey.ts';

/**
 * Zero-Dependency HTTP x402 Autonomous Payment Policy Proxy & Merchant Verifier Server.
 *
 * Endpoints:
 * - GET  /health                    -> Proxy health + SQLite WAL audit chain integrity proof
 * - POST /v1/x402/evaluate          -> Evaluates PAYMENT-REQUIRED / X-PAYMENT challenge against Soroban policy
 * - POST /v1/x402/proxy-fetch       -> Intercepts upstream HTTP 402, enforces policy/SSRF/breaker, retries with PAYMENT-SIGNATURE
 * - POST /v1/x402/verify-settlement -> Verifies live Stellar Testnet txHash on Soroban RPC + Horizon with replay lock
 * - GET  /v1/demo-paid-api/xlm-oracle -> Real HTTP 402 merchant demo endpoint verifying PAYMENT-SIGNATURE & returning 200 OK
 * - POST /v1/sessions/revoke        -> Owner emergency kill-switch
 */

const MAX_BODY_BYTES = 128 * 1024;
const DEMO_ORACLE_PRICE_STROOPS = 5_000_000n; // 0.50 XLM

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new Error('BODY_TOO_LARGE');
    }
    chunks.push(buf);
  }
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  return JSON.parse(text) as Record<string, unknown>;
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  payload: unknown,
  extraHeaders: Record<string, string> = {},
): void {
  const safe = redactDeep(payload);
  const body = JSON.stringify(safe);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...extraHeaders,
  });
  res.end(body);
}

export interface PolicyProxyServerOptions {
  currentLedgerProvider?: () => number | Promise<number>;
  settlementVerifier?: (params: {
    txHash: string;
    expectedContractId?: string;
    expectedRecipient?: string;
    expectedAmountStroops?: bigint;
    expectedReceiptHash?: string;
  }) => Promise<OnChainSettlementVerification>;
  merchantPayTo?: string;
}

export interface PolicyProxyServerHandle {
  server: http.Server;
  url: string;
  close(): Promise<void>;
}

export function createPolicyProxyServer(
  engine: StellarGatePolicyEngine,
  options: PolicyProxyServerOptions = {},
): http.Server {
  const fallbackLedgerFn = () => {
    const latestSessionLedger = engine.store.getLatestKnownSessionLedger();
    if (latestSessionLedger !== null) return latestSessionLedger + 6;
    return Math.max(1, Math.floor((Date.now() - 1_765_000_000_000) / 5_000) + 6_000_000);
  };

  const liveCachedProvider =
    process.env['STELLARGATE_LIVE_RPC'] === '1'
      ? createCachedLedgerProvider({
          sorobanRpcUrl: engine.sorobanRpcUrl,
          horizonUrl: engine.horizonUrl,
          ssrfOptions: engine.ssrfOptions,
          fallbackLedger: fallbackLedgerFn,
        })
      : null;

  const getLedger = async (): Promise<number> => {
    if (options.currentLedgerProvider) {
      return await options.currentLedgerProvider();
    }
    if (liveCachedProvider) {
      return await liveCachedProvider();
    }
    return fallbackLedgerFn();
  };

  const verifySettlement =
    options.settlementVerifier ??
    ((params) =>
      verifyOnChainX402Settlement({
        ...params,
        options: {
          sorobanRpcUrl: engine.sorobanRpcUrl,
          horizonUrl: engine.horizonUrl,
          ssrfOptions: engine.ssrfOptions,
        },
      }));

  const defaultMerchant =
    options.merchantPayTo ?? keypairFromRawSeed(Buffer.alloc(32, 0x33)).publicKey;

  const redeemedOracleReceipts = new Set<string>();

  return http.createServer(async (req, res) => {
    const method = req.method ?? 'GET';
    const urlPath = (req.url ?? '/').split('?')[0] ?? '/';

    try {
      if (method === 'GET' && urlPath === '/health') {
        const audit = engine.store.verifyAuditChain();
        sendJson(res, 200, {
          status: 'ok',
          version: '2.0.0',
          service: 'stellargate-x402-policy-proxy',
          network: engine.network,
          contractId: engine.contractId ?? null,
          liveRpcEnabled: process.env['STELLARGATE_LIVE_RPC'] === '1',
          auditChain: audit,
        });
        return;
      }

      if (method === 'GET' && urlPath === '/v1/demo-paid-api/xlm-oracle') {
        const ledger = await getLedger();
        const sigHeader = req.headers['payment-signature'] ?? req.headers['x-payment'];
        const rawSig = Array.isArray(sigHeader) ? sigHeader[0] : sigHeader;

        if (!rawSig) {
          const hostHeader = req.headers.host ?? '127.0.0.1';
          const resourceUrl = `http://${hostHeader}/v1/demo-paid-api/xlm-oracle`;
          const idemHeader = req.headers['x-idempotency-key'];
          const idemKey =
            typeof idemHeader === 'string' && idemHeader.trim().length > 0
              ? idemHeader.trim()
              : `demo-oracle-${ledger}`;

          const paymentRequired = encodePaymentRequiredHeader({
            network: engine.network,
            payTo: defaultMerchant,
            amountStroops: DEMO_ORACLE_PRICE_STROOPS,
            asset: 'XLM:native',
            resourceUrl,
            description: 'StellarGate v2.0 Live XLM/USDC Oracle Snapshot (0.50 XLM)',
            validUntilLedger: ledger + 120,
            idempotencyKey: idemKey,
          });

          sendJson(
            res,
            402,
            {
              error: 'PAYMENT_REQUIRED',
              message: 'Supply x402 v2 PAYMENT-SIGNATURE header backed by StellarGate SAC Vault receipt',
              amountStroops: DEMO_ORACLE_PRICE_STROOPS.toString(),
              payTo: defaultMerchant,
              validUntilLedger: ledger + 120,
            },
            { 'payment-required': paymentRequired },
          );
          return;
        }

        const decoded = decodePaymentHeader(rawSig);
        const payload = (decoded['payload'] ?? {}) as Record<string, unknown>;
        const nonce = BigInt(String(payload['nonce'] ?? '0'));
        const amountStroops = parseStroopsExact(String(payload['amountStroops'] ?? '0'));
        const receiptLedger = Number(payload['ledger'] ?? 0);
        const challengeHash = String(payload['challengeHash'] ?? '');
        const receiptHash = String(payload['receiptHash'] ?? '').toLowerCase();
        const txHash = typeof payload['txHash'] === 'string' ? payload['txHash'] : undefined;

        const expectedHash = computeCanonicalReceiptHash(
          nonce,
          amountStroops,
          receiptLedger,
          challengeHash,
        );
        if (expectedHash !== receiptHash || amountStroops < DEMO_ORACLE_PRICE_STROOPS) {
          sendJson(res, 403, {
            error: 'INVALID_PAYMENT_SIGNATURE',
            message: 'Canonical STELLARGATE_X402V1 receipt hash or amount check failed',
          });
          return;
        }

        if (redeemedOracleReceipts.has(receiptHash)) {
          sendJson(res, 409, {
            error: 'RECEIPT_ALREADY_REDEEMED',
            message: 'Exactly-once merchant replay protection rejected duplicate receiptHash',
          });
          return;
        }

        if (txHash) {
          if (engine.store.hasVerifiedTxHash(txHash)) {
            sendJson(res, 409, {
              error: 'TX_HASH_ALREADY_REDEEMED',
              message: 'On-chain transaction hash was already redeemed for a paid response',
            });
            return;
          }
          if (options.settlementVerifier || process.env['STELLARGATE_LIVE_RPC'] === '1') {
            const chainCheck = await verifySettlement({
              txHash,
              expectedContractId: engine.contractId,
              expectedRecipient: defaultMerchant,
              expectedAmountStroops: amountStroops,
              expectedReceiptHash: receiptHash,
            });
            if (!chainCheck.verified) {
              sendJson(res, 402, {
                error: 'ONCHAIN_SETTLEMENT_UNVERIFIED',
                verification: chainCheck,
              });
              return;
            }
            engine.store.recordVerifiedTxHash({
              txHash,
              contractId: engine.contractId,
              receiptHash,
              ledger: chainCheck.ledger,
            });
          }
        }

        redeemedOracleReceipts.add(receiptHash);
        const paymentResponse = Buffer.from(
          JSON.stringify({
            settled: true,
            receiptHash,
            ...(txHash ? { txHash } : {}),
            verifiedAtLedger: ledger,
          }),
          'utf8',
        ).toString('base64url');

        sendJson(
          res,
          200,
          {
            pair: 'XLM/USDC',
            price: '0.4215',
            protocolVersion: 30,
            vaultMode: 'SEP-41-SAC',
            ledger,
            settledReceiptHash: receiptHash,
            ...(txHash ? { settledTxHash: txHash } : {}),
          },
          { 'payment-response': paymentResponse },
        );
        return;
      }

      if (method === 'POST' && urlPath === '/v1/x402/verify-settlement') {
        const body = await readJsonBody(req);
        const txHash = String(body['txHash'] ?? '').trim().toLowerCase();
        if (!/^[0-9a-f]{64}$/.test(txHash)) {
          sendJson(res, 400, {
            verified: false,
            error: 'INVALID_TX_HASH',
            message: 'txHash must be a 64-character hex string',
          });
          return;
        }

        if (engine.store.hasVerifiedTxHash(txHash)) {
          sendJson(res, 409, {
            verified: false,
            reasonCode: 'REPLAY_TX_HASH',
            txHash,
            message: 'Transaction hash has already been redeemed; replay blocked',
          });
          return;
        }

        const expectedContractId =
          typeof body['expectedContractId'] === 'string' && body['expectedContractId'].trim()
            ? body['expectedContractId'].trim()
            : engine.contractId;
        const expectedRecipient =
          typeof body['expectedRecipient'] === 'string' && body['expectedRecipient'].trim()
            ? body['expectedRecipient'].trim()
            : undefined;
        const expectedAmountStroops =
          body['expectedAmountStroops'] !== undefined
            ? parseStroopsExact(String(body['expectedAmountStroops']))
            : undefined;
        const expectedReceiptHash =
          typeof body['expectedReceiptHash'] === 'string' && body['expectedReceiptHash'].trim()
            ? body['expectedReceiptHash'].trim().toLowerCase()
            : undefined;

        const verification = await verifySettlement({
          txHash,
          expectedContractId,
          expectedRecipient,
          expectedAmountStroops,
          expectedReceiptHash,
        });

        if (!verification.verified) {
          sendJson(res, 402, { verified: false, verification });
          return;
        }

        engine.store.recordVerifiedTxHash({
          txHash,
          contractId: expectedContractId,
          receiptHash: expectedReceiptHash,
          ledger: verification.ledger,
        });

        sendJson(res, 200, { verified: true, verification });
        return;
      }

      if (method === 'POST' && urlPath === '/v1/x402/evaluate') {
        const body = await readJsonBody(req);
        const agent = String(body['agent'] ?? '');
        const nonce = BigInt(String(body['nonce'] ?? '0'));
        const ledger =
          typeof body['currentLedger'] === 'number' ? body['currentLedger'] : await getLedger();

        const challengeInput =
          typeof body['paymentRequiredHeader'] === 'string'
            ? body['paymentRequiredHeader']
            : body['challenge'] && typeof body['challenge'] === 'object'
              ? (body['challenge'] as Record<string, unknown>)
              : req.headers;

        const challenge = parseX402Challenge(
          challengeInput as Record<string, string | undefined>,
          String(body['resourceUrl'] ?? ''),
        );

        const decision = await engine.evaluateX402Challenge({
          agent,
          challenge,
          nonce,
          currentLedger: ledger,
          commit: body['dryRun'] !== true,
        });

        const status = decision.allowed ? 200 : 403;
        const paymentSignatureHeader = decision.receipt
          ? encodePaymentSignatureHeader(decision.receipt)
          : undefined;

        sendJson(res, status, {
          decision,
          challenge,
          ...(paymentSignatureHeader ? { paymentSignatureHeader } : {}),
        });
        return;
      }

      if (method === 'POST' && urlPath === '/v1/x402/proxy-fetch') {
        const body = await readJsonBody(req);
        const agent = String(body['agent'] ?? '');
        const targetUrl = String(body['url'] ?? '');
        const nonce = BigInt(String(body['nonce'] ?? '0'));
        const ledger =
          typeof body['currentLedger'] === 'number' ? body['currentLedger'] : await getLedger();
        const txHash =
          typeof body['txHash'] === 'string' && body['txHash'].trim()
            ? body['txHash'].trim().toLowerCase()
            : undefined;

        const firstRes = await ssrfSafeFetch(targetUrl, { method: 'GET' }, engine.ssrfOptions);

        if (firstRes.status !== 402) {
          const text = await firstRes.text();
          sendJson(res, firstRes.status, {
            proxied: true,
            paymentTriggered: false,
            upstreamStatus: firstRes.status,
            upstreamBody: text,
          });
          return;
        }

        const headerBag: Record<string, string> = {};
        firstRes.headers.forEach((v, k) => {
          headerBag[k] = v;
        });
        const challenge = parseX402Challenge(headerBag, targetUrl);

        const decision = await engine.evaluateX402Challenge({
          agent,
          challenge,
          nonce,
          currentLedger: ledger,
          commit: true,
          txHash,
        });

        if (!decision.allowed || !decision.receipt) {
          sendJson(res, 403, {
            proxied: false,
            paymentTriggered: true,
            blockedByPolicy: true,
            decision,
            challenge,
          });
          return;
        }

        const paymentSig = encodePaymentSignatureHeader(decision.receipt);
        const retryRes = await ssrfSafeFetch(
          targetUrl,
          {
            method: 'GET',
            headers: {
              'payment-signature': paymentSig,
              'x-payment': paymentSig,
              'x-idempotency-key': challenge.idempotencyKey,
            },
          },
          engine.ssrfOptions,
        );

        const upstreamBody = await retryRes.text();
        sendJson(res, retryRes.status, {
          proxied: true,
          paymentTriggered: true,
          upstreamStatus: retryRes.status,
          upstreamBody,
          paymentResponseHeader: retryRes.headers.get('payment-response'),
          decision,
          challenge,
        });
        return;
      }

      if (method === 'POST' && urlPath === '/v1/sessions/revoke') {
        const body = await readJsonBody(req);
        const owner = String(body['owner'] ?? '');
        const agent = String(body['agent'] ?? '');
        const ledger =
          typeof body['currentLedger'] === 'number' ? body['currentLedger'] : await getLedger();
        const revoked = engine.revokeSession(owner, agent, ledger);
        sendJson(res, 200, { revoked: true, session: revoked });
        return;
      }

      sendJson(res, 404, { error: 'NOT_FOUND', path: urlPath });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const status = msg.startsWith('SSRF_BLOCKED') || msg === 'UNAUTHORIZED_OWNER' ? 403 : 400;
      sendJson(res, status, { error: msg });
    }
  });
}

export async function startPolicyProxyServer(
  engine: StellarGatePolicyEngine,
  port = 0,
  host = '127.0.0.1',
  options: PolicyProxyServerOptions = {},
): Promise<PolicyProxyServerHandle> {
  const server = createPolicyProxyServer(engine, options);
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve());
  });
  const addr = server.address();
  const actualPort = typeof addr === 'object' && addr ? addr.port : port;
  return {
    server,
    url: `http://${host}:${actualPort}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
