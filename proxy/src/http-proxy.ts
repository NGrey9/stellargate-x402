import http from 'node:http';
import { StellarGatePolicyEngine } from './policy-engine.ts';
import { encodePaymentSignatureHeader, parseX402Challenge } from './x402.ts';
import { redactDeep } from './redactor.ts';
import { ssrfSafeFetch } from './ssrf-guard.ts';

/**
 * Zero-Dependency HTTP x402 Autonomous Payment Policy Proxy Server.
 *
 * Endpoints:
 * - GET  /health               -> Proxy health + SQLite WAL audit chain integrity proof
 * - POST /v1/x402/evaluate     -> Evaluates PAYMENT-REQUIRED / X-PAYMENT challenge against Soroban policy
 * - POST /v1/x402/proxy-fetch  -> Intercepts upstream HTTP 402, enforces policy/SSRF/breaker, retries with PAYMENT-SIGNATURE
 * - POST /v1/sessions/revoke   -> Owner emergency kill-switch
 */

const MAX_BODY_BYTES = 128 * 1024;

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

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const safe = redactDeep(payload);
  const body = JSON.stringify(safe);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}

export interface PolicyProxyServerHandle {
  server: http.Server;
  url: string;
  close(): Promise<void>;
}

export function createPolicyProxyServer(
  engine: StellarGatePolicyEngine,
  options: { currentLedgerProvider?: () => number } = {},
): http.Server {
  const getLedger = options.currentLedgerProvider ?? (() => 6_461_706);

  return http.createServer(async (req, res) => {
    const method = req.method ?? 'GET';
    const urlPath = (req.url ?? '/').split('?')[0] ?? '/';

    try {
      if (method === 'GET' && urlPath === '/health') {
        const audit = engine.store.verifyAuditChain();
        sendJson(res, 200, {
          status: 'ok',
          service: 'stellargate-x402-policy-proxy',
          network: engine.network,
          contractId: engine.contractId ?? null,
          auditChain: audit,
        });
        return;
      }

      if (method === 'POST' && urlPath === '/v1/x402/evaluate') {
        const body = await readJsonBody(req);
        const agent = String(body['agent'] ?? '');
        const nonce = BigInt(String(body['nonce'] ?? '0'));
        const ledger =
          typeof body['currentLedger'] === 'number' ? body['currentLedger'] : getLedger();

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
          typeof body['currentLedger'] === 'number' ? body['currentLedger'] : getLedger();

        // Step 1: SSRF-guarded initial upstream request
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

        // Step 2: Parse HTTP 402 PAYMENT-REQUIRED / X-PAYMENT challenge
        const headerBag: Record<string, string> = {};
        firstRes.headers.forEach((v, k) => {
          headerBag[k] = v;
        });
        const challenge = parseX402Challenge(headerBag, targetUrl);

        // Step 3: Evaluate & commit Soroban spending policy
        const decision = await engine.evaluateX402Challenge({
          agent,
          challenge,
          nonce,
          currentLedger: ledger,
          commit: true,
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

        // Step 4: Retry upstream with x402 v2 PAYMENT-SIGNATURE + legacy X-PAYMENT headers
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
          typeof body['currentLedger'] === 'number' ? body['currentLedger'] : getLedger();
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
  options: { currentLedgerProvider?: () => number } = {},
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
