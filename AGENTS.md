# AGENTS.md — StellarGate x402 Policy Guard v2.0

> Machine- and judge-readable operating manual for AI coding agents and Stellar Hacks: Full Orbit reviewers.
> Repository: [https://github.com/NGrey9/stellargate-x402](https://github.com/NGrey9/stellargate-x402) · Live Console: [https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)
> Live Protocol 30 SAC Vault Contract: [`CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73`](https://stellar.expert/explorer/testnet/contract/CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73)

---

## 1. Quick Verification Commands (1-Command Checks)

Run all commands from the project root directory (requires Node.js `>= 24.0.0`, Rust + `cargo` with `wasm32v1-none`, `stellar-cli v30.0.0+` for WASM builds, and Python 3 + Playwright for browser QA):

```bash
# 1. Soroban Protocol 30 Rust SAC Vault tests (24 unit & adversarial tests, 0 warnings)
cargo test --manifest-path contracts/policy_guard/Cargo.toml --locked

# 2. Build optimized Protocol 30 Soroban WASM (stellar-cli v30.1.0, spec shaking enabled)
stellar contract build --manifest-path contracts/policy_guard/Cargo.toml

# 3. Install dev-only TypeScript types (0 runtime dependencies!) & strict typecheck
npm ci
npm run typecheck

# 4. Run full 45-test Node 24 suite (SAC vault parity, Soroban client, merchant verifier, 5-tool MCP, HTTP 402 E2E, GH013 hygiene)
npm test

# 5. Run 1-command judge demo + verify live Stellar Testnet v2.0 proof artifact
npm run demo:verify

# 6. Run Playwright Chromium live Testnet RPC & subpath audit (/stellargate-x402/, 1440x900 & 390x844, 0 errors/warnings/CSP violations)
npm run test:ui

# 7. (Optional, live network) Deploy fresh ephemeral v2.0 SAC Vault & regenerate proofs/testnet-proof.json
npm run testnet:proof
```

---

## 2. Architecture Map (v2.0)

| Directory / File | Responsibility | Runtime Dependencies |
| :--- | :--- | :---: |
| `contracts/policy_guard/src/lib.rs` | Protocol 30 Soroban Rust **Non-Custodial SEP-41 SAC Vault** (`init_policy`, `deposit`, `withdraw_owner`, atomic `authorize_payment`, `preview_authorize`, `get_vault_balance`, `get_settlement_receipt`, `set_paused`, `update_allowlist`, `revoke_session`, `get_policy`, `compute_receipt_hash`). Immutable vault token, `#15` solvency, `#16` exactly-once challenge lock, `#17` burst guard, ~30d TTL extensions. | `soroban-sdk = "30.1.0"` (`#![no_std]`) |
| `contracts/policy_guard/src/test.rs` | 24 Soroban Rust unit & adversarial tests using real `register_stellar_asset_contract_v2` SAC custody, verifying exact token supply conservation, multi-agent vault isolation, multi-token (XLM + USDC) coexistence, `#15/#16/#17`, and cross-token re-init rejection. | `soroban-sdk/testutils` |
| `proxy/src/soroban-client.ts` | Zero-dep Protocol 30 Soroban RPC + Horizon client: `sorobanRpc`, `getSorobanHealth`, `getLatestLedger`, cached live ledger provider, **7-day `getEvents` retention clamp** (`Math.max(deployLedger, oldestLedger + 5)`), pure XDR `ScVal` decoder, `simulateContractCall`, `simulateAndSubmitSorobanOp`, and `verifyOnChainX402Settlement`. | `0` (Node built-ins) |
| `proxy/src/stroops.ts` | Exact `BigInt` stroop arithmetic (`1 XLM = 10_000_000n`), zero float math, canonical JSON, and 78-byte `STELLARGATE_X402V1` receipt hash matching Rust byte-for-byte. | `0` |
| `proxy/src/strkey.ts` | Pure-Node Stellar StrKey (`G...`/`S...`/`C...` SEP-0023 CRC16-XModem), ephemeral Ed25519 signers with non-leaking `toJSON()`, and Protocol 30 XDR builders. | `0` (`node:crypto`) |
| `proxy/src/x402.ts` | HTTP `402 Payment Required` (`PAYMENT-REQUIRED`, `X-PAYMENT`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`) v2 & legacy parser, validator, and header encoder. | `0` |
| `proxy/src/redactor.ts` | 3-Layer Zero-Leak Secret Redactor (L1 direct secrets/Stellar S-seeds, L2 Base64 & percent-encoded smuggling unwrapper, L3 recursive sensitive-key & Error scrubber). | `0` |
| `proxy/src/ssrf-guard.ts` | Strict SSRF guard blocking non-HTTPS, credentials-in-URL, private/metadata IPv4+IPv6, IPv4-mapped IPv6, obfuscated IPs, DNS rebinding, and malicious `3xx` redirects. | `0` (`node:dns`, `node:net`) |
| `proxy/src/ledger-store.ts` | SQLite WAL (`node:sqlite`) persistent policy & vault mirror, idempotency guard, `settled_challenges` lock (`#16`), `verified_settlement_txs` replay lock, anti-loop circuit breaker, and SHA-256 tamper-evident audit chain. | `0` (`node:sqlite`) |
| `proxy/src/policy-engine.ts` | Deterministic policy engine with 1:1 error-code parity to Soroban Rust (`#1..#17`), `deposit()`, `withdrawOwner()`, circuit breaker (`#101`), idempotency (`#102`), and SSRF (`#103`). | `0` |
| `proxy/src/http-proxy.ts` | HTTP x402 proxy & merchant verifier (`GET /health`, `POST /v1/x402/evaluate`, `POST /v1/x402/proxy-fetch`, `POST /v1/x402/verify-settlement`, `GET /v1/demo-paid-api/xlm-oracle`, `POST /v1/sessions/revoke`). | `0` (`node:http`) |
| `proxy/src/mcp-server.ts` | Native `stdio` JSON-RPC 2.0 MCP server exposing 5 tools (`stellargate_check_policy`, `stellargate_evaluate_x402_quote`, `stellargate_verify_receipt`, `stellargate_revoke_session`, `stellargate_verify_testnet_tx`). | `0` |
| `scripts/testnet-proof.mjs` | Zero-dep live Stellar Testnet v2.0 deployment & proof runner: deploys SAC Vault, proves `25.00 == 0.50 + 24.50` conservation, seeds 2nd active `probeAgent`, verifies all 5 live VM probes (`#4,#9,#10,#15,#16`). | `0` |
| `proofs/testnet-proof.json` | Verifiable live Stellar Testnet v2.0 evidence (`CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73`, 14 confirmed Testnet txs, 5 live VM probes, zero secrets). | Static JSON |
| `docs/` | Live Stellar Testnet RPC Console + Client-Side Sandbox (`connect-src 'self' https://soroban-testnet.stellar.org https://horizon-testnet.stellar.org`, 0 CDNs, 0 `innerHTML`, pure-JS XDR + CRC16 + SHA-256, inline SVG architecture diagram). | `0` |

---

## 3. Non-Negotiable Safety & Security Invariants

Agents modifying this repository MUST preserve all seven invariants:

1. **Real SEP-41 SAC Vault Custody & Immutable Token:** Custodied tokens live inside the contract (`token::Client::transfer`); `init_policy` MUST reject `existing.token != token` on re-config and preserve `vault_balance_stroops` & `expected_nonce`. Checks-Effects-Interactions applies to `deposit`, `withdraw_owner`, and `authorize_payment`.
2. **1:1 `preview_authorize` / `authorize_payment` Parity:** `#15` (`InsufficientVaultBalance`), `#16` (`ChallengeAlreadySettled`), and `#17` (`BurstRateLimitExceeded`) MUST stay inside `evaluate_and_apply`.
3. **7-Day `getEvents` Retention Clamp:** Always clamp `startLedger = Math.max(deployLedger, oldestLedger + 5)` with graceful fallback and rely on 30-day TTL `simulateTransaction` + permanent Horizon `/transactions/{hash}`.
4. **Zero Floating-Point Currency Math:** All XLM/USDC amounts MUST remain `i128` (Rust) or `BigInt` (TypeScript/Browser JS) stroops (`1 XLM = 10_000_000 stroops`).
5. **Zero Secret Leaks (GH013 & LLM Context):** Never commit or print Stellar `S...` seeds, PEM keys, or API tokens. All outbound MCP/HTTP responses MUST pass through `redactDeep()` + `assertZeroLeak()`.
6. **Strict Zero-Runtime-Dependency Policy (`"dependencies": {}`):** Root and `proxy/package.json` MUST keep `"dependencies": {}`.
7. **Strict Allowlisted Browser CSP:** `docs/index.html` allows ONLY `'self'`, `https://soroban-testnet.stellar.org`, and `https://horizon-testnet.stellar.org` in `connect-src` (`0` CDNs, `0` third-party trackers, `0` `innerHTML`, `0` inline scripts/styles).

---

## 4. MCP Client Configuration (Claude Desktop / Cursor / Codex / Antigravity)

```json
{
  "mcpServers": {
    "stellargate-policy-guard": {
      "command": "node",
      "args": ["--no-warnings=ExperimentalWarning", "proxy/src/mcp-server.ts"]
    }
  }
}
```
