# AGENTS.md — StellarGate x402 Policy Guard

> Machine- and judge-readable operating manual for AI coding agents and Stellar Hacks: Full Orbit reviewers.
> Repository: [https://github.com/NGrey9/stellargate-x402](https://github.com/NGrey9/stellargate-x402) · Live Workbench: [https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)
> Aligned with Stellar Development Foundation (`stellar/stellar-dev-skill`), Protocol 30 Soroban (`soroban-sdk 30.1.0`), OpenZeppelin Smart Account delegation semantics (`stellar/smart-account-kit`), and MCP tooling (`stellar-experimental/stellar-raven`).

---

## 1. Quick Verification Commands (1-Command Checks)

Run all commands from the project root directory (requires Node.js `>= 24.0.0`, Rust + `cargo` with `wasm32v1-none`, and Python 3 + Playwright for the browser workbench audit):

```bash
# 1. Soroban Rust smart contract unit tests (16 tests, Protocol 30 host)
cargo test --manifest-path contracts/policy_guard/Cargo.toml

# 2. Build optimized Protocol 30 Soroban WASM (requires stellar-cli v30.0.0+)
stellar contract build --manifest-path contracts/policy_guard/Cargo.toml

# 3. Install dev-only TypeScript typechecker (0 runtime dependencies!) & typecheck
npm ci
npm run typecheck

# 4. Run full 37-test Node 24 suite (unit, adversarial security, SQLite WAL, stdio MCP E2E, HTTP x402 proxy E2E, GH013/local-path/OSS hygiene)
npm test

# 5. Run 1-command judge demo + verify live Stellar Testnet proof artifact
npm run demo:verify

# 6. Run Playwright Chromium subpath audit (/stellargate-x402/, 1440x900 & 390x844, 0px overflow, 0 errors, XSS probe)
npm run test:ui

# 7. (Optional, live network) Deploy fresh ephemeral Soroban contract & execute live Testnet proof transactions
npm run testnet:proof
```

---

## 2. Architecture Map

| Directory / File | Responsibility | Runtime Dependencies |
| :--- | :--- | :---: |
| `contracts/policy_guard/src/lib.rs` | Soroban Protocol 30 Rust smart contract: Delegated AI Agent Spending-Cap & Allowlist Policy Vault (`init_policy`, `authorize_payment`, `preview_authorize`, `set_paused`, `update_allowlist`, `revoke_session`, `get_policy`, `compute_receipt_hash`). | `soroban-sdk = "30.1.0"` (`#![no_std]`) |
| `contracts/policy_guard/src/test.rs` | 16 Soroban Rust unit tests covering caps, allowlists, expiry, monotonic nonces, exact window alignment, checked `i128` overflow, pause/revoke, explicit `require_auth()` enforcement, and golden 78-byte SHA-256 receipt vector. | `soroban-sdk/testutils` |
| `proxy/src/stroops.ts` | Exact `BigInt` stroop arithmetic (`1 XLM = 10_000_000n`), zero float math, canonical JSON, and 78-byte `STELLARGATE_X402V1` receipt hash matching Rust byte-for-byte. | `0` (Node built-ins) |
| `proxy/src/strkey.ts` | Pure-Node Stellar StrKey (`G...` / `S...` / `C...` CRC16-XModem), ephemeral Ed25519 signers with non-leaking `toJSON()`, and Protocol 30 XDR builders (`Payment`, `ManageData`, `UploadContractWasm`, `CreateContract`, `InvokeContract`). | `0` (`node:crypto`) |
| `proxy/src/x402.ts` | HTTP `402 Payment Required` (`PAYMENT-REQUIRED`, `X-PAYMENT`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`) v2 & legacy parser, validator, and header encoder. | `0` |
| `proxy/src/redactor.ts` | 3-Layer Zero-Leak Secret Redactor (L1 direct secrets/Stellar S-seeds, L2 Base64 & percent-encoded smuggling unwrapper, L3 recursive sensitive-key & Error scrubber). | `0` |
| `proxy/src/ssrf-guard.ts` | Strict SSRF guard blocking non-HTTPS, credentials-in-URL, loopback/RFC1918/CGNAT/metadata IPv4+IPv6, IPv4-mapped IPv6, obfuscated integer/hex/octal IPs, DNS rebinding, and malicious `3xx` redirects. | `0` (`node:dns`, `node:net`) |
| `proxy/src/ledger-store.ts` | SQLite WAL (`node:sqlite`) persistent policy mirror, idempotency replay guard, anti-loop circuit breaker, and tamper-evident SHA-256 hash-chained audit ledger. | `0` (`node:sqlite`) |
| `proxy/src/policy-engine.ts` | Deterministic policy evaluator with 1:1 error-code parity to Soroban Rust (`#1..#14`), circuit breaker (`#101`), idempotency (`#102`), SSRF (`#103`), and Soroban RPC health client. | `0` |
| `proxy/src/http-proxy.ts` | Live HTTP autonomous payment policy proxy (`GET /health`, `POST /v1/x402/evaluate`, `POST /v1/x402/proxy-fetch`, `POST /v1/sessions/revoke`). | `0` (`node:http`) |
| `proxy/src/mcp-server.ts` | Native `stdio` JSON-RPC 2.0 MCP server (Content-Length & NDJSON auto-detect) exposing `stellargate_check_policy`, `stellargate_evaluate_x402_quote`, `stellargate_verify_receipt`, and `stellargate_revoke_session`. | `0` |
| `scripts/testnet-proof.mjs` | Zero-dependency live Stellar Testnet proof runner using RAM-only ephemeral keys; deploys compiled WASM, invokes contract lifecycle, simulates on-chain attack rejection, and settles Horizon x402 payment. | `0` |
| `proofs/testnet-proof.json` | Verifiable live Stellar Testnet evidence (Protocol 30 Contract ID `CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV` + 9 Testnet tx hashes + Soroban VM return XDR). | Static JSON |
| `docs/` | Offline dark-mode interactive browser workbench (`Strict CSP connect-src 'none'`, `0` CDN, `0` `innerHTML`, `0` inline style/handlers, pure-JS SHA-256 + `BigInt` stroops). | `0` |

---

## 3. Non-Negotiable Safety & Security Invariants

Agents modifying this repository MUST preserve all six invariants:

1. **Zero Floating-Point Currency Math:** All XLM/USDC amounts MUST remain `i128` (Rust) or `BigInt` (TypeScript/Browser JS) stroops (`1 XLM = 10_000_000 stroops`). Never introduce `Number` floats in payment validation.
2. **Checked Arithmetic & Aligned Ledger Windows:** Soroban contract MUST use `checked_add`, `checked_sub`, and `checked_mul`. Window rollovers MUST advance `window_start_ledger` by exact multiples of `window_ledgers` to prevent boundary-sliding bypasses.
3. **Strict Auth & Replay Protection:** `owner.require_auth()` is required for `init_policy`, `set_paused`, `update_allowlist`, and `revoke_session`. `agent.require_auth()` is required for `authorize_payment`. Monotonic `nonce == expected_nonce` MUST be preserved across session re-delegation.
4. **Zero Secret Leaks (GH013 & LLM Context):** Never commit or print Stellar `S...` secret seeds, PEM private keys, or API tokens. Even unit tests MUST construct synthetic seeds dynamically at runtime via `crypto.randomBytes(32)`. All MCP & HTTP proxy responses MUST pass through `redactDeep()` + `assertZeroLeak()`.
5. **Strict Zero-Runtime-Dependency Policy (`"dependencies": {}`):** `proxy/package.json` and root `package.json` MUST keep `"dependencies": {}`. Only `typescript` and `@types/node` are permitted in root `devDependencies`.
6. **4-Way Cryptographic Receipt Parity:** The canonical 78-byte SHA-256 preimage (`"STELLARGATE_X402V1" || nonce_u64_be || amount_i128_be || ledger_u32_be || challenge_hash_32`) MUST remain identical across Live Testnet Soroban VM, local Rust tests, Node 24 TypeScript proxy, and `docs/app.js`.

---

## 4. MCP Client Configuration (Claude Desktop / Cursor / Codex / Antigravity)

Pair `stellargate-x402-policy-guard` alongside **Stellar Raven** (`https://raven.stellar.org`) so AI agents can research Stellar protocols via Raven while enforcing hard on-chain spending guardrails locally via StellarGate:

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
