# StellarGate x402 Policy Guard

**On-Chain Soroban Delegated Spending-Cap & Allowlist Vault + Zero-Dependency Node 24 x402 Autonomous Payment Proxy & Native `stdio` MCP Server for AI Agents on Stellar Protocol 30.**

Built for **Stellar Hacks: Full Orbit (DoraHacks · Stellar Development Foundation)**.

- **GitHub Repository:** [https://github.com/NGrey9/stellargate-x402](https://github.com/NGrey9/stellargate-x402)
- **Live Interactive Offline Workbench (GitHub Pages):** [https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)
- **Live Stellar Testnet Contract:** [`CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV`](https://stellar.expert/explorer/testnet/contract/CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV)
- **Agent & Judge Runbook:** [`AGENTS.md`](./AGENTS.md) · **Submission Summary:** [`DORAHACKS_SUBMISSION_DRAFT.md`](./DORAHACKS_SUBMISSION_DRAFT.md)

---

## Why StellarGate Exists

Autonomous AI coding and finance agents are adopting **HTTP `402 Payment Required` (`x402`)** to pay APIs, oracles, and compute providers per request with sub-5-second Stellar finality. Giving an AI agent a raw Stellar signing key (`S...`) creates three catastrophic failure modes:

1. **Prompt-Injection Wallet Drain:** Malicious text hidden inside an upstream API payload tricks an agent into transferring the entire wallet balance to an attacker's address.
2. **Infinite Retry Loops:** A hallucinating agent retries a paid endpoint 500 times in 60 seconds, silently exhausting treasury funds.
3. **Secret Key Leakage into LLM Context:** Raw Stellar `S...` seeds or Base64-encoded signing credentials leak into model traces, MCP tool outputs, or audit logs.

**StellarGate x402 Policy Guard** eliminates all three risks with defense-in-depth across **Soroban Rust on-chain enforcement**, **zero-dependency Node 24 x402 proxy + native `stdio` MCP guardrails**, and a **strict-CSP offline interactive workbench**.

---

## Live Stellar Testnet Verification (Protocol 30)

Every artifact below was compiled from `contracts/policy_guard/src/lib.rs` using `stellar-cli v30.1.0` (`stellar contract build --manifest-path contracts/policy_guard/Cargo.toml`, `wasm32v1-none`, `14,265 bytes` optimized) and deployed/executed on **LIVE Stellar Testnet (`https://soroban-testnet.stellar.org` & `https://horizon-testnet.stellar.org`)** with **RAM-only ephemeral keys** (`0` secrets or binary `.wasm` blobs committed to git — rebuild locally anytime and verify against the SHA-256 + 9 real Testnet tx hashes in [`proofs/testnet-proof.json`](./proofs/testnet-proof.json)):

| Proof Artifact | Live Stellar Testnet Identifier | Explorer Link |
| :--- | :--- | :--- |
| **Compiled Soroban WASM SHA-256** | `1cf88670dca595c0a9b1095a42a9f7b9fa35ac35848917e0b5d880ed37112644` (`14,265 bytes`) | — |
| **Deployed PolicyGuard Contract ID** | `CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV` | [View Contract on Stellar Expert](https://stellar.expert/explorer/testnet/contract/CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV) |
| **1. Upload Protocol 30 WASM** | `f746cc9cac7bf72c6b7120647fd5e077e1c995a626eb2c2eaeb2e1f99cf12e03` *(Ledger `6461858`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/f746cc9cac7bf72c6b7120647fd5e077e1c995a626eb2c2eaeb2e1f99cf12e03) |
| **2. Deploy PolicyGuard Instance** | `88b63ea782973a08390ebc260f13caa0ad90ca149d67958b993a59ae5deab11a` *(Ledger `6461859`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/88b63ea782973a08390ebc260f13caa0ad90ca149d67958b993a59ae5deab11a) |
| **3. `init_policy` (Owner-Signed)** | `4797ea07db158d92f1e73bda9f71e90b7cbfb5ff10d47957c50e99294d1b6007` *(Ledger `6461860`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/4797ea07db158d92f1e73bda9f71e90b7cbfb5ff10d47957c50e99294d1b6007) |
| **4. `authorize_payment` (`0.50 XLM`)** | `30f63d44e89148474f466abceb79c4fb465ccd7e88963d3d1fd699685483ee28` *(Ledger `6461861`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/30f63d44e89148474f466abceb79c4fb465ccd7e88963d3d1fd699685483ee28) |
| **5. Live Soroban VM Attack Simulation** | `25.0 XLM` prompt-injection drain to attacker -> **`HostError: Error(Contract, #9)` (`RecipientNotAllowed`)** | Verified via `simulateTransaction` |
| **6. `revoke_session` (Kill-Switch)** | `ba6818d3f6198f56d581ac561c2e4721b85a90f3df36cedb080569a468265eb3` *(Ledger `6461862`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/ba6818d3f6198f56d581ac561c2e4721b85a90f3df36cedb080569a468265eb3) |
| **7. Horizon x402 Payment Settlement** | `a63254735fc88833434291529cb11ca21405a7cca45199db46ea51cfb7cb53f0` *(Ledger `6461863`, `MemoHash = receiptHash`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/a63254735fc88833434291529cb11ca21405a7cca45199db46ea51cfb7cb53f0) |

### 4-Way Cryptographic Receipt Hash Parity

Every authorized payment computes a fixed **78-byte canonical SHA-256 digest** (`"STELLARGATE_X402V1" || nonce_u64_be || amount_i128_be || ledger_u32_be || challenge_hash_32`) verified byte-for-byte across **four independent runtimes** on two distinct vectors:

| Verification Vector | Inputs (`nonce`, `amount`, `ledger`, `challengeHash`) | Verified Canonical SHA-256 Digest | Runtimes Matching Byte-for-Byte |
| :--- | :--- | :--- | :--- |
| **Live Testnet Tx (`Ledger 6461861`)** | `nonce=0`, `5_000_000` stroops (`0.50 XLM`), `ledger=6461861`, `8931a807...6175c` | `1081e1a6cc34ba88b5aa93cdec94bc8f7ae56284f18e64d45c74ad32dec4d7d8` | **Live Stellar Testnet Soroban Protocol 30 VM** (`last_receipt_hash` in tx `ba6818d3...`) == **Node 24 Proxy** (`test 03`) == **Browser Workbench** (`docs/app.js`) |
| **Deterministic Golden Vector (`Ledger 6461706`)** | `nonce=0`, `5_000_000` stroops (`0.50 XLM`), `ledger=6461706`, `4242...4242` | `cdff6dff23bb648a55bb339acc7bdcf32cf5bb91bb0a6dee0c09e6a187bb959d` | **Local Soroban Rust Host** (`test_16`) == **Node 24 Proxy** (`test 03`) == **Browser Workbench** (`playwright-audit.py`) |

---

## System Architecture

```mermaid
flowchart LR
    Agent["AI Agent (Claude / Cursor / Codex / Autonomous Bot)"]
    MCP["Native stdio MCP Server<br/>(proxy/src/mcp-server.ts · 0 deps)<br/>3-Layer Zero-Leak Redactor"]
    Proxy["HTTP x402 Policy Proxy<br/>(proxy/src/http-proxy.ts · 0 deps)<br/>BigInt Stroops · SSRF Guard · Circuit Breaker"]
    SQLite["SQLite WAL Ledger<br/>Idempotency + SHA-256 Audit Chain"]
    Soroban["Soroban Protocol 30 Vault<br/>(contracts/policy_guard/src/lib.rs)<br/>Per-Tx Cap · Rolling Window · Allowlist · Nonce"]
    Horizon["Stellar Horizon Settlement<br/>MemoHash = Canonical Receipt SHA-256"]

    Agent -->|"JSON-RPC stdio"| MCP
    Agent -->|"HTTP 402 Payment Required"| Proxy
    MCP --> Proxy
    Proxy --> SQLite
    Proxy -->|"Protocol 30 XDR + Ed25519"| Soroban
    Soroban -->|"ALLOW (Code #0) / BLOCK (#4-#14)"| Horizon
```

```text
AI Agent (Claude / Cursor / Codex / Autonomous Finance Bot)
   │
   ├──► Native stdio MCP Server (proxy/src/mcp-server.ts — 0 runtime deps)
   │      • stellargate_check_policy
   │      • stellargate_evaluate_x402_quote
   │      • stellargate_verify_receipt
   │      • stellargate_revoke_session
   │      • 3-Layer Zero-Leak Secret Redactor (L1 regex, L2 Base64/URL unwrap, L3 deep key scrub)
   │
   ├──► Autonomous HTTP x402 Policy Proxy (proxy/src/http-proxy.ts — 0 runtime deps)
   │      • Parses PAYMENT-REQUIRED / X-PAYMENT challenges with BigInt stroops (0 floats)
   │      • Strict SSRF Guard (IPv4/IPv6/mapped/obfuscated/DNS-rebinding/3xx redirect check)
   │      • Anti-Loop Circuit Breaker (consecutive denials + burst velocity trips)
   │      • SQLite WAL Idempotency Store + SHA-256 Tamper-Evident Audit Chain
   │
   └──► Soroban Protocol 30 Smart Contract (contracts/policy_guard/src/lib.rs — Rust)
          • owner.require_auth() & agent.require_auth()
          • per_tx_cap_stroops, window_cap_stroops, exact-multiple window_ledgers rollover
          • Bounded allowed_recipients allowlist (<= 32)
          • Monotonic uint64 nonce replay protection preserved across re-init
          • Checked i128 arithmetic (0 overflow panics) + instant revoke_session() / set_paused()
```

---

## 60-Second Judge Verification Checklist (`Stellar Hacks: Full Orbit`)

| Rubric Criterion | Weight | 1-Step Verification | Expected Proof |
| :--- | :---: | :--- | :--- |
| **Working Product** | 30% | Open [Live Workbench](https://ngrey9.github.io/stellargate-x402/) + click Scenarios 1, 2, 3 + verify [Testnet Contract](https://stellar.expert/explorer/testnet/contract/CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV) | `AUTHORIZED` / `BLOCKED (#9, #10)` / `SESSION_REVOKED (#4)`, `4-WAY HASH VERIFIED`, `9` live Testnet txs (`HTTP 200`), `0px` mobile/desktop overflow |
| **Innovation** | 25% | Run `npm run demo:verify` + inspect `proxy/src/mcp-server.ts` & `proxy/src/strkey.ts` | First zero-dep Protocol 30 Soroban + HTTP `402` (`x402` v2) + native `stdio` MCP payment guardrail with 4-way cryptographic receipt parity |
| **Market Fit** | 25% | Inspect prompt-injection drain block (`HostError: Error(Contract, #9)`) & 3-Layer Secret Redactor (`test 18-20`) | Eliminates wallet drains, infinite agent retry loops, and `S...` seed leaks for enterprise & developer AI agent treasuries |
| **Code Quality** | 20% | Run `cargo test --manifest-path contracts/policy_guard/Cargo.toml --locked`, `npm run typecheck`, `npm test`, `npm run test:ui` | `16/16` Rust PASS, `0` `tsc` errors, `37/37` Node 24 tests PASS, Playwright subpath + active XSS audit PASS, `"dependencies": {}`, SHA-pinned CI green |

---

## How to Run & Verify (Judge Quickstart)

Prerequisites: **Node.js >= 24.0.0**, **Rust (`cargo` + `wasm32v1-none`)**, **Python 3 + Playwright** (for Chromium UI audit).

```bash
# 1. Run all 16 Soroban Rust smart contract tests
cargo test --manifest-path contracts/policy_guard/Cargo.toml

# 2. (Optional) Compile optimized Protocol 30 Soroban WASM from source (0 .wasm binaries committed)
stellar contract build --manifest-path contracts/policy_guard/Cargo.toml

# 3. Install dev-only TypeScript types (0 runtime dependencies!) and run strict typecheck
npm ci
npm run typecheck

# 4. Run all 37 Node 24 unit, security, SQLite WAL, stdio MCP E2E, HTTP x402 proxy E2E & hygiene tests
npm test

# 5. Run 1-command judge demo (verifies all 3 x402 scenarios + live Testnet proof artifact)
npm run demo:verify

# 6. Run Chromium Playwright subpath audit (/stellargate-x402/, 1440x900 & 390x844, 0px overflow, 0 errors, XSS probe)
npm run test:ui

# 7. (Optional) Re-run live Stellar Testnet proof with fresh ephemeral accounts (after step 2 build)
npm run testnet:proof
```

### Open the Zero-Install Dark-Mode Browser Workbench

Launch the hosted workbench at **[https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)** or serve `docs/` locally — strict CSP (`connect-src 'none'`), `0` CDN calls, `0` `innerHTML`, subpath-safe `./` assets:

- **Scenario 1:** Valid `0.50 XLM` x402 API micropayment to allowlisted merchant → `AUTHORIZED` + canonical SHA-256 receipt hash.
- **Scenario 2:** Prompt-injected agent tries to send `25.00 XLM` to attacker wallet → `BLOCKED` (`Error #9 RECIPIENT_NOT_ALLOWED` + `Error #10 EXCEEDS_PER_TX_CAP`).
- **Scenario 3:** Owner triggers **Emergency Revoke** → `SESSION REVOKED` (`Error #4 SESSION_REVOKED` on all calls immediately).

---

## Ecosystem Integration (`Stellar '26 Mixtape`)

- **Protocol 30 Soroban (`soroban-sdk = "30.1.0"`):** Built with `#[contractevent]`, `wasm32v1-none`, and `stellar-cli v30.1.0` spec shaking.
- **Smart Account Kit (`stellar/smart-account-kit`):** Mirrors delegated signer + spending-limit policy semantics so passkey-controlled smart accounts can plug `StellarGatePolicyGuard` directly into agent context rules.
- **Stellar Raven MCP (`stellar-experimental/stellar-raven`):** Complements Raven's remote documentation/data MCP server with a local, zero-dependency, zero-leak **payment guardrail MCP server**.
- **x402 v2 on Stellar:** Native `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, and legacy `X-PAYMENT` support with ledger-based expiration bounds (`validUntilLedger`).

---

## Security, Contributing & License

- **Security Policy & Vulnerability Reporting:** See [`SECURITY.md`](./SECURITY.md)
- **Contributing Guide:** See [`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **License:** MIT License (`Copyright (c) 2026 Nguyen Thanh Nhan / VeriStack Studio (NGrey9)`) — see [`LICENSE`](./LICENSE).
