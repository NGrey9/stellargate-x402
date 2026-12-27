# DoraHacks Submission Draft — Stellar Hacks: Full Orbit

## Project Name
**StellarGate x402 Policy Guard**

## Public Links
- **Open-Source Repository (MIT):** `https://github.com/NGrey9/stellargate-x402`
- **Live Interactive Browser Workbench (GitHub Pages, Strict-CSP Offline):** `https://ngrey9.github.io/stellargate-x402/`
- **Live Stellar Testnet Contract (Protocol 30):** `https://stellar.expert/explorer/testnet/contract/CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV`

## Tagline
On-chain Soroban Protocol 30 Delegated AI Agent Spending-Cap & Allowlist Vault + Zero-Dependency Node 24 x402 Payment Policy Proxy & Native `stdio` MCP Server.

## Problem Statement
HTTP `402 Payment Required` (`x402`) unlocks autonomous per-request micropayments for AI agents on Stellar, but giving an autonomous agent direct signing authority exposes treasuries to three critical risks:
1. **Prompt-injection wallet drains** redirecting funds to attacker addresses or exceeding budgets.
2. **Runaway retry loops** burning balances through repetitive paid API calls.
3. **Secret seed exfiltration** where raw or Base64/URL-encoded Stellar `S...` seeds leak into LLM context windows or MCP logs.

## Solution Overview
**StellarGate x402 Policy Guard** provides full-stack defense-in-depth across three tightly integrated layers with **4-way cryptographic hash parity**:

1. **Soroban Protocol 30 Rust Smart Contract (`contracts/policy_guard/`):**
   - `soroban-sdk = "30.1.0"` (`#![no_std]`), reproducible from source via `stellar contract build --manifest-path contracts/policy_guard/Cargo.toml` (`14,265 bytes` optimized `wasm32v1-none` with `stellar-cli v30.1.0`; zero binary `.wasm` bloat committed to git, SHA-256 + 9 live Testnet tx hashes recorded in `proofs/testnet-proof.json`).
   - Enforces owner-delegated `per_tx_cap_stroops`, rolling `window_cap_stroops` across exact-multiple `window_ledgers` rollovers (preventing boundary-sliding abuse), bounded `allowed_recipients` (`<= 32`), `expires_at_ledger`, strictly monotonic `uint64` replay nonces (preserved across re-delegation), `checked_add`/`checked_sub` overflow protection, mandatory `owner.require_auth()` / `agent.require_auth()`, and instant `set_paused()` / `revoke_session()` emergency kill-switches.
   - Verified with **16/16 passing `cargo test` unit & adversarial security tests**.
2. **Zero-Dependency Node 24 TypeScript x402 Proxy & Native `stdio` MCP Server (`proxy/`):**
   - `"dependencies": {}` (`0` runtime packages; pure Node 24 built-ins `node:crypto`, `node:sqlite`, `node:http`, `node:dns`).
   - Exact `BigInt` stroop math (`1 XLM = 10_000_000n stroops`, zero floating-point).
   - Full x402 v2 (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`) + legacy `X-PAYMENT` support.
   - Pure-Node Stellar StrKey (`G...`/`S...`/`C...` CRC16-XModem) & Protocol 30 XDR transaction signer.
   - **SQLite WAL** idempotency store + **SHA-256 tamper-evident audit chain** + **anti-infinite-loop circuit breaker** + **strict SSRF guard** (IPv4/IPv6/mapped/obfuscated/DNS-rebinding/3xx redirect check) + **3-Layer Zero-Leak Secret Redactor** (raw, Base64/URL-encoded, and deep structural scrubbing).
   - Native `stdio` MCP server exposing `stellargate_check_policy`, `stellargate_evaluate_x402_quote`, `stellargate_verify_receipt`, and `stellargate_revoke_session`.
   - Verified with **37/37 passing `npm test` tests** (including GH013 secret, Stellar `S...` seed, local-path & SHA-pinned CI hygiene regressions) and **strict `npm run typecheck` (`0` errors)**.
3. **Interactive Dark-Mode Offline Browser Workbench (`docs/`) + `AGENTS.md`:**
   - Strict CSP (`connect-src 'none'`), `0` CDN calls, `0` `innerHTML`, `0` inline handlers/styles.
   - Lets judges test all 3 x402 scenarios (Valid `0.50 XLM` micropayment, Prompt-injection `25.00 XLM` drain block, Owner Emergency Revoke kill-switch), inspect the live SHA-256 audit chain, and download XSS-safe HTML/JSON audit reports.
   - Verified by automated **Playwright Chromium subpath audit** at `1440x900` and `390x844` (`0px` overflow, `0` console/page/network errors, active XSS probe `window.__xss === undefined`).

## Live Stellar Testnet Proofs (Protocol 30)

- **Deployed Soroban Contract ID:** `CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV`
  - Explorer: `https://stellar.expert/explorer/testnet/contract/CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV`
- **Compiled WASM SHA-256 (`14,265 bytes`):** `1cf88670dca595c0a9b1095a42a9f7b9fa35ac35848917e0b5d880ed37112644`
- **Upload WASM Tx (`Ledger 6461858`):** `https://stellar.expert/explorer/testnet/tx/f746cc9cac7bf72c6b7120647fd5e077e1c995a626eb2c2eaeb2e1f99cf12e03`
- **Deploy PolicyGuard Tx (`Ledger 6461859`):** `https://stellar.expert/explorer/testnet/tx/88b63ea782973a08390ebc260f13caa0ad90ca149d67958b993a59ae5deab11a`
- **`init_policy` Tx (`Ledger 6461860`):** `https://stellar.expert/explorer/testnet/tx/4797ea07db158d92f1e73bda9f71e90b7cbfb5ff10d47957c50e99294d1b6007`
- **`authorize_payment` (`0.50 XLM`, `Ledger 6461861`):** `https://stellar.expert/explorer/testnet/tx/30f63d44e89148474f466abceb79c4fb465ccd7e88963d3d1fd699685483ee28`
- **On-Chain VM Attack Simulation:** `25.0 XLM` drain to unauthorized wallet -> **`HostError: Error(Contract, #9)` (`RecipientNotAllowed`)**
- **`revoke_session` Emergency Kill-Switch Tx (`Ledger 6461862`):** `https://stellar.expert/explorer/testnet/tx/ba6818d3f6198f56d581ac561c2e4721b85a90f3df36cedb080569a468265eb3`
- **Horizon x402 Payment Settlement (`0.50 XLM`, `MemoHash = canonicalReceiptHash`, `Ledger 6461863`):** `https://stellar.expert/explorer/testnet/tx/a63254735fc88833434291529cb11ca21405a7cca45199db46ea51cfb7cb53f0`

## Judging Rubric Alignment

| Criterion | Weight | Concrete Evidence |
| :--- | :---: | :--- |
| **Working Product** | 30% | Live Protocol 30 Testnet contract + 9 verified Testnet txs + `cargo test` (16/16) + `npm run typecheck` (0 errors) + `npm test` (37/37) + Playwright Chromium `/stellargate-x402/` subpath audit (PASS) + 1-command `npm run demo:verify` + `AGENTS.md` + live GitHub Pages workbench (`https://ngrey9.github.io/stellargate-x402/`). |
| **Innovation** | 25% | Combines 2026 Stellar pillars: Protocol 30 Soroban delegated spending vaults + HTTP `402` (`x402` v2) autonomous agent proxy + native `stdio` MCP guardrail complementing Stellar Raven + 4-way cryptographic receipt parity + zero-dependency pure-Node Protocol 30 XDR signer. |
| **Market Fit** | 25% | Directly unblocks safe enterprise & developer adoption of autonomous AI coding/finance agents paying x402 APIs without exposing custody keys or risking prompt-injection drains. |
| **Code Quality** | 20% | `#![no_std]` Rust with checked `i128` arithmetic; strict TypeScript (`strict`, `erasableSyntaxOnly`, `noUncheckedIndexedAccess`, `0` runtime deps); SQLite WAL tamper-evident hash chain; 3-layer Zero-Leak secret redactor; strict SSRF guard; strict CSP offline UI; zero GH013 secret literals. |
