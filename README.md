# StellarGate x402 Policy Guard v2.0

![StellarGate x402 v2.0 Live Stellar Testnet Console](docs/screenshot-console.png)

**Protocol 30 Non-Custodial SEP-41 SAC Vault + On-Chain Exactly-Once x402 Settlement Lock + Zero-Dependency Node 24 x402 Payment Policy Proxy, Merchant Verifier & Native 5-Tool `stdio` MCP Server + Live Stellar Testnet RPC Browser Console.**

Built for **Stellar Hacks: Full Orbit (DoraHacks · Stellar Development Foundation)**.

- **Video Demo (YouTube):** [https://youtu.be/db_VnmCRaHw](https://youtu.be/db_VnmCRaHw) — *Non-Custodial SEP-41 XLM SAC Vault & Live Soroban VM Probes*
- **Live Stellar Testnet RPC Console (GitHub Pages):** [https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)
- **GitHub Repository:** [https://github.com/NGrey9/stellargate-x402](https://github.com/NGrey9/stellargate-x402)
- **Live Stellar Testnet v2.0 SAC Vault Contract:** [`CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73`](https://stellar.expert/explorer/testnet/contract/CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73)
- **Agent & Judge Runbook:** [`AGENTS.md`](./AGENTS.md) · **Submission Summary:** [`DORAHACKS_SUBMISSION_DRAFT.md`](./DORAHACKS_SUBMISSION_DRAFT.md)

---

> **Transparency — What Runs Live On-Chain vs. Local Sandbox:**
> - **Live On-Chain (Stellar Testnet Protocol 30):** Real SEP-41 Native XLM SAC (`CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`) custody inside contract `CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73` (`deposit`, atomic `authorize_payment` payout, `revoke_session`, `withdraw_owner`, `get_policy`, `get_vault_balance`, `get_settlement_receipt`), verified by 14 confirmed Testnet transactions on Horizon & Soroban RPC. The top deck of the browser console fires **real live unsigned `simulateTransaction` RPC calls** to `https://soroban-testnet.stellar.org` and live tx lookups to `https://horizon-testnet.stellar.org` directly from your browser with zero wallet install.
> - **Client-Side Sandbox (Lower Console Section & Local `npm run demo:verify`):** Clearly labeled `CLIENT-SIDE SANDBOX` mirrors Soroban Rust rules locally using the real SEP-0023 CRC16 Testnet public keys so judges can test arbitrary amounts, SSRF blocking, secret redaction, and XSS-safe exports without spending gas.

---

## Why StellarGate v2.0 Exists

Giving an autonomous AI agent a raw Stellar signing key (`S...`) or holding treasury balance in the agent's EOA creates four catastrophic failure modes:

1. **Advisory-Counter Bypass / Prompt-Injection Drain:** If the agent holds funds in its own account, a compromised agent ignores off-chain rules and drains 100% of treasury balance to an attacker. **StellarGate v2.0 holds the actual SEP-41 XLM/USDC SAC tokens inside the Soroban contract vault** — the delegated agent holds `0` treasury tokens and can only move funds through `authorize_payment()` to owner-allowlisted merchants within strict caps.
2. **x402 Retry Double-Charging:** Network timeouts cause agents to retry paid HTTP `402` calls with incremented nonces, paying twice for the same invoice. **StellarGate v2.0 enforces an on-chain `SettledChallenge(agent, challenge_hash)` exactly-once lock (`#16`)** and exposes `get_settlement_receipt()` for merchant and retry-recovery verification.
3. **Infinite Retry Loops:** Hallucinating agents hammer paid APIs until budgets vanish. **StellarGate v2.0 enforces BOTH an on-chain ledger-timestamp burst velocity guard (`#17`) AND an off-chain SQLite WAL anti-loop circuit breaker (`#101`).**
4. **Secret Key Leakage into LLM Context:** Raw, Base64-encoded, or URL-encoded Stellar `S...` seeds leak into MCP tool outputs or logs. **StellarGate's 3-Layer Zero-Leak Redactor + `assertZeroLeak()`** scrubs every outbound HTTP/MCP frame.

---

## Live Stellar Testnet v2.0 Verification (Real SEP-41 SAC Custody)

Compiled from `contracts/policy_guard/src/lib.rs` with **`stellar-cli v30.1.0`** (`soroban-sdk 30.1.0`, `wasm32v1-none`, `21,408 bytes` optimized, 12 exported functions) and executed live on **Stellar Testnet** with RAM-only ephemeral keys (`0` secrets or binary `.wasm` blobs committed to git — full evidence in [`proofs/testnet-proof.json`](./proofs/testnet-proof.json)):

### Exact On-Chain SAC Custody Conservation (`0` Stroops Lost)

| Custody Stage | Amount (XLM) | On-Chain Verification |
| :--- | :---: | :--- |
| **1. Owner Deposits Real XLM SAC into Vault (`deposit`)** | `+25.0000000 XLM` | Contract vault holds `250,000,000` stroops (`e6fa9635...`, Ledger `6530573`) |
| **2. Agent Settles Atomic x402 Payout (`authorize_payment`)** | `-0.5000000 XLM` | Merchant Horizon balance verified **`+0.5000000 XLM`** (`fdd21931...`, Ledger `6530574`) |
| **3. Owner Kill-Switch (`revoke_session`)** | `0.0000000 XLM` | Revoked agent blocked on-chain with **`Error(Contract, #4)`** (`40223dc8...`, Ledger `6530575`) |
| **4. Owner Recovers Remaining Vault (`withdraw_owner`)** | `-24.5000000 XLM` | Exact remaining `245,000,000` stroops returned to owner (`7b3d5683...`, Ledger `6530576`) |
| **Net Vault Drift (`25.00 - 0.50 - 24.50`)** | **`0.0000000 XLM`** | Primary vault balance `== 0 stroops` (`conservationExact: true`) |

### Verifiable Testnet Transactions & Live VM Attack Proofs

| Artifact / Step | Live Stellar Testnet Identifier | Explorer / Proof |
| :--- | :--- | :--- |
| **Compiled Protocol 30 WASM SHA-256** | `1fe3b9a1f5dbf8fd6effff42affb105b110ffd326f875420a3699f4553ab4364` (`21,408 bytes`) | Reproducible via `stellar contract build` |
| **Deployed v2.0 SAC Vault Contract** | `CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73` *(Ledger `6530571`)* | [View Contract on Stellar Expert](https://stellar.expert/explorer/testnet/contract/CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73) |
| **Native XLM SAC Bound (Immutable)** | `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC` | [View XLM SAC](https://stellar.expert/explorer/testnet/contract/CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC) |
| **1. Upload Protocol 30 WASM** | `1388f0b37431292ddd77b0fecc7d74bb43a3d6ee64990b0240637678bedbe58c` *(Ledger `6530570`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/1388f0b37431292ddd77b0fecc7d74bb43a3d6ee64990b0240637678bedbe58c) |
| **2. Deploy SAC Vault Instance** | `8870fde4033a9e121fa4631e534027be032410fbc1b0b8202a20d5a602fbe891` *(Ledger `6530571`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/8870fde4033a9e121fa4631e534027be032410fbc1b0b8202a20d5a602fbe891) |
| **3. `init_policy` (Primary Agent)** | `1e2617b64e5d425d6a4767138dd224902bc87f97ea79f16b4522e3459c8f9938` *(Ledger `6530572`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/1e2617b64e5d425d6a4767138dd224902bc87f97ea79f16b4522e3459c8f9938) |
| **4. `deposit` (`25.00 XLM` SAC)** | `e6fa9635ed77793ae4a622f05af400de1ec17b771a5fcdc909a5a07fd0f589e5` *(Ledger `6530573`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/e6fa9635ed77793ae4a622f05af400de1ec17b771a5fcdc909a5a07fd0f589e5) |
| **5. `authorize_payment` (`0.50 XLM`)** | `fdd21931c8a583ee6d159939e21944ec7ffbc2f165630bed3f8ac0eb93c0d39d` *(Ledger `6530574`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/fdd21931c8a583ee6d159939e21944ec7ffbc2f165630bed3f8ac0eb93c0d39d) |
| **6. `revoke_session` (Kill-Switch)** | `40223dc8af47c94d3abfd59e6054cb682192c4aae01dc389494941423d6c0fa6` *(Ledger `6530575`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/40223dc8af47c94d3abfd59e6054cb682192c4aae01dc389494941423d6c0fa6) |
| **7. `withdraw_owner` (`24.50 XLM`)** | `7b3d56838c0bf1acab62f694d2fcab9cefa5ce2774eb37ae9e73dca5d8fda7d6` *(Ledger `6530576`)* | [View Tx](https://stellar.expert/explorer/testnet/tx/7b3d56838c0bf1acab62f694d2fcab9cefa5ce2774eb37ae9e73dca5d8fda7d6) |
| **8. `probeAgent` Init + Deposit + `0.10 XLM` Settle** | `02fcb486...`, `aad2d7ae...`, `f240c58dc9e620e38946bff17b14449f3f5add9202150ae88a94e3f98ea7191c` *(Ledger `6530579`, `0.90 XLM` live)* | [View Tx](https://stellar.expert/explorer/testnet/tx/f240c58dc9e620e38946bff17b14449f3f5add9202150ae88a94e3f98ea7191c) |
| **Live Browser Soroban VM Probes** | **`#4` (`SessionRevoked`)**, **`#9` (`RecipientNotAllowed`)**, **`#10` (`ExceedsPerTxCap`)**, **`#15` (`InsufficientVaultBalance`)**, **`#16` (`ChallengeAlreadySettled`)** | Live clickable in [Web Console](https://ngrey9.github.io/stellargate-x402/) |

### 4-Way Cryptographic Receipt Hash Parity

Every authorized payment computes a fixed **78-byte canonical SHA-256 digest** (`"STELLARGATE_X402V1" || nonce_u64_be || amount_i128_be || ledger_u32_be || challenge_hash_32`) verified byte-for-byte across **four independent runtimes**:

| Verification Vector | Inputs (`nonce`, `amount`, `ledger`, `challengeHash`) | Verified Canonical SHA-256 Digest | Runtimes Matching Byte-for-Byte |
| :--- | :--- | :--- | :--- |
| **Live Testnet v2.0 Tx (`Ledger 6530574`)** | `nonce=0`, `5_000_000` stroops (`0.50 XLM`), `ledger=6530574`, `078f03c4...7e00be` | `ced60fa6958286fcae2ed27ffed6d21814ce3572bedd6bda361f80553990fb88` | **Live Testnet Soroban Protocol 30 VM** (`get_settlement_receipt` & `revoke_session` XDR) == **Node 24 Proxy** (`test 03`) == **Browser Console** (`docs/app.js`) |
| **Deterministic Golden Vector (`Ledger 6461706`)** | `nonce=0`, `5_000_000` stroops (`0.50 XLM`), `ledger=6461706`, `4242...4242` | `cdff6dff23bb648a55bb339acc7bdcf32cf5bb91bb0a6dee0c09e6a187bb959d` | **Local Soroban Rust Host** (`test_16`) == **Node 24 Proxy** (`test 03`) == **Browser Console** (`playwright-audit.py`) |

---

## System Architecture

```mermaid
flowchart LR
    Agent["AI Agent (0 Treasury Custody)<br/>Claude / Cursor / Codex / Bot"]
    MCP["Native 5-Tool stdio MCP Server<br/>(proxy/src/mcp-server.ts · 0 deps)<br/>3-Layer Zero-Leak Redactor"]
    Proxy["HTTP x402 Proxy & Merchant Verifier<br/>(proxy/src/http-proxy.ts · 0 deps)<br/>SSRF Guard · Circuit Breaker · SQLite WAL"]
    Vault["Protocol 30 SEP-41 SAC Vault<br/>(contracts/policy_guard/src/lib.rs)<br/>Holds XLM/USDC · Caps #9-#11<br/>Solvency #15 · Once Lock #16 · Burst #17"]
    Merchant["Merchant Paid API<br/>HTTP 402 -> 200 OK<br/>get_settlement_receipt() + Horizon Tx Check"]

    Agent -->|"JSON-RPC stdio"| MCP
    Agent -->|"HTTP 402 Payment Required"| Proxy
    MCP --> Proxy
    Proxy -->|"Protocol 30 XDR + Soroban RPC"| Vault
    Vault -->|"Atomic SAC Transfer (0.50 XLM)"| Merchant
    Merchant -->|"Verify Finality + Replay Lock"| Vault
```

---

## 30-Second Judge Verification Steps

1. **Open Live Testnet Console (Zero Wallet Install):** Visit **[https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)** — watch the green `LIVE TESTNET · LEDGER #6,530,xxx` badge, live `0.9000000 XLM` on-chain `probeAgent` vault balance, live `VERIFIED ON-CHAIN` settlement receipt, and click **Run All 5 Live Soroban VM Attack Probes** (`#4`, `#9`, `#10`, `#15`, `#16`) executing real `simulateTransaction` RPC calls against `CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73`.
2. **Run Full Local Test & Security Suite:**

```bash
# 1. Run all 24 Soroban Protocol 30 Rust SAC Vault unit & adversarial tests (0 warnings)
cargo test --manifest-path contracts/policy_guard/Cargo.toml --locked

# 2. (Optional) Compile optimized Protocol 30 Soroban WASM from source (0 .wasm blobs committed)
stellar contract build --manifest-path contracts/policy_guard/Cargo.toml

# 3. Install dev-only TypeScript types ("dependencies": {} — 0 runtime deps!) & strict typecheck
npm ci
npm run typecheck

# 4. Run all 45 Node 24 unit, SAC vault parity, on-chain verifier, SQLite WAL, 5-tool stdio MCP & HTTP 402 E2E tests
npm test

# 5. Run 1-command judge demo (verifies atomic vault spend, #16 replay block, #9 attack block, #4 revoke + 24.50 XLM recovery)
npm run demo:verify

# 6. Run Playwright Chromium live Testnet RPC + subpath + active XSS audit (1440x900 & 390x844, 0 errors/warnings/CSP violations)
npm run test:ui

# 7. (Optional) Deploy fresh ephemeral v2.0 SAC Vault & regenerate live Testnet proof
npm run testnet:proof
```

---

## Ecosystem Integration (`Stellar '26 Mixtape`)

- **Protocol 30 Soroban (`soroban-sdk = "30.1.0"`):** Built with `soroban_sdk::token::Client` SEP-41 SAC custody, `#[contractevent]`, `wasm32v1-none`, `extend_ttl` (~30d persistent + instance TTL), and `stellar-cli v30.1.0` spec shaking.
- **Smart Account Kit (`stellar/smart-account-kit`):** Mirrors delegated signer + spending-limit + immutable-asset vault policy semantics.
- **Stellar Raven MCP (`stellar-experimental/stellar-raven`):** Complements Raven's remote documentation MCP server with a local, zero-dependency, 5-tool **payment guardrail + live Testnet verifier MCP server**.
- **x402 v2 on Stellar:** Native `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`, built-in demo merchant `GET /v1/demo-paid-api/xlm-oracle`, and on-chain `POST /v1/x402/verify-settlement` with replay protection.

---

## Security, Contributing & License

- **Security Policy & Vulnerability Reporting:** See [`SECURITY.md`](./SECURITY.md)
- **Contributing Guide:** See [`CONTRIBUTING.md`](./CONTRIBUTING.md)
- **License:** MIT License (`Copyright (c) 2026 Nguyen Thanh Nhan / VeriStack Studio (NGrey9)`) — see [`LICENSE`](./LICENSE).
