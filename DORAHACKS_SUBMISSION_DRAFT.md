# DoraHacks Submission Draft — Stellar Hacks: Full Orbit (v2.0)

## Project Name
**StellarGate x402 Policy Guard v2.0**

## Public Links
- **Video Demo (YouTube):** `https://youtu.be/db_VnmCRaHw`
- **Open-Source Repository (MIT):** `https://github.com/NGrey9/stellargate-x402`
- **Live Stellar Testnet RPC Console (GitHub Pages):** `https://ngrey9.github.io/stellargate-x402/`
- **Live Stellar Testnet Protocol 30 SAC Vault Contract:** `https://stellar.expert/explorer/testnet/contract/CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73`
- **Console Screenshot:** `https://raw.githubusercontent.com/NGrey9/stellargate-x402/main/docs/screenshot-console.png`

## Tagline
Protocol 30 Non-Custodial SEP-41 SAC Vault + On-Chain Exactly-Once x402 Settlement Lock + Zero-Dependency Node 24 x402 Policy Proxy, Merchant Verifier & 5-Tool `stdio` MCP Server + Live Testnet RPC Browser Console.

## Problem Statement
HTTP `402 Payment Required` (`x402`) lets autonomous AI agents pay APIs and oracles per request on Stellar, but giving an agent a signing key holding funds exposes treasuries to four failure modes:
1. **Advisory-only bypass & prompt-injection drains** where a compromised agent sends its own EOA balance directly to an attacker.
2. **Retry double-charging** where a timeout causes an agent to pay the same x402 invoice twice.
3. **Runaway retry loops** draining treasuries through rapid repeated requests.
4. **Secret seed exfiltration** where raw or Base64/URL-encoded Stellar `S...` seeds leak into LLM context windows or MCP logs.

## Solution Overview (v2.0)
**StellarGate x402 Policy Guard v2.0** combines true on-chain SEP-41 token custody with zero-dependency developer infrastructure:

1. **Protocol 30 Non-Custodial SEP-41 SAC Vault (`contracts/policy_guard/src/lib.rs`):**
   - Built with `soroban-sdk = "30.1.0"`, `stellar-cli v30.1.0`, `wasm32v1-none` (`21,408 bytes` optimized, 12 exported functions).
   - **Real Token Custody (`soroban_sdk::token::Client`):** Owner deposits XLM/USDC SAC via `deposit()`. Delegated AI agent holds `0` treasury balance and executes atomic vault-to-merchant payouts via `authorize_payment()`. Owner can revoke instantaneously (`revoke_session()`) and recover 100% of remaining funds (`withdraw_owner()`).
   - **Hard On-Chain Guardrails:** Immutable per-session token binding, per-tx cap (`#10`), exact-multiple rolling window cap (`#11`), allowlist (`#9`), vault solvency (`#15`), **exactly-once `SettledChallenge` anti-double-pay lock (`#16`)**, **on-chain burst velocity guard (`#17`)**, ~30-day persistent & instance `extend_ttl`, and `get_settlement_receipt()` finality lookup.
   - **24/24 passing `cargo test --locked` unit & adversarial tests** (`0` warnings).
2. **Zero-Dependency Node 24 TypeScript x402 Proxy, Merchant Verifier & 5-Tool `stdio` MCP Server (`proxy/`):**
   - Strictly `"dependencies": {}` (`0` runtime packages; pure Node 24 built-ins).
   - Reusable `proxy/src/soroban-client.ts` with 7-day `getEvents` retention clamping, pure XDR `ScVal` decoding, and on-chain `verifyOnChainX402Settlement()` checking both Soroban RPC and Horizon.
   - Built-in HTTP `402` merchant demo (`GET /v1/demo-paid-api/xlm-oracle`) + on-chain settlement verifier (`POST /v1/x402/verify-settlement`) with txHash replay lock (`HTTP 409`).
   - 5 native `stdio` MCP tools (`stellargate_check_policy`, `stellargate_evaluate_x402_quote`, `stellargate_verify_receipt`, `stellargate_revoke_session`, `stellargate_verify_testnet_tx`) protected by the 3-Layer Zero-Leak Secret Redactor, SSRF guard, SQLite WAL audit chain, and anti-loop circuit breaker.
   - **45/45 passing `npm test` tests** and **0 `tsc` errors**.
3. **Live Stellar Testnet RPC Browser Console (`docs/`):**
   - Queries LIVE `https://soroban-testnet.stellar.org` and `https://horizon-testnet.stellar.org` directly from the browser (zero wallet extension, strict allowlisted CSP, 0 CDNs, 0 `innerHTML`).
   - Displays live Testnet ledger, live `0.9000000 XLM` active `probeAgent` vault balance, verified `25.00 == 0.50 + 24.50` SAC conservation, inline SVG architecture diagram, and one-click **Live Soroban VM Attack Probes (`#4`, `#9`, `#10`, `#15`, `#16`)**, paired with a clearly labeled Client-Side Policy Sandbox.
   - Verified by Playwright Chromium audit at `1440x900` & `390x844` (`0px` overflow, `0` console/warning/page/HTTP/CSP errors, active XSS probe clean).

## Live Stellar Testnet Proofs (Protocol 30 v2.0)
- **Deployed SAC Vault Contract ID:** `CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73`
- **WASM SHA-256 (`21,408 bytes`):** `1fe3b9a1f5dbf8fd6effff42affb105b110ffd326f875420a3699f4553ab4364`
- **Upload WASM (`Ledger 6530570`):** `https://stellar.expert/explorer/testnet/tx/1388f0b37431292ddd77b0fecc7d74bb43a3d6ee64990b0240637678bedbe58c`
- **Deploy Vault (`Ledger 6530571`):** `https://stellar.expert/explorer/testnet/tx/8870fde4033a9e121fa4631e534027be032410fbc1b0b8202a20d5a602fbe891`
- **`init_policy` (`Ledger 6530572`):** `https://stellar.expert/explorer/testnet/tx/1e2617b64e5d425d6a4767138dd224902bc87f97ea79f16b4522e3459c8f9938`
- **`deposit` `25.00 XLM` Real SAC (`Ledger 6530573`):** `https://stellar.expert/explorer/testnet/tx/e6fa9635ed77793ae4a622f05af400de1ec17b771a5fcdc909a5a07fd0f589e5`
- **`authorize_payment` `0.50 XLM` Atomic Vault->Merchant (`Ledger 6530574`, `+0.50 XLM` verified on Horizon):** `https://stellar.expert/explorer/testnet/tx/fdd21931c8a583ee6d159939e21944ec7ffbc2f165630bed3f8ac0eb93c0d39d`
- **`revoke_session` (`Ledger 6530575`):** `https://stellar.expert/explorer/testnet/tx/40223dc8af47c94d3abfd59e6054cb682192c4aae01dc389494941423d6c0fa6`
- **`withdraw_owner` `24.50 XLM` Exact Recovery (`Ledger 6530576`):** `https://stellar.expert/explorer/testnet/tx/7b3d56838c0bf1acab62f694d2fcab9cefa5ce2774eb37ae9e73dca5d8fda7d6`
- **`probeAgent` Active Session (`0.90 XLM` Live Vault, `Ledger 6530579`):** `https://stellar.expert/explorer/testnet/tx/f240c58dc9e620e38946bff17b14449f3f5add9202150ae88a94e3f98ea7191c`
- **Live Soroban VM Attack Rejections Verified:** `#4 SessionRevoked`, `#9 RecipientNotAllowed`, `#10 ExceedsPerTxCap`, `#15 InsufficientVaultBalance`, `#16 ChallengeAlreadySettled`.

## Transparency Note
- **Live On-Chain:** All 14 Testnet transactions, real SEP-41 XLM SAC balance transfers, on-chain receipt lookups, and the top live RPC probe deck in the web console hit live Stellar Testnet (`soroban-testnet.stellar.org` & `horizon-testnet.stellar.org`).
- **Client-Side Sandbox:** The lower custom evaluator in the web console and `npm run demo:verify` mirror Soroban Rust policy rules locally so judges can experiment with zero gas.
