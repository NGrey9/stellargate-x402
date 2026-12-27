# Contributing to StellarGate x402 Policy Guard

Thank you for contributing to **StellarGate x402 Policy Guard** — the Soroban Protocol 30 Delegated AI Agent Spending-Cap & Allowlist Vault, Zero-Dependency Node 24 x402 Policy Proxy & Native `stdio` MCP Server, and Strict-CSP Offline Workbench.

- **Repository:** [https://github.com/NGrey9/stellargate-x402](https://github.com/NGrey9/stellargate-x402)
- **Live Interactive Workbench (GitHub Pages):** [https://ngrey9.github.io/stellargate-x402/](https://ngrey9.github.io/stellargate-x402/)

## Prerequisites

- **Rust + Cargo** with target `wasm32v1-none` (`rustup target add wasm32v1-none`)
- **Node.js `>= 24.0.0`** (uses built-in TypeScript execution, `node:sqlite`, `node:test`, `node:crypto`)
- **Python `>= 3.10`** + Playwright Chromium (`pip install playwright && python -m playwright install chromium`) for the browser workbench audit
- *(Optional for compiling optimized Soroban WASM)* **Stellar CLI `v30.1.0+`** (`stellar contract build --manifest-path contracts/policy_guard/Cargo.toml`)

## Non-Negotiable Engineering Invariants

1. **Zero Floating-Point Currency Math:** Keep all XLM/USDC stroop calculations in checked `i128` (Rust) or `BigInt` (TypeScript and Browser JS; `1 XLM = 10_000_000 stroops`).
2. **4-Way Cryptographic Receipt Hash Parity:** Preserve the canonical 78-byte SHA-256 preimage (`"STELLARGATE_X402V1" || nonce_u64_be || amount_i128_be || ledger_u32_be || challenge_hash_32`) across the Soroban Protocol 30 VM, `contracts/policy_guard/src/test.rs`, `proxy/src/stroops.ts`, and `docs/app.js`.
3. **Zero External Runtime Dependencies:** Keep `"dependencies": {}` in both root `package.json` and `proxy/package.json`. Only `typescript` and `@types/node` are permitted in root `devDependencies`.
4. **Zero Secrets, Seeds, Binary Bloat, or Local Paths in Git:** Never commit Stellar `S...` secret seeds, PEM keys, API tokens, `target/`, `node_modules/`, `*.db*`, `*.wasm`, or workstation paths. Build synthetic test keys dynamically at runtime via `crypto.randomBytes(32)`.
5. **Strict CSP & Subpath-Safe Browser Workbench (`docs/`):** Preserve `connect-src 'none'`, `0` CDNs, `0` `innerHTML`/`eval` sinks, `0` inline `on*=` or `style=` attributes, and `./` relative asset links so `docs/` renders cleanly at `/stellargate-x402/` and offline.
6. **40-Character SHA-Pinned CI:** Pin every `uses:` action in `.github/workflows/*.yml` to a verified 40-character lowercase commit SHA with least-privilege `permissions:` blocks.

## Local Verification Workflow

Run the full verification suite before opening a pull request:

```bash
# 1. Run all 16 Soroban Protocol 30 Rust smart contract tests
cargo test --manifest-path contracts/policy_guard/Cargo.toml

# 2. (Optional) Compile optimized Protocol 30 Soroban WASM
stellar contract build --manifest-path contracts/policy_guard/Cargo.toml

# 3. Install dev-only TypeScript types (0 runtime deps) and typecheck strictly
npm ci
npm run typecheck

# 4. Run full Node 24 test suite (unit, security, SQLite WAL, MCP E2E, HTTP x402 E2E, hygiene)
npm test

# 5. Run 1-command judge demo & Testnet proof verification
npm run demo:verify

# 6. Run Playwright Chromium subpath (/stellargate-x402/), responsive & XSS audit
npm run test:ui
```

## Pull Request Process

1. Fork [https://github.com/NGrey9/stellargate-x402](https://github.com/NGrey9/stellargate-x402) and branch from `main`.
2. Add unit and adversarial regression tests covering any contract rule, x402 parser, SSRF rule, or secret-redaction change.
3. Ensure all GitHub Actions jobs (`soroban-rust`, `node-proxy-mcp` on Ubuntu + Windows, and `playwright-subpath-audit`) pass cleanly.
4. Keep `README.md`, `AGENTS.md`, and `docs/` synchronized with code changes.

## Licensing

By contributing to this repository, you agree that your contributions are licensed under the [MIT License](./LICENSE).

## Security Issues

Please follow [SECURITY.md](./SECURITY.md) for private vulnerability disclosures instead of opening a public issue.
