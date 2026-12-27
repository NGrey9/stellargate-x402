# Security Policy

## Supported Versions

Security fixes are actively maintained for the `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests prior to coordinated triage.

Report vulnerabilities privately through GitHub Private Vulnerability Reporting:

- **GitHub Security Advisories (Preferred):**
  [https://github.com/NGrey9/stellargate-x402/security/advisories/new](https://github.com/NGrey9/stellargate-x402/security/advisories/new)

Please include:
- Affected component (`contracts/policy_guard/`, `proxy/src/`, `scripts/testnet-proof.mjs`, `docs/`, or `.github/workflows/ci.yml`) and commit SHA.
- Minimal sanitized reproduction case (**never** transmit live Stellar `S...` secret seeds, funded wallet keys, API tokens, or production credentials) and observed vs. expected behavior.
- Potential security impact (for example: Soroban authorization bypass, spending-cap or ledger-window rollover bypass, replay-nonce issue, SSRF filter evasion, secret-redactor bypass, SQLite audit-chain tampering, or Strict CSP / DOM XSS issue in `docs/`).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF guidelines:

- **Initial Acknowledgement:** Within **48 hours** of receipt.
- **Triage & Severity Classification:** Within **5 business days**, confirming reproducibility and remediation plan.
- **Critical / High Vulnerabilities:** Prioritized for emergency patch release and regression test coverage within **7 calendar days**.
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch is published.
- **Credit:** Reporters are credited in release notes and GitHub Security Advisories unless anonymity is requested.

## Security Architecture & Tested Invariants

This repository enforces the following deterministic invariants continuously verified by `cargo test`, `npm run typecheck`, `npm test`, `npm run demo:verify`, and `npm run test:ui`:

- **Soroban Protocol 30 On-Chain Guardrails (`contracts/policy_guard/`):** `#![no_std]` Rust (`soroban-sdk 30.1.0`) enforcing explicit `owner.require_auth()` / `agent.require_auth()`, checked `i128` stroop math (`0` floats, `0` overflow panics), exact-multiple `window_ledgers` rollovers, bounded allowlists (`<= 32`), monotonic `uint64` nonces preserved across re-init, and instant `set_paused()` / `revoke_session()` kill-switches.
- **Zero External Runtime Dependencies (`"dependencies": {}`):** The x402 HTTP policy proxy, StrKey/XDR signer, SQLite WAL audit chain, and native `stdio` MCP server run directly on Node.js `>= 24.0.0` built-in modules (`node:crypto`, `node:sqlite`, `node:http`, `node:dns`).
- **3-Layer Zero-Leak Secret Redactor & Clean Git History:** Zero Stellar `S...` seeds, private keys, or GH013-matching tokens exist on disk or in git blobs; synthetic test keys are generated in RAM at runtime and all MCP/HTTP outputs pass through `redactDeep()` + `assertZeroLeak()`.
- **Strict SSRF Guard:** Blocks non-HTTPS schemes, credentials-in-URL, loopback/RFC1918/CGNAT/link-local/metadata IPv4+IPv6 ranges, IPv4-mapped IPv6, obfuscated integer/hex/octal IPs, DNS-rebinding dual-record smuggling, and malicious `3xx` redirects.
- **Strict-CSP Offline Browser Workbench (`docs/`):** Enforces `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';` with zero external CDNs, zero unsafe HTML/eval sinks, zero inline `on*=` handlers, and zero inline `style=` attributes—continuously verified by Playwright active XSS & redaction probes (`window.__xss === undefined`).
- **40-Character SHA-Pinned CI:** Every external `uses:` step in `.github/workflows/ci.yml` pins a live-verified 40-character commit SHA with explicit least-privilege `permissions:` blocks and `persist-credentials: false`.
