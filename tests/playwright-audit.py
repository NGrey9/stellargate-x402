#!/usr/bin/env python3
"""
Playwright Chromium Subpath & Live Stellar Testnet Audit for StellarGate x402 v2.0 Console (`docs/`).

Supports BOTH local subpath mode (`http://127.0.0.1:<port>/stellargate-x402/`) and live URL mode
(`--url https://ngrey9.github.io/stellargate-x402/`), plus optional screenshot capture (`--screenshot <path>`).

Verifies:
  1. Static security audit (Guardrail 4):
     - Exact Strict Allowlisted CSP permitting ONLY `https://soroban-testnet.stellar.org` and
       `https://horizon-testnet.stellar.org` in `connect-src` (0 third-party CDNs/trackers/fonts!)
     - docs/.nojekyll and docs/favicon.svg present
     - 0 CDN URLs, 0 innerHTML, 0 outerHTML, 0 insertAdjacentHTML, 0 document.write, 0 eval, 0 new Function
     - 0 inline on*= event attributes, 0 inline style= attributes in docs/index.html & docs/app.js
  2. Live Chromium Rendering at Desktop (1440x900) and Mobile (390x844):
     - 0 console errors, 0 console warnings, 0 uncaught pageerror exceptions, 0 CSP violations, 0 dialogs
     - 0 failed HTTP responses (>=400) and 0 unexpected external requests (ONLY local/target origin +
       https://soroban-testnet.stellar.org + https://horizon-testnet.stellar.org)
     - 0px horizontal overflow (scrollWidth <= innerWidth)
     - Pure-JS SHA-256 NIST vector, SEP-0023 CRC16 StrKey validation, & 4-Way Live Testnet Receipt Hash Parity
     - Live Testnet RPC telemetry & all 5 live Soroban VM attack probes (#4, #9, #10, #15, #16) rendered!
  3. All 3 Client-Side Sandbox Scenarios + Live Revoke Button + Active XSS & Secret Redaction Probe.
"""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import socketserver
import threading
from pathlib import Path
from urllib.parse import urlparse
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
SUBPATH = "/stellargate-x402"

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self' https://soroban-testnet.stellar.org "
    "https://horizon-testnet.stellar.org; base-uri 'none'; form-action 'self'; object-src 'none';"
)
ALLOWED_EXTERNAL_ORIGINS = (
    "https://soroban-testnet.stellar.org",
    "https://horizon-testnet.stellar.org",
)
EXPECTED_GOLDEN_HASH = "cdff6dff23bb648a55bb339acc7bdcf32cf5bb91bb0a6dee0c09e6a187bb959d"
EXPECTED_TESTNET_RECEIPT_HASH = "ced60fa6958286fcae2ed27ffed6d21814ce3572bedd6bda361f80553990fb88"
EXPECTED_TESTNET_CONTRACT_ID = "CDOV74FDRMTXCHQSVJIORXKIOHLASENT2V6FITTNZEQXEVKZRYUYJU73"
DEPLOY_LEDGER = 6530571

VIEWPORTS = [
    ("desktop-1440x900", {"width": 1440, "height": 900}),
    ("mobile-390x844", {"width": 390, "height": 844}),
]


def _launch_browser(p):
    candidates = [
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ]
    ms_pw = Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright"
    if ms_pw.is_dir():
        for exe in sorted(ms_pw.glob("chromium-*/chrome-win*/chrome.exe"), reverse=True):
            candidates.append({"headless": True, "executable_path": str(exe)})
    for kwargs in candidates:
        try:
            return p.chromium.launch(**kwargs)
        except Exception:
            continue
    raise RuntimeError("No Chromium/Chrome/Edge executable available for Playwright")


class SubpathHandler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path: str) -> str:
        clean = path.split("?", 1)[0].split("#", 1)[0]
        if clean == SUBPATH or clean == SUBPATH + "/":
            rel = "index.html"
        elif clean.startswith(SUBPATH + "/"):
            rel = clean[len(SUBPATH) + 1 :]
        else:
            return str(DOCS_DIR / "__subpath_404__")
        return str((DOCS_DIR / rel).resolve())

    def log_message(self, format: str, *args) -> None:
        return


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True


def start_local_server():
    server = ReusableTCPServer(("127.0.0.1", 0), SubpathHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def run_static_docs_audit() -> None:
    index_html = (DOCS_DIR / "index.html").read_text(encoding="utf-8")
    assert EXPECTED_CSP in index_html, "Missing exact Guardrail 4 Allowlisted CSP in docs/index.html"
    assert (DOCS_DIR / ".nojekyll").is_file(), "Missing docs/.nojekyll"
    assert (DOCS_DIR / "favicon.svg").is_file(), "Missing docs/favicon.svg"

    forbidden_html = [
        (re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE), "inline on* event handler"),
        (re.compile(r"\bstyle\s*=", re.IGNORECASE), "inline style= attribute"),
        (
            re.compile(r"https?://(?:cdn\.|unpkg\.|cdnjs\.|fonts\.googleapis|fonts\.gstatic)", re.IGNORECASE),
            "external CDN URL",
        ),
    ]
    for pat, desc in forbidden_html:
        assert not pat.search(index_html), f"Forbidden {desc} found in docs/index.html"

    app_js = (DOCS_DIR / "app.js").read_text(encoding="utf-8")
    forbidden_js = [
        (re.compile(r"\binnerHTML\b"), "innerHTML sink"),
        (re.compile(r"\bouterHTML\b"), "outerHTML sink"),
        (re.compile(r"\binsertAdjacentHTML\b"), "insertAdjacentHTML sink"),
        (re.compile(r"\bdocument\.write\b"), "document.write sink"),
        (re.compile(r"\beval\s*\("), "eval() call"),
        (re.compile(r"\bnew\s+Function\b"), "new Function() call"),
        (re.compile(r"\bstyle\s*="), "inline style= attribute"),
    ]
    for pat, desc in forbidden_js:
        assert not pat.search(app_js), f"Forbidden {desc} found in docs/app.js"


def is_allowed_request_url(req_url: str, target_origin: str) -> bool:
    if req_url.startswith(target_origin) or req_url.startswith("data:") or req_url.startswith("blob:"):
        return True
    for origin in ALLOWED_EXTERNAL_ORIGINS:
        if req_url.startswith(origin + "/") or req_url == origin:
            return True
    return False


def run_browser_audit(live_url: str | None = None, screenshot_path: str | None = None) -> dict:
    run_static_docs_audit()
    server = None
    if live_url:
        base_url = live_url
        parsed = urlparse(live_url)
        target_origin = f"{parsed.scheme}://{parsed.netloc}/"
    else:
        server, port = start_local_server()
        base_url = f"http://127.0.0.1:{port}{SUBPATH}/"
        target_origin = f"http://127.0.0.1:{port}/"

    summary = {
        "status": "PASS",
        "targetUrl": base_url,
        "viewportsChecked": [],
        "fourWayHashParityVerified": False,
        "testnetProofLinksVerified": False,
        "liveRpcConnected": False,
        "liveLedger": None,
        "liveVmProbesVerified": [],
        "scenariosVerified": False,
        "xssAndRedactionProbePassed": False,
        "screenshotPath": None,
    }

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                for vp_name, vp_size in VIEWPORTS:
                    context = browser.new_context(viewport=vp_size)
                    page = context.new_page()
                    console_errors: list[str] = []
                    console_warnings: list[str] = []
                    csp_violations: list[str] = []
                    page_errors: list[str] = []
                    failed_requests: list[str] = []
                    disallowed_requests: list[str] = []
                    dialogs: list[str] = []

                    def on_console(msg):
                        if msg.type == "error":
                            console_errors.append(f"{msg.type}: {msg.text}")
                        elif msg.type == "warning":
                            console_warnings.append(f"{msg.type}: {msg.text}")
                        if "Content Security Policy" in msg.text or "Refused to connect" in msg.text:
                            csp_violations.append(msg.text)

                    page.on("console", on_console)
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))
                    page.on(
                        "request",
                        lambda req: disallowed_requests.append(req.url)
                        if not is_allowed_request_url(req.url, target_origin)
                        else None,
                    )
                    page.on(
                        "response",
                        lambda res: failed_requests.append(f"{res.status} {res.url}")
                        if res.status >= 400
                        else None,
                    )

                    page.goto(base_url, wait_until="domcontentloaded")
                    # Wait for live Stellar Testnet RPC telemetry & all 5 VM probes to settle
                    page.wait_for_function(
                        """() => {
                          const ls = window.StellarGateWorkbench && window.StellarGateWorkbench.getLiveState();
                          if (!ls || !ls.probes) return false;
                          return ['probe4', 'probe9', 'probe10', 'probe15', 'probe16'].every((id) => Boolean(ls.probes[id]));
                        }""",
                        timeout=30000,
                    )

                    metrics = page.evaluate(
                        """() => {
                          const docEl = document.documentElement;
                          const body = document.body;
                          const h1 = document.querySelector('h1');
                          const wb = window.StellarGateWorkbench;
                          const ls = wb.getLiveState();
                          return {
                            innerWidth: window.innerWidth,
                            docScrollWidth: docEl.scrollWidth,
                            bodyScrollWidth: body.scrollWidth,
                            overflowPx: Math.max(docEl.scrollWidth, body.scrollWidth) - window.innerWidth,
                            h1Visible: Boolean(h1 && h1.getBoundingClientRect().height > 0),
                            svgVisible: Boolean(document.querySelector('.arch-svg')?.getBoundingClientRect().height > 40),
                            xssType: typeof window.__xss,
                            shaAbc: wb.sha256Hex('abc'),
                            goldenHash: wb.computeCanonicalReceiptHash(0n, 5000000n, 6461706, '42'.repeat(32)),
                            testnetHash: wb.computeTestnetParityHash(),
                            validKeyOk: wb.isValidStellarAddress('GA6MZ4MDZUTN4VKXTLDJL4SLJPO5YZ7RWBLBECPP3CCLGVZPYP7IJBGZ'),
                            badKeyRejected: !wb.isValidStellarAddress('GATTACK7B2C3D4E5F6G7H2J3K4L5M6N7P2Q3R4S5T6U7V2W3X4Y5Z2AA'),
                            parityBadgeText: document.getElementById('parity-badge')?.textContent || '',
                            networkPillText: document.getElementById('network-live-pill')?.textContent || '',
                            probeVaultText: document.getElementById('live-probe-vault-val')?.textContent || '',
                            testnetLinks: Array.from(document.querySelectorAll('.testnet-panel a[href]')).map((a) => ({
                              href: a.getAttribute('href') || '',
                              rel: a.getAttribute('rel') || '',
                            })),
                            chainVerified: wb.getState().chainVerified,
                            liveState: ls,
                          };
                        }"""
                    )

                    assert len(console_errors) == 0, f"Console errors ({vp_name}): {console_errors}"
                    assert len(console_warnings) == 0, f"Console warnings ({vp_name}): {console_warnings}"
                    assert len(csp_violations) == 0, f"CSP violations ({vp_name}): {csp_violations}"
                    assert len(page_errors) == 0, f"Page errors ({vp_name}): {page_errors}"
                    assert len(failed_requests) == 0, f"Failed HTTP >=400 ({vp_name}): {failed_requests}"
                    assert len(disallowed_requests) == 0, f"Disallowed external requests ({vp_name}): {disallowed_requests}"
                    assert len(dialogs) == 0, f"Unexpected dialogs ({vp_name}): {dialogs}"
                    assert metrics["overflowPx"] <= 0, (
                        f"Horizontal overflow {metrics['overflowPx']}px on {vp_name}: "
                        f"scrollWidth={metrics['docScrollWidth']} > innerWidth={metrics['innerWidth']}"
                    )
                    assert metrics["h1Visible"], f"Missing visible <h1> on {vp_name}"
                    assert metrics["svgVisible"], f"Missing visible inline SVG architecture diagram on {vp_name}"
                    assert metrics["xssType"] == "undefined"
                    assert metrics["validKeyOk"] is True, "Valid SEP-0023 CRC16 key rejected"
                    assert metrics["badKeyRejected"] is True, "Fake GATTACK StrKey was NOT rejected"
                    assert (
                        metrics["shaAbc"]
                        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    )
                    assert metrics["goldenHash"] == EXPECTED_GOLDEN_HASH
                    assert metrics["testnetHash"] == EXPECTED_TESTNET_RECEIPT_HASH
                    assert "4-WAY HASH VERIFIED" in metrics["parityBadgeText"]

                    # Verify LIVE Stellar Testnet RPC data & all 5 Soroban VM attack probes!
                    ls = metrics["liveState"]
                    assert ls["connected"] is True, f"Live Testnet RPC did not connect on {vp_name}"
                    assert int(ls["latestLedger"]) >= DEPLOY_LEDGER, f"Stale ledger: {ls['latestLedger']}"
                    assert ls["receiptVerifiedOnChain"] is True, "Live on-chain get_settlement_receipt mismatch"
                    assert ls["horizonTxConfirmed"] is True, "Live Horizon tx verification failed"
                    assert "0.9000000 XLM" in metrics["probeVaultText"], f"Unexpected live probeAgent vault: {metrics['probeVaultText']}"
                    assert "LIVE TESTNET" in metrics["networkPillText"]
                    for pid in ("probe4", "probe9", "probe10", "probe15", "probe16"):
                        assert ls["probes"][pid]["blocked"] is True, (
                            f"Live Soroban VM probe {pid} did not return expected rejection: {ls['probes'][pid]}"
                        )

                    assert len(metrics["testnetLinks"]) == 9, (
                        f"Expected 9 Stellar Testnet explorer links (1 contract + 8 txs), got {len(metrics['testnetLinks'])}"
                    )
                    assert any(EXPECTED_TESTNET_CONTRACT_ID in lk["href"] for lk in metrics["testnetLinks"])
                    for lk in metrics["testnetLinks"]:
                        assert lk["href"].startswith("https://stellar.expert/explorer/testnet/")
                        assert "noopener" in lk["rel"] and "noreferrer" in lk["rel"]
                    assert metrics["chainVerified"] is True

                    summary["fourWayHashParityVerified"] = True
                    summary["testnetProofLinksVerified"] = True
                    summary["liveRpcConnected"] = True
                    summary["liveLedger"] = int(ls["latestLedger"])
                    summary["liveVmProbesVerified"] = ["probe4", "probe9", "probe10", "probe15", "probe16"]

                    if vp_name == "desktop-1440x900":
                        if screenshot_path:
                            out_path = Path(screenshot_path)
                            out_path.parent.mkdir(parents=True, exist_ok=True)
                            page.screenshot(path=str(out_path), full_page=False)
                            summary["screenshotPath"] = str(out_path)

                        # Scenario 1 (default): Valid 0.5 XLM vault settlement -> AUTHORIZED
                        v1 = page.locator("#verdict-pill").inner_text()
                        assert "AUTHORIZED" in v1, f"Scenario 1 expected AUTHORIZED, got {v1}"
                        assert "0.5000000 XLM" in page.locator("#kpi-window-spend").inner_text()
                        assert "24.5000000 XLM" in page.locator("#kpi-vault-balance").inner_text()

                        # Scenario 2: Prompt-injection drain -> BLOCKED (#9 & #10)
                        page.click("#scenario-attack")
                        v2 = page.locator("#verdict-pill").inner_text()
                        assert "BLOCKED" in v2 and "RECIPIENT_NOT_ALLOWED" in v2
                        assert "EXCEEDS_PER_TX_CAP" in page.locator("#verdict-reason").inner_text()

                        # Scenario 3: Owner Emergency Revoke -> SESSION REVOKED + BLOCKED (#4)
                        page.click("#scenario-revoke")
                        v3 = page.locator("#verdict-pill").inner_text()
                        pill3 = page.locator("#session-status-pill").inner_text()
                        assert "SESSION REVOKED" in pill3
                        assert "SESSION_REVOKED" in v3

                        # Standalone Revoke button
                        page.click("#btn-reset-session")
                        assert "SESSION ACTIVE" in page.locator("#session-status-pill").inner_text()
                        page.click("#btn-emergency-revoke")
                        assert "SESSION REVOKED" in page.locator("#session-status-pill").inner_text()
                        summary["scenariosVerified"] = True

                        # Active XSS + Runtime Secret Redaction Probe
                        page.click("#btn-reset-session")
                        synthetic_seed = "S" + ("A" * 55)
                        xss_memo = (
                            '<img src=x onerror="window.__xss=1">'
                            '<script>window.__xss=2</script> '
                            f"secret={synthetic_seed}"
                        )
                        page.fill("#input-nonce", "1")
                        page.fill("#input-memo", xss_memo)
                        page.click("#btn-evaluate")

                        probe = page.evaluate(
                            """() => ({
                              xssType: typeof window.__xss,
                              tableText: document.getElementById('audit-tbody').textContent || '',
                              printableHtml: window.StellarGateWorkbench.buildPrintableHtmlReport(),
                            })"""
                        )
                        assert probe["xssType"] == "undefined", "XSS executed in workbench DOM!"
                        assert synthetic_seed not in probe["tableText"], "Synthetic S-seed NOT redacted!"
                        assert "[REDACTED:STELLAR_SECRET_SEED]" in probe["tableText"]
                        assert '&lt;img src=x onerror=&quot;window.__xss=1&quot;&gt;' in probe["printableHtml"]
                        assert "&lt;script&gt;window.__xss=2&lt;/script&gt;" in probe["printableHtml"]

                        report_page = context.new_page()
                        report_errors: list[str] = []
                        report_page.on("pageerror", lambda err: report_errors.append(str(err)))
                        report_page.set_content(probe["printableHtml"], wait_until="load")
                        report_xss = report_page.evaluate(
                            "() => typeof window.__xss === 'undefined' && document.querySelectorAll('script').length === 0"
                        )
                        assert report_xss is True
                        assert len(report_errors) == 0
                        report_page.close()
                        summary["xssAndRedactionProbePassed"] = True

                        assert len(console_errors) == 0
                        assert len(console_warnings) == 0
                        assert len(csp_violations) == 0
                        assert len(page_errors) == 0

                    summary["viewportsChecked"].append(
                        {
                            "viewport": vp_name,
                            "overflowPx": metrics["overflowPx"],
                            "consoleErrors": len(console_errors),
                            "consoleWarnings": len(console_warnings),
                            "cspViolations": len(csp_violations),
                            "pageErrors": len(page_errors),
                            "failedRequests": len(failed_requests),
                            "disallowedRequests": len(disallowed_requests),
                        }
                    )
                    context.close()
            finally:
                browser.close()
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()

    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=None, help="Audit a live deployed URL instead of local subpath server")
    parser.add_argument("--screenshot", default=None, help="Optional desktop screenshot output path")
    args = parser.parse_args()
    print(json.dumps(run_browser_audit(live_url=args.url, screenshot_path=args.screenshot), indent=2))
