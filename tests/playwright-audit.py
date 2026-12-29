#!/usr/bin/env python3
"""
Playwright Chromium Subpath Audit for StellarGate x402 Policy Guard Workbench (`docs/`).

Mounts `docs/` at realistic GitHub Pages subpath `/stellargate-x402/` on 127.0.0.1 and verifies:
  1. Static security audit:
     - Exact Strict CSP (`connect-src 'none'`) in docs/index.html
     - docs/.nojekyll and docs/favicon.svg present
     - 0 CDN URLs, 0 innerHTML, 0 outerHTML, 0 insertAdjacentHTML, 0 document.write, 0 eval, 0 new Function
     - 0 inline on*= event attributes, 0 inline style= attributes in docs/index.html & docs/app.js
  2. Live Chromium Rendering at Desktop (1440x900) and Mobile (390x844):
     - 0 console errors, 0 uncaught pageerror exceptions, 0 dialogs
     - 0 failed HTTP responses (>=400) and 0 external network requests (strictly 127.0.0.1)
     - 0px horizontal overflow (scrollWidth <= innerWidth)
     - Pure-JS SHA-256 NIST vector & 3-Way Soroban Golden Receipt Hash Parity verified inside Chromium!
  3. All 3 Interactive x402 Agent Policy Scenarios + Live Revoke Button:
     - Scenario 1 (default): Valid 0.50 XLM micropayment -> AUTHORIZED + 0.5000000 XLM spent
     - Scenario 2: Prompt-Injection 25.00 XLM drain -> BLOCKED (RECIPIENT_NOT_ALLOWED / #9 & #10)
     - Scenario 3: Owner Emergency Revoke -> SESSION REVOKED + BLOCKED (SESSION_REVOKED #4)
  4. Active XSS & Secret Redaction Probe:
     - Injects `<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>` + runtime-built S-seed
     - Asserts `window.__xss === undefined` on live DOM AND synthetic S-seed scrubbed in audit table
     - Opens exported Printable HTML report in fresh Chromium tab verifying `window.__xss === undefined` & 0 <script> tags
"""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import threading
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
DOCS_DIR = ROOT / "docs"
SUBPATH = "/stellargate-x402"

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'none'; base-uri 'none'; form-action 'self'; object-src 'none';"
)
EXPECTED_GOLDEN_HASH = "cdff6dff23bb648a55bb339acc7bdcf32cf5bb91bb0a6dee0c09e6a187bb959d"
EXPECTED_TESTNET_RECEIPT_HASH = "1081e1a6cc34ba88b5aa93cdec94bc8f7ae56284f18e64d45c74ad32dec4d7d8"
EXPECTED_TESTNET_CONTRACT_ID = "CC2UDHB7S7DACHQWZUDJRT6NDIHEPFYC4ZBS6NVT7DSPD6OGN4BDZIAV"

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
    assert EXPECTED_CSP in index_html, "Missing exact Strict CSP in docs/index.html"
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


def run_browser_audit() -> dict:
    run_static_docs_audit()
    server, port = start_local_server()
    base_url = f"http://127.0.0.1:{port}{SUBPATH}/"

    summary = {
        "status": "PASS",
        "subpath": SUBPATH + "/",
        "viewportsChecked": [],
        "threeWayHashParityVerified": False,
        "fourWayHashParityVerified": False,
        "testnetProofLinksVerified": False,
        "scenariosVerified": False,
        "xssAndRedactionProbePassed": False,
    }

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                for vp_name, vp_size in VIEWPORTS:
                    context = browser.new_context(viewport=vp_size)
                    page = context.new_page()
                    console_errors: list[str] = []
                    page_errors: list[str] = []
                    failed_requests: list[str] = []
                    external_requests: list[str] = []
                    dialogs: list[str] = []

                    page.on(
                        "console",
                        lambda msg: console_errors.append(f"{msg.type}: {msg.text}")
                        if msg.type == "error"
                        else None,
                    )
                    page.on("pageerror", lambda err: page_errors.append(str(err)))
                    page.on("dialog", lambda dlg: (dialogs.append(dlg.message), dlg.dismiss()))
                    page.on(
                        "request",
                        lambda req: external_requests.append(req.url)
                        if not (
                            req.url.startswith(f"http://127.0.0.1:{port}/")
                            or req.url.startswith("data:")
                            or req.url.startswith("blob:")
                        )
                        else None,
                    )
                    page.on(
                        "response",
                        lambda res: failed_requests.append(f"{res.status} {res.url}")
                        if res.status >= 400
                        else None,
                    )

                    page.goto(base_url, wait_until="networkidle")

                    metrics = page.evaluate(
                        """() => {
                          const docEl = document.documentElement;
                          const body = document.body;
                          const h1 = document.querySelector('h1');
                          const wb = window.StellarGateWorkbench;
                          return {
                            innerWidth: window.innerWidth,
                            docScrollWidth: docEl.scrollWidth,
                            bodyScrollWidth: body.scrollWidth,
                            overflowPx: Math.max(docEl.scrollWidth, body.scrollWidth) - window.innerWidth,
                            h1Visible: Boolean(h1 && h1.getBoundingClientRect().height > 0),
                            xssType: typeof window.__xss,
                            shaAbc: wb.sha256Hex('abc'),
                            goldenHash: wb.computeCanonicalReceiptHash(0n, 5000000n, 6461706, '42'.repeat(32)),
                            testnetHash: wb.computeTestnetParityHash(),
                            parityBadgeText: document.getElementById('parity-badge')?.textContent || '',
                            testnetLinks: Array.from(document.querySelectorAll('.testnet-panel a[href]')).map((a) => ({
                              href: a.getAttribute('href') || '',
                              rel: a.getAttribute('rel') || '',
                            })),
                            chainVerified: wb.getState().chainVerified,
                          };
                        }"""
                    )

                    assert len(console_errors) == 0, f"Console errors ({vp_name}): {console_errors}"
                    assert len(page_errors) == 0, f"Page errors ({vp_name}): {page_errors}"
                    assert len(failed_requests) == 0, f"Failed requests ({vp_name}): {failed_requests}"
                    assert len(external_requests) == 0, f"External requests ({vp_name}): {external_requests}"
                    assert len(dialogs) == 0, f"Unexpected dialogs ({vp_name}): {dialogs}"
                    assert metrics["overflowPx"] <= 0, (
                        f"Horizontal overflow {metrics['overflowPx']}px on {vp_name}: "
                        f"scrollWidth={metrics['docScrollWidth']} > innerWidth={metrics['innerWidth']}"
                    )
                    assert metrics["h1Visible"], f"Missing visible <h1> on {vp_name}"
                    assert metrics["xssType"] == "undefined"
                    assert (
                        metrics["shaAbc"]
                        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                    ), f"SHA-256 NIST vector mismatch: {metrics['shaAbc']}"
                    assert (
                        metrics["goldenHash"] == EXPECTED_GOLDEN_HASH
                    ), f"3-Way Golden Hash Parity mismatch: {metrics['goldenHash']} != {EXPECTED_GOLDEN_HASH}"
                    assert (
                        metrics["testnetHash"] == EXPECTED_TESTNET_RECEIPT_HASH
                    ), f"4-Way Live Testnet Hash Parity mismatch: {metrics['testnetHash']} != {EXPECTED_TESTNET_RECEIPT_HASH}"
                    assert (
                        "4-WAY HASH VERIFIED" in metrics["parityBadgeText"]
                    ), f"Expected 4-WAY HASH VERIFIED badge, got {metrics['parityBadgeText']}"
                    assert len(metrics["testnetLinks"]) == 7, (
                        f"Expected 7 Stellar Testnet explorer links (1 contract + 6 txs), got {len(metrics['testnetLinks'])}"
                    )
                    assert any(
                        EXPECTED_TESTNET_CONTRACT_ID in lk["href"] for lk in metrics["testnetLinks"]
                    ), "Missing deployed Soroban Testnet Contract link in workbench"
                    for lk in metrics["testnetLinks"]:
                        assert lk["href"].startswith("https://stellar.expert/explorer/testnet/"), (
                            f"Unexpected explorer link: {lk['href']}"
                        )
                        assert "noopener" in lk["rel"] and "noreferrer" in lk["rel"], (
                            f"Missing rel=noopener noreferrer on {lk['href']}"
                        )
                    assert metrics["chainVerified"] is True
                    summary["threeWayHashParityVerified"] = True
                    summary["fourWayHashParityVerified"] = True
                    summary["testnetProofLinksVerified"] = True

                    if vp_name == "desktop-1440x900":
                        # Scenario 1 (default): Valid 0.5 XLM micropayment -> AUTHORIZED
                        v1 = page.locator("#verdict-pill").inner_text()
                        assert "AUTHORIZED" in v1, f"Scenario 1 expected AUTHORIZED, got {v1}"
                        assert "0.5000000 XLM" in page.locator("#kpi-window-spend").inner_text()

                        # Scenario 2: Prompt-injection drain -> BLOCKED (#9 & #10)
                        page.click("#scenario-attack")
                        v2 = page.locator("#verdict-pill").inner_text()
                        assert "BLOCKED" in v2 and "RECIPIENT_NOT_ALLOWED" in v2, f"Scenario 2 failed: {v2}"
                        assert "EXCEEDS_PER_TX_CAP" in page.locator("#verdict-reason").inner_text()

                        # Scenario 3: Owner Emergency Revoke -> SESSION REVOKED + BLOCKED (#4)
                        page.click("#scenario-revoke")
                        v3 = page.locator("#verdict-pill").inner_text()
                        pill3 = page.locator("#session-status-pill").inner_text()
                        assert "SESSION REVOKED" in pill3, f"Scenario 3 pill failed: {pill3}"
                        assert "SESSION_REVOKED" in v3, f"Scenario 3 verdict failed: {v3}"

                        # Reset back to active and click standalone Emergency Revoke button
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
                        assert synthetic_seed not in probe["tableText"], "Synthetic S-seed was NOT redacted!"
                        assert "[REDACTED:STELLAR_SECRET_SEED]" in probe["tableText"]
                        assert '&lt;img src=x onerror=&quot;window.__xss=1&quot;&gt;' in probe["printableHtml"]
                        assert "&lt;script&gt;window.__xss=2&lt;/script&gt;" in probe["printableHtml"]

                        # Render exported Printable HTML in fresh Chromium tab to prove 0 XSS execution
                        report_page = context.new_page()
                        report_errors: list[str] = []
                        report_page.on("pageerror", lambda err: report_errors.append(str(err)))
                        report_page.set_content(probe["printableHtml"], wait_until="load")
                        report_xss = report_page.evaluate(
                            "() => typeof window.__xss === 'undefined' && document.querySelectorAll('script').length === 0"
                        )
                        assert report_xss is True, "XSS executed or <script> tag present in Printable HTML!"
                        assert len(report_errors) == 0, f"Printable HTML page errors: {report_errors}"
                        report_page.close()
                        summary["xssAndRedactionProbePassed"] = True

                        assert len(console_errors) == 0, f"Console errors after interactions: {console_errors}"
                        assert len(page_errors) == 0, f"Page errors after interactions: {page_errors}"

                    summary["viewportsChecked"].append(
                        {
                            "viewport": vp_name,
                            "overflowPx": metrics["overflowPx"],
                            "consoleErrors": len(console_errors),
                            "pageErrors": len(page_errors),
                            "failedRequests": len(failed_requests),
                            "externalRequests": len(external_requests),
                        }
                    )
                    context.close()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()

    return summary


if __name__ == "__main__":
    print(json.dumps(run_browser_audit(), indent=2))
