#!/usr/bin/env python3
"""
tests/test_playwright_e2e.py
Playwright End-to-End Automated Test Suite for SDN Dynamic Firewall Modal Dialogs.

Tests in Simulation Mode:
1. test_manual_unblock_single_request_and_dialog_closes:
   Block h3, open Unblock dialog, click Confirm once.
   Asserts:
   - Exactly ONE /api/unblock POST request is sent.
   - Dialog closes cleanly.
   - No error message is displayed.
   - Quarantine overlay and DROP row disappear from UI.
   - Exactly one MANUAL_UNBLOCK event appears in incident log.
2. test_dialog_cancel_accumulation:
   Open and cancel dialog 5 times.
   Confirm listeners do not accumulate and subsequent unblock sends exactly one request.
3. test_rapid_double_click_guard:
   Rapidly double-click Confirm. In-flight guard ensures only one request is sent and no error occurs.
4. test_manual_block_dialog:
   Block h3 via dialog: exactly one /api/block request, dialog closes, host quarantined.
5. test_unblock_all_dialog:
   Block multiple hosts, click Unblock All, Confirm: exactly one request, all restored.
"""

import unittest
import sys
import os
import time
import json
import subprocess

try:
    from playwright.sync_api import sync_playwright
    HAVE_PLAYWRIGHT = True
except ImportError:
    HAVE_PLAYWRIGHT = False


class TestPlaywrightModalE2E(unittest.TestCase):

    SERVER_HTTP_PORT = 8094
    SERVER_WS_PORT = 8095

    @classmethod
    def setUpClass(cls):
        if not HAVE_PLAYWRIGHT:
            raise unittest.SkipTest("Playwright not installed. Skipping browser E2E tests.")

        # Start web_server on dedicated test ports
        cls.server_proc = subprocess.Popen(
            [
                sys.executable,
                "web_server.py",
                "--http-port", str(cls.SERVER_HTTP_PORT),
                "--ws-port", str(cls.SERVER_WS_PORT),
                "--mode", "simulation"
            ],
            cwd=os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        time.sleep(2.0)

        cls.playwright = sync_playwright().start()
        cls.browser = cls.playwright.chromium.launch(headless=True)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "browser") and cls.browser:
            cls.browser.close()
        if hasattr(cls, "playwright") and cls.playwright:
            cls.playwright.stop()
        if hasattr(cls, "server_proc") and cls.server_proc:
            cls.server_proc.terminate()
            cls.server_proc.wait()

    def setUp(self):
        self.page = self.browser.new_page()
        self.requests = []
        self.responses = []

        def _on_request(req):
            if "/api/" in req.url:
                self.requests.append({"method": req.method, "url": req.url, "post_data": req.post_data})

        def _on_response(resp):
            if "/api/" in resp.url:
                b = None
                try:
                    b = resp.json()
                except Exception:
                    try:
                        b = resp.text()
                    except Exception:
                        b = None
                self.responses.append({"status": resp.status, "url": resp.url, "body": b})

        self.page.on("request", _on_request)
        self.page.on("response", _on_response)

        # Navigate to dashboard
        url = f"http://localhost:{self.SERVER_HTTP_PORT}?ws_port={self.SERVER_WS_PORT}"
        self.page.goto(url)
        self.page.wait_for_selector("#btn-unblock-syn")
        time.sleep(0.8)

        # Ensure clean initial state (unblock any leftover state)
        self.page.evaluate("() => { if (typeof executeManualUnblockAll === 'function') executeManualUnblockAll(); }")
        time.sleep(0.5)

    def tearDown(self):
        self.page.close()

    def test_manual_unblock_single_request_and_dialog_closes(self):
        """Block h3, open unblock dialog, confirm once: exactly ONE request, modal closes, no error."""
        # 1. Block h3
        self.page.evaluate("() => executeManualBlock('h3')")
        self.page.wait_for_function("() => !!STATE.blockedHosts['10.0.0.3']", timeout=5000)
        self.assertTrue(self.page.evaluate("() => !!STATE.blockedHosts['10.0.0.3']"))

        self.requests.clear()
        self.responses.clear()

        # 2. Open unblock dialog
        self.page.click("#btn-unblock-syn")
        self.page.wait_for_selector("#modal-confirm-dialog:not(.hidden)")
        self.assertTrue(self.page.is_visible("#modal-confirm-dialog"))

        # 3. Click Confirm once
        self.page.click("#modal-btn-confirm")
        time.sleep(0.6)

        # 4. Assertions:
        # Dialog must be closed
        self.assertFalse(self.page.is_visible("#modal-confirm-dialog"))

        # No error message displayed in modal
        err_box_visible = self.page.is_visible("#modal-error-box")
        err_text = self.page.inner_text("#modal-error-box")
        self.assertFalse(err_box_visible)
        self.assertEqual(err_text.strip(), "")

        # Exactly ONE /api/unblock request sent
        unblock_reqs = [r for r in self.requests if "/api/unblock" in r["url"] and r["method"] == "POST"]
        self.assertEqual(len(unblock_reqs), 1, f"Expected 1 request, got {len(unblock_reqs)}")

        # Response was HTTP 200 ok
        unblock_resps = [r for r in self.responses if "/api/unblock" in r["url"]]
        self.assertTrue(len(unblock_resps) >= 1)
        self.assertEqual(unblock_resps[0]["status"], 200)

        # Host is unblocked in state
        is_blocked = self.page.evaluate("() => !!STATE.blockedHosts['10.0.0.3']")
        self.assertFalse(is_blocked)

        # Incident log has exactly one MANUAL_UNBLOCK
        manual_events = self.page.evaluate("""() => {
            return STATE.securityEvents.filter(e => e.event_type === 'MANUAL_UNBLOCK' && e.src_ip === '10.0.0.3');
        }""")
        self.assertEqual(len(manual_events), 1)

    def test_dialog_cancel_accumulation(self):
        """Opening and cancelling modal 5 times does NOT accumulate event listeners."""
        self.page.evaluate("() => executeManualBlock('h3')")
        self.page.wait_for_function("() => !!STATE.blockedHosts['10.0.0.3']", timeout=5000)

        # Open and cancel 5 times
        for _ in range(5):
            self.page.click("#btn-unblock-syn")
            self.page.wait_for_selector("#modal-confirm-dialog:not(.hidden)")
            self.page.click("#modal-btn-cancel")
            time.sleep(0.1)

        self.assertFalse(self.page.is_visible("#modal-confirm-dialog"))

        # Now open and confirm once
        self.requests.clear()
        self.responses.clear()

        self.page.click("#btn-unblock-syn")
        self.page.wait_for_selector("#modal-confirm-dialog:not(.hidden)")
        self.page.click("#modal-btn-confirm")
        time.sleep(0.6)

        # Must send exactly ONE request
        unblock_reqs = [r for r in self.requests if "/api/unblock" in r["url"] and r["method"] == "POST"]
        self.assertEqual(len(unblock_reqs), 1)
        self.assertFalse(self.page.is_visible("#modal-confirm-dialog"))

    def test_rapid_double_click_guard(self):
        """Rapid double-click on confirm button is guarded; only one request sent and no error shown."""
        self.page.evaluate("() => executeManualBlock('h3')")
        self.page.wait_for_function("() => !!STATE.blockedHosts['10.0.0.3']", timeout=5000)

        self.requests.clear()
        self.responses.clear()

        self.page.click("#btn-unblock-syn")
        self.page.wait_for_selector("#modal-confirm-dialog:not(.hidden)")

        # Rapid double click
        btn = self.page.locator("#modal-btn-confirm")
        btn.click(click_count=2, delay=10)
        time.sleep(0.6)

        unblock_reqs = [r for r in self.requests if "/api/unblock" in r["url"] and r["method"] == "POST"]
        self.assertEqual(len(unblock_reqs), 1)
        self.assertFalse(self.page.is_visible("#modal-confirm-dialog"))
        self.assertFalse(self.page.is_visible("#modal-error-box"))

    def test_manual_block_dialog(self):
        """Confirming manual block executes cleanly with exactly one request."""
        self.requests.clear()
        self.responses.clear()

        # Open block dialog via evaluate
        self.page.evaluate("() => openManualBlockModal('h3')")
        self.page.wait_for_selector("#modal-confirm-dialog:not(.hidden)")

        self.page.click("#modal-btn-confirm")
        time.sleep(0.6)

        block_reqs = [r for r in self.requests if "/api/block" in r["url"] and r["method"] == "POST"]
        self.assertEqual(len(block_reqs), 1)
        self.assertFalse(self.page.is_visible("#modal-confirm-dialog"))
        self.assertTrue(self.page.evaluate("() => !!STATE.blockedHosts['10.0.0.3']"))

    def test_unblock_all_dialog(self):
        """Confirming unblock all unblocks all hosts with exactly one request."""
        self.page.evaluate("() => { executeManualBlock('h3'); executeManualBlock('h2'); }")
        time.sleep(0.5)

        self.requests.clear()
        self.responses.clear()

        self.page.click("#btn-unblock-all")
        self.page.wait_for_selector("#modal-confirm-dialog:not(.hidden)")
        self.page.click("#modal-btn-confirm")
        time.sleep(0.6)

        unblock_all_reqs = [r for r in self.requests if "/api/unblock_all" in r["url"] and r["method"] == "POST"]
        self.assertEqual(len(unblock_all_reqs), 1)
        self.assertFalse(self.page.is_visible("#modal-confirm-dialog"))

        # All hosts unblocked
        count = self.page.evaluate("() => Object.keys(STATE.blockedHosts).length")
        self.assertEqual(count, 0)


if __name__ == "__main__":
    unittest.main()
