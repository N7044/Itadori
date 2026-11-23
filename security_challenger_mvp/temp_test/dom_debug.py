import sys
from pathlib import Path
sys.path.insert(0, "src")
from challenger.fixtures.tls_server import PKIFixture, ThreadedTLSServer
from playwright.sync_api import sync_playwright
import tempfile

VULN_PAGE = b"""<html><body>
<script>
const q = new URLSearchParams(location.search).get('q') || '';
document.write(q);
</script>
</body></html>"""

with tempfile.TemporaryDirectory() as td:
    pki = PKIFixture(Path(td))
    def router(method, path):
        return 200, [("Content-Type", "text/html")], VULN_PAGE
    srv = ThreadedTLSServer(*pki.cert_files["valid"])
    srv.router = router
    try:
        url = f"https://lab.test:{srv.port}/?q=%3Cimg%20src%3Dx%20onerror%3D%22window.__challenger_dom_xss%3D1%22%20data-c%3D%22tok123%22%3E"
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True, args=["--host-resolver-rules=MAP lab.test 127.0.0.1"])
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            page.goto(url, wait_until="domcontentloaded")
            page.wait_for_timeout(1500)
            print("URL:", page.url)
            print("CANARY:", page.evaluate("() => window.__challenger_dom_xss"))
            print("HTML:", page.content()[:600])
            browser.close()
    finally:
        srv.close()
