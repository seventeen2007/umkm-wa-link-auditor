"""Unit tests for umkm-wa-link-auditor. Run: python -m unittest discover -s tests -v"""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import auditor  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")


def codes(report):
    return [f["code"] for f in report["findings"]]


def audit_file(name, **kw):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as fh:
        return auditor.audit_html(fh.read(), source=name, **kw)


class WhatsAppLinkTests(unittest.TestCase):
    def test_leading_zero_detected_and_suggestion(self):
        rep = audit_file("toko-bermasalah.html")
        hits = [f for f in rep["findings"] if f["code"] == "wa_leading_zero"]
        self.assertTrue(any("wa.me/081234567890" in f["value"] for f in hits))
        self.assertTrue(any("wa.me/6281234567890" in f["suggestion"] for f in hits))

    def test_spaces_and_dashes_in_number(self):
        c = codes(audit_file("toko-bermasalah.html"))
        self.assertIn("wa_space_in_number", c)
        self.assertIn("wa_nondigit_in_number", c)

    def test_encoded_space_and_short_number(self):
        rep = auditor.audit_html('<a href="https://wa.me/62%20812%203456%207890">x</a><a href="https://wa.me/62812345">y</a>')
        c = codes(rep)
        self.assertIn("wa_space_in_number", c)
        self.assertIn("wa_bad_length", c)

    def test_valid_whatsapp_link_is_clean(self):
        rep = auditor.audit_html('<a href="https://wa.me/6281234567890?text=Halo%20kak">Pesan</a>'
                                 '<a href="https://api.whatsapp.com/send?phone=6285712345678">Admin</a>')
        self.assertEqual(rep["findings"], [])
        self.assertEqual(rep["stats"]["whatsapp_links"], 2)

    def test_normalize_wa(self):
        self.assertEqual(auditor.normalize_wa("0812-3456-7890"), "6281234567890")
        self.assertEqual(auditor.normalize_wa("+62 812 3456 7890"), "6281234567890")
        self.assertEqual(auditor.normalize_wa("81234567890"), "6281234567890")


class DeadLinkAndPlaceholderTests(unittest.TestCase):
    def test_dead_links(self):
        rep = audit_file("toko-bermasalah.html")
        c = codes(rep)
        self.assertEqual(c.count("dead_link_hash"), 3)  # Promo + Instagram + Facebook icons
        self.assertIn("dead_link_empty", c)
        self.assertIn("dead_link_javascript", c)

    def test_anchor_without_href(self):
        rep = auditor.audit_html('<a class="btn">Klik</a>')
        self.assertIn("dead_link_missing_href", codes(rep))

    def test_placeholders(self):
        c = codes(audit_file("toko-bermasalah.html"))
        for code in ("lorem_ipsum", "template_name", "template_email", "bracket_placeholder"):
            self.assertIn(code, c)
        # The bracket address must be reported once, not twice.
        self.assertEqual(c.count("bracket_placeholder"), 1)

    def test_placeholder_in_attribute(self):
        rep = auditor.audit_html('<input placeholder="first.last@email.com">')
        self.assertIn("template_email", codes(rep))

    def test_clean_page_has_no_findings(self):
        rep = audit_file("toko-bersih.html")
        self.assertEqual(rep["stats"]["findings_total"], 0)
        self.assertEqual(rep["emails"], ["halo@kebabberkah.example"])


class MxAndReportTests(unittest.TestCase):
    def test_mx_check_with_injected_lookup(self):
        def fake(domain):
            if domain == "contoh-tanpa-mx.example":
                return {"domain": domain, "status": "no_mx", "mx": [], "detail": ""}
            return {"domain": domain, "status": "ok", "mx": ["10 mail.example."], "detail": ""}

        rep = audit_file("toko-bermasalah.html", check_mx=True, mx_lookup=fake)
        self.assertEqual(len(rep["mx"]), 3)
        mx_findings = [f for f in rep["findings"] if f["code"] == "email_domain_no_mx"]
        self.assertEqual(len(mx_findings), 1)
        self.assertIn("contoh-tanpa-mx.example", mx_findings[0]["message"])

    def test_mx_not_checked_by_default(self):
        rep = audit_file("toko-bermasalah.html")
        self.assertEqual(rep["mx"], [])

    def test_html_report_is_standalone_and_escaped(self):
        rep = auditor.audit_html('<a href="#">A & B <script>alert(1)</script></a>')
        out = auditor.render_html(rep)
        self.assertTrue(out.startswith("<!doctype html>"))
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertIn("Alfin Nafiis Nasrullah", out)
        self.assertNotIn("http://cdn", out)

    def test_cli_writes_json_and_html(self):
        with tempfile.TemporaryDirectory() as tmp:
            hj = os.path.join(tmp, "laporan.json")
            hh = os.path.join(tmp, "laporan.html")
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "auditor.py"), os.path.join(SAMPLES, "toko-bermasalah.html"),
                 "--json", hj, "--html", hh, "--quiet", "--fail-on-issues"],
                capture_output=True, text=True)
            self.assertEqual(proc.returncode, 1, proc.stderr)
            with open(hj, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertGreater(data["stats"]["findings_total"], 10)
            with open(hh, encoding="utf-8") as fh:
                self.assertIn("Laporan Audit Website UMKM", fh.read())

    def test_cli_clean_exit_zero_and_missing_file(self):
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "auditor.py"),
                               os.path.join(SAMPLES, "toko-bersih.html"), "--fail-on-issues", "--no-color"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("No issues found", proc.stdout)
        proc = subprocess.run([sys.executable, os.path.join(ROOT, "auditor.py"), "/tidak/ada.html", "--quiet"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)

    def test_live_url_fetch(self):
        with open(os.path.join(SAMPLES, "toko-bermasalah.html"), "rb") as fh:
            body = fh.read()

        class H(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        srv = HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{srv.server_port}/"
            content, source = auditor.load_source(url)
            rep = auditor.audit_html(content, source)
            self.assertIn("wa_leading_zero", codes(rep))
            self.assertEqual(source, url)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
