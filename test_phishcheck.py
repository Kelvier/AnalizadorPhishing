"""Regression tests: run with `python -m unittest -v`. No network access is used."""
import hashlib
import io
import os
import unittest
from unittest.mock import patch

import phishcheck
import web


def eml(headers: str = "", body: str = "", content_type: str = "text/plain; charset=utf-8") -> bytes:
    return ("From: Security <security@example.org>\r\nSubject: Test\r\n" + headers +
            f"Content-Type: {content_type}\r\n\r\n" + body).encode()


class AnalyzerTests(unittest.TestCase):
    def test_authentication_results_are_read(self):
        report = phishcheck.analyze_bytes(eml("Authentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\r\n"))
        self.assertEqual(report["authentication_results"], {"spf": "pass", "dkim": "pass", "dmarc": "pass"})
        self.assertEqual(report["findings"], [])

    def test_received_spf_fallback(self):
        report = phishcheck.analyze_bytes(eml("Received-SPF: fail (example.org: domain does not designate)\r\n"))
        self.assertEqual(report["authentication_results"]["spf"], "fail")
        self.assertIn("auth_spf", {f["code"] for f in report["findings"]})

    def test_reply_to_and_lookalike_domain_raise_risk(self):
        raw = b"From: IT <it@rnicrosoft.com>\r\nReply-To: help@attacker.test\r\nSubject: Verify\r\nContent-Type: text/plain\r\n\r\nPlease sign in"
        report = phishcheck.analyze_bytes(raw)
        codes = {f["code"] for f in report["findings"]}
        self.assertIn("reply_to_mismatch", codes)
        self.assertIn("lookalike", codes)
        self.assertGreaterEqual(report["verdict"]["score"], 30)

    def test_html_visible_url_mismatch(self):
        body = '<a href="https://evil.test/login">https://accounts.example.org/login</a>'
        report = phishcheck.analyze_bytes(eml(body=body, content_type="text/html; charset=utf-8"))
        self.assertTrue(any(f["code"] == "link_mismatch" for f in report["findings"]))
        self.assertTrue(report["links"][0].get("mismatch"))
        self.assertEqual(len(report["links"]), 1)

    def test_normal_button_text_is_not_reported_as_mismatch(self):
        body = '<a href="https://example.org/invoice">View invoice</a>'
        report = phishcheck.analyze_bytes(eml(body=body, content_type="text/html; charset=utf-8"))
        self.assertFalse(any(f["code"] == "link_mismatch" for f in report["findings"]))

    def test_attachment_sha256(self):
        payload = b"sample attachment bytes"
        raw = (b"From: a@example.org\r\nSubject: attachment\r\nMIME-Version: 1.0\r\n"
               b"Content-Type: multipart/mixed; boundary=xyz\r\n\r\n--xyz\r\n"
               b"Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=sample.bin\r\n"
               b"Content-Transfer-Encoding: base64\r\n\r\n" + __import__("base64").b64encode(payload) + b"\r\n--xyz--\r\n")
        report = phishcheck.analyze_bytes(raw)
        self.assertEqual(report["attachments"][0]["sha256"], hashlib.sha256(payload).hexdigest())

    def test_virustotal_disabled_without_key(self):
        with patch.dict(os.environ, {}, clear=True), patch.object(phishcheck, "vt_lookup") as lookup:
            report = phishcheck.analyze_bytes(eml(), vt=True)
        lookup.assert_not_called()
        self.assertFalse(report["virustotal"]["enabled"])

    def test_rejects_oversized_input(self):
        with self.assertRaises(ValueError):
            phishcheck.analyze_bytes(b"x" * (phishcheck.MAX_FILE_SIZE + 1))


class WebUploadTests(unittest.TestCase):
    def test_multipart_upload(self):
        boundary = "test-boundary"
        file_bytes = b"From: a@example.org\r\nSubject: upload\r\n\r\nbody\r\n"
        body = (b"--test-boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"mail.eml\"\r\n"
                b"Content-Type: message/rfc822\r\n\r\n" + file_bytes + b"\r\n--test-boundary\r\n"
                b"Content-Disposition: form-data; name=\"virustotal\"\r\n\r\n0\r\n--test-boundary--\r\n")
        class FakeRequest:
            headers = {"Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(len(body))}
            rfile = io.BytesIO(body)
        got, vt = web.read_multipart(FakeRequest())
        self.assertEqual(got, file_bytes)
        self.assertFalse(vt)


if __name__ == "__main__":
    unittest.main(verbosity=2)
