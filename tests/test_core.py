import unittest
import tempfile
from pathlib import Path

from phishing_email_analyzer.core import analyze, authentication_status, extract_domains, extract_urls, is_suspicious_url, parse_email, risk_label, write_report


class PhishingAnalyzerTests(unittest.TestCase):
    def test_extracts_urls(self):
        self.assertEqual(extract_urls("Visit https://example.com/login."), ["https://example.com/login"])

    def test_suspicious_tld(self):
        self.assertTrue(is_suspicious_url("https://login-reset.xyz"))

    def test_auth_failure_creates_high_finding(self):
        findings = analyze({"authentication_results": "spf=fail dkim=fail", "body": "", "subject": ""})

        self.assertTrue(any(finding.severity == "high" for finding in findings))

    def test_extract_domains(self):
        self.assertEqual(extract_domains("A https://one.example/a B https://two.example/b"), ["one.example", "two.example"])

    def test_risk_label_high(self):
        findings = analyze(
            {
                "authentication_results": "spf=fail dkim=fail dmarc=fail",
                "body": "verify at https://example-security.xyz/login",
                "subject": "Urgent password verification",
            }
        )

        self.assertEqual(risk_label(findings), "high")

    def test_ip_literal_and_punycode_urls_are_suspicious(self):
        self.assertTrue(is_suspicious_url("http://198.51.100.8/login"))
        self.assertTrue(is_suspicious_url("https://xn--exmple-cua.test/login"))

    def test_uncommon_url_port_is_suspicious(self):
        self.assertTrue(is_suspicious_url("https://example.test:8443/login"))
        self.assertTrue(is_suspicious_url("https://example.test:not-a-port/login"))

    def test_authentication_results_are_parsed_individually(self):
        self.assertEqual(authentication_status("spf=pass; dkim=fail; dmarc=softfail"), {"spf": "pass", "dkim": "fail", "dmarc": "softfail"})

    def test_sender_domain_subdomain_is_not_treated_as_mismatch(self):
        findings = analyze({"from": "Security <security@example.com>", "body": "https://login.example.com/reset", "subject": "Account notice"})
        self.assertFalse(any(finding.title == "Linked domains do not match sender domain" for finding in findings))

    def test_double_extension_attachment_is_flagged(self):
        findings = analyze({"body": "", "subject": "Report", "attachments": ["invoice.pdf.js"]})
        self.assertTrue(any(finding.category == "attachment" for finding in findings))

    def test_sample_email_exposes_traceable_metadata(self):
        parsed = parse_email("sample_data/sample_phish.eml")
        self.assertTrue(parsed["message_id"])
        self.assertTrue(parsed["received"])

    def test_report_contains_risk_label_and_evidence(self):
        findings = analyze(parse_email("sample_data/sample_phish.eml"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "report.md"
            write_report(findings, path)
            report = path.read_text(encoding="utf-8")
        self.assertIn("Risk label", report)
        self.assertIn("Email authentication failure", report)


if __name__ == "__main__":
    unittest.main()
