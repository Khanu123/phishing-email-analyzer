import unittest

from phishing_email_analyzer.core import analyze, extract_domains, extract_urls, is_suspicious_url, risk_label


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


if __name__ == "__main__":
    unittest.main()
