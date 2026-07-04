import unittest

from phishing_email_analyzer.core import analyze, extract_urls, is_suspicious_url


class PhishingAnalyzerTests(unittest.TestCase):
    def test_extracts_urls(self):
        self.assertEqual(extract_urls("Visit https://example.com/login."), ["https://example.com/login"])

    def test_suspicious_tld(self):
        self.assertTrue(is_suspicious_url("https://login-reset.xyz"))

    def test_auth_failure_creates_high_finding(self):
        findings = analyze({"authentication_results": "spf=fail dkim=fail", "body": "", "subject": ""})

        self.assertTrue(any(finding.severity == "high" for finding in findings))


if __name__ == "__main__":
    unittest.main()
