# Phishing Email Analysis Report

Risk score: **90/100**

Risk label: **HIGH**

| Severity | Category | Finding | Evidence | Recommendation |
| --- | --- | --- | --- | --- |
| MEDIUM | indicator | Urgency or credential-pressure language | password, suspended, urgent, verify | Treat urgency language as a social-engineering signal. |
| HIGH | url | Suspicious URL patterns | https://example-bank-security.xyz/login | Open links only in a safe analysis environment and verify domains manually. |
| MEDIUM | identity | Reply-To domain differs from sender | From=support@example-bank.com; Reply-To=support-reset@example-bank-security.xyz | Verify sender identity before replying. |
| MEDIUM | identity | Return-Path domain differs from sender | From=support@example-bank.com; Return-Path=<bounce@mailer.example> | Review mail routing headers for spoofing or third-party sender abuse. |
| HIGH | authentication | Email authentication failure | spf=fail smtp.mailfrom=example-bank.com; dkim=fail; dmarc=fail | Quarantine or investigate messages that fail SPF, DKIM, or DMARC. |
