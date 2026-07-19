# Phishing Email Analysis Report

Risk score: **100/100**

Risk label: **HIGH**

| Severity | Category | Finding | Evidence | Recommendation |
| --- | --- | --- | --- | --- |
| MEDIUM | indicator | Urgency or credential-pressure language | password, suspended, urgent, verify | Treat urgency language as a social-engineering signal. |
| HIGH | url | Suspicious URL patterns | https://example-bank-security.xyz/login | Open links only in a safe analysis environment and verify domains manually. |
| MEDIUM | identity | Reply-To domain differs from sender | From=IT Support <support@example-bank.com>; Reply-To=support-reset@example-bank-security.xyz | Verify sender identity before replying. |
| MEDIUM | identity | Return-Path domain differs from sender | From=IT Support <support@example-bank.com>; Return-Path=<bounce@mailer.example> | Review mail routing headers for spoofing or third-party sender abuse. |
| HIGH | authentication | Email authentication failure | Failed controls: spf, dkim, dmarc; mail.local; spf=fail smtp.mailfrom=example-bank.com; dkim=fail; dmarc=fail | Quarantine or investigate messages that fail SPF, DKIM, or DMARC. |
| LOW | url | Linked domains do not match sender domain | Sender domain=example-bank.com; URL domains=example-bank-security.xyz | Verify whether links are expected for the sender before interacting. |
| LOW | header | Message-ID domain differs from sender | Sender domain=example-bank.com; Message-ID domain=mailer.example | Correlate the Message-ID and Received chain with the sending service before escalation. |
