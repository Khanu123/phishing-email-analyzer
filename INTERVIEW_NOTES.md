# Interview Notes

## 30-Second Explanation

Phishing Email Analyzer parses `.eml` files and flags common phishing indicators such as authentication failures, suspicious URLs, urgency language, sender mismatch, and risky attachments.

## Why I Built It

I wanted a project that maps directly to SOC work. Email investigations are common in entry-level cyber roles, and this shows that I can turn messy evidence into a clear risk report.

## Tradeoffs

- The tool does not click links or detonate attachments, which keeps it safe.
- Offline analysis misses domain-age and live reputation data.
- Some marketing platforms legitimately use different return-path domains, so analysts still need context.

## How I Would Improve It

- Add VirusTotal or urlscan.io enrichment.
- Add Microsoft 365 mailbox integration.
- Add attachment hash extraction.
- Add YARA-style rules for email body indicators.
