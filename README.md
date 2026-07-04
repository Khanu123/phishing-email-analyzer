# Phishing Email Analyzer

Phishing Email Analyzer reviews `.eml` files for common phishing indicators such as urgency language, suspicious URLs, sender/reply-to mismatch, email authentication failures, and risky attachments.

## Why Employers Like This

SOC analysts investigate suspicious emails every day. This project shows practical detection logic, safe parsing, and analyst-friendly reporting.

## Features

- Parses `.eml` files with Python's standard email library.
- Extracts URLs from message bodies.
- Flags suspicious domains and TLDs.
- Checks SPF/DKIM/DMARC failure indicators.
- Detects sender and reply-to mismatches.
- Scores risk and creates a Markdown report.

## Quick Start

```bash
set PYTHONPATH=src
python -m phishing_email_analyzer.cli
python -m unittest discover -s tests -v
```

## Skills Demonstrated

- Email security fundamentals
- Header analysis
- Phishing indicators
- Python parsing
- SOC-style reporting

## Responsible Use

Analyze only emails you are authorized to review. Do not click suspicious links or open attachments outside a safe environment.
