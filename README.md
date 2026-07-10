# Phishing Email Analyzer

![Project Type](https://img.shields.io/badge/Project-Flagship-blue) ![Focus](https://img.shields.io/badge/Focus-Email%20Security-green) ![Difficulty](https://img.shields.io/badge/Difficulty-Intermediate-orange)

![Report preview](docs/screenshots/report-preview.png)

## Employer Review

| Area | Evidence |
| --- | --- |
| Target role | SOC Analyst / Email Security Analyst |
| Strongest proof | Phishing indicators, .eml parsing, risk labels, screenshot preview, tests |
| Start here | [docs/screenshots/report-preview.png](docs/screenshots/report-preview.png) |
| Deeper review | [docs/employer-review.md](docs/employer-review.md) |
| Roadmap | [docs/roadmap.md](docs/roadmap.md) |
Phishing Email Analyzer reviews `.eml` files for common phishing indicators such as urgency language, suspicious URLs, sender/reply-to mismatch, email authentication failures, and risky attachments.

## Why Employers Like This

SOC analysts investigate suspicious emails every day. This project shows practical detection logic, safe parsing, and analyst-friendly reporting.

## Features

- Parses `.eml` files with Python's standard email library.
- Extracts URLs from message bodies.
- Flags suspicious domains and TLDs.
- Checks SPF/DKIM/DMARC failure indicators.
- Detects sender and reply-to mismatches.
- Detects return-path mismatch and sender/link domain mismatch.
- Scores risk and creates a Markdown report.

## Example Report

See [docs/examples/example_phishing_report.md](docs/examples/example_phishing_report.md) for a rendered sample analysis report.

## Active Roadmap

See [Roadmap](ROADMAP.md) for planned improvements and maintenance direction.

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
- Authentication result triage
- Analyst reporting
- Python parsing
- SOC-style reporting

## Documentation

- [Case Study](docs/case-study.md)
- [Interview Notes](INTERVIEW_NOTES.md)
- [Example Report](docs/examples/example_phishing_report.md)

## Responsible Use

Analyze only emails you are authorized to review. Do not click suspicious links or open attachments outside a safe environment.
