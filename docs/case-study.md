# Case Study: Triage of a Suspicious Email

## Scenario

A user reports an email claiming their account will be suspended unless they verify their password. A SOC analyst needs a quick way to extract the risky indicators and decide whether the message should be quarantined.

## Signals Reviewed

- urgency and credential-pressure language
- suspicious links and unusual TLDs
- sender, reply-to, and return-path alignment
- SPF, DKIM, and DMARC authentication results
- risky attachment extensions

## Why This Matters

Phishing is still one of the most common initial access paths. A useful analyst tool does not just say "bad email"; it explains the indicators so the decision can be reviewed and defended.

## Design Choice

The project works from `.eml` files and uses Python's standard email parser. It does not click links, fetch websites, or open attachments.

## Production Improvements

- Add safe URL screenshotting in an isolated browser.
- Add WHOIS/domain-age enrichment.
- Add mailbox ingestion through Microsoft Graph.
- Export findings to a ticket or SIEM.
- Add attachment hashing and sandbox submission workflow.
