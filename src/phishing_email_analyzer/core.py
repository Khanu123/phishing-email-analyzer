from __future__ import annotations

import re
from dataclasses import dataclass
from email import policy
from email.utils import parseaddr
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse


URL_RE = re.compile(r"https?://[^\s<>\"]+", re.IGNORECASE)
URGENT_WORDS = {"urgent", "verify", "suspended", "password", "invoice", "payment", "limited time"}
SUSPICIOUS_TLDS = {".zip", ".top", ".xyz", ".click", ".country"}


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    evidence: str
    recommendation: str
    category: str = "indicator"


def parse_email(path: str | Path) -> dict[str, object]:
    message = BytesParser(policy=policy.default).parsebytes(Path(path).read_bytes())
    body = message.get_body(preferencelist=("plain", "html"))
    content = body.get_content() if body else ""
    return {
        "from": message.get("From", ""),
        "reply_to": message.get("Reply-To", ""),
        "return_path": message.get("Return-Path", ""),
        "subject": message.get("Subject", ""),
        "authentication_results": message.get("Authentication-Results", ""),
        "body": content,
        "attachments": [part.get_filename() for part in message.iter_attachments() if part.get_filename()],
    }


def analyze(email_data: dict[str, object]) -> list[Finding]:
    findings: list[Finding] = []
    subject = str(email_data.get("subject", ""))
    body = str(email_data.get("body", ""))
    sender = str(email_data.get("from", ""))
    reply_to = str(email_data.get("reply_to", ""))
    return_path = str(email_data.get("return_path", ""))
    auth = str(email_data.get("authentication_results", "")).lower()

    text = f"{subject} {body}".lower()
    urgent_hits = sorted(word for word in URGENT_WORDS if word in text)
    if urgent_hits:
        findings.append(
            Finding("medium", "Urgency or credential-pressure language", ", ".join(urgent_hits), "Treat urgency language as a social-engineering signal.")
        )

    urls = extract_urls(body)
    suspicious_urls = [url for url in urls if is_suspicious_url(url)]
    if suspicious_urls:
        findings.append(
            Finding("high", "Suspicious URL patterns", ", ".join(suspicious_urls), "Open links only in a safe analysis environment and verify domains manually.", "url")
        )

    if reply_to and _domain(reply_to) != _domain(sender):
        findings.append(
            Finding("medium", "Reply-To domain differs from sender", f"From={sender}; Reply-To={reply_to}", "Verify sender identity before replying.", "identity")
        )

    if return_path and _domain(return_path) and _domain(return_path) != _domain(sender):
        findings.append(
            Finding("medium", "Return-Path domain differs from sender", f"From={sender}; Return-Path={return_path}", "Review mail routing headers for spoofing or third-party sender abuse.", "identity")
        )

    if "spf=fail" in auth or "dkim=fail" in auth or "dmarc=fail" in auth:
        findings.append(
            Finding("high", "Email authentication failure", auth, "Quarantine or investigate messages that fail SPF, DKIM, or DMARC.", "authentication")
        )

    attachments = [str(item) for item in email_data.get("attachments", [])]
    risky = [name for name in attachments if name.lower().endswith((".exe", ".scr", ".js", ".vbs", ".iso", ".html"))]
    if risky:
        findings.append(
            Finding("high", "Risky attachment type", ", ".join(risky), "Analyze attachments in a sandbox and block risky executable formats.", "attachment")
        )

    display_name, sender_address = parseaddr(sender)
    sender_domain = _domain(sender_address)
    url_domains = {urlparse(url).hostname or "" for url in urls}
    if display_name and sender_domain and url_domains and all(sender_domain not in domain for domain in url_domains):
        findings.append(
            Finding(
                "low",
                "Linked domains do not match sender domain",
                f"Sender domain={sender_domain}; URL domains={', '.join(sorted(url_domains))}",
                "Verify whether links are expected for the sender before interacting.",
                "url",
            )
        )

    return findings


def extract_urls(text: str) -> list[str]:
    return [url.rstrip(").,]") for url in URL_RE.findall(text)]


def is_suspicious_url(url: str) -> bool:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    return any(host.endswith(tld) for tld in SUSPICIOUS_TLDS) or "@" in url or host.count("-") >= 3


def extract_domains(text: str) -> list[str]:
    return sorted({urlparse(url).hostname or "" for url in extract_urls(text)})


def risk_score(findings: list[Finding]) -> int:
    weights = {"high": 30, "medium": 15, "low": 5}
    return min(sum(weights.get(finding.severity, 0) for finding in findings), 100)


def risk_label(findings: list[Finding]) -> str:
    score = risk_score(findings)
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score > 0:
        return "low"
    return "clean"


def write_report(findings: list[Finding], path: str | Path) -> None:
    rows = "\n".join(
        f"| {finding.severity.upper()} | {finding.category} | {finding.title} | {finding.evidence} | {finding.recommendation} |"
        for finding in findings
    )
    Path(path).write_text(
        f"""# Phishing Email Analysis Report

Risk score: **{risk_score(findings)}/100**

Risk label: **{risk_label(findings).upper()}**

| Severity | Category | Finding | Evidence | Recommendation |
| --- | --- | --- | --- | --- |
{rows or '| - | - | No findings | - | - |'}
""",
        encoding="utf-8",
    )


def _domain(address: str) -> str:
    match = re.search(r"@([^>\s]+)", address)
    return match.group(1).lower() if match else ""
