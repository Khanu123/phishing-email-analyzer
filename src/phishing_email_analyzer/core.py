from __future__ import annotations

import hashlib
import ipaddress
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
    attachment_details = []
    for part in message.iter_attachments():
        filename = part.get_filename()
        payload = part.get_payload(decode=True) or b""
        if filename:
            attachment_details.append(
                {
                    "filename": filename,
                    "content_type": part.get_content_type(),
                    "size": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                }
            )
    return {
        "from": message.get("From", ""),
        "reply_to": message.get("Reply-To", ""),
        "return_path": message.get("Return-Path", ""),
        "subject": message.get("Subject", ""),
        "authentication_results": message.get("Authentication-Results", ""),
        "received": message.get_all("Received", []),
        "message_id": message.get("Message-ID", ""),
        "date": message.get("Date", ""),
        "body": content,
        "attachments": [item["filename"] for item in attachment_details],
        "attachment_details": attachment_details,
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

    failed_auth = [control for control, result in authentication_status(auth).items() if result in {"fail", "softfail", "temperror", "permerror"}]
    if failed_auth:
        findings.append(
            Finding("high", "Email authentication failure", f"Failed controls: {', '.join(failed_auth)}; {auth}", "Quarantine or investigate messages that fail SPF, DKIM, or DMARC.", "authentication")
        )

    attachments = [str(item) for item in email_data.get("attachments", [])]
    risky = [name for name in attachments if _risky_attachment(name)]
    if risky:
        findings.append(
            Finding("high", "Risky attachment type", ", ".join(risky), "Analyze attachments in a sandbox and block risky executable formats.", "attachment")
        )

    display_name, sender_address = parseaddr(sender)
    sender_domain = _domain(sender_address)
    url_domains = {urlparse(url).hostname or "" for url in urls}
    if display_name and sender_domain and url_domains and all(not _same_domain(sender_domain, domain) for domain in url_domains):
        findings.append(
            Finding(
                "low",
                "Linked domains do not match sender domain",
                f"Sender domain={sender_domain}; URL domains={', '.join(sorted(url_domains))}",
                "Verify whether links are expected for the sender before interacting.",
                "url",
            )
        )

    message_id_domain = _domain(str(email_data.get("message_id", "")))
    if message_id_domain and sender_domain and not _same_domain(sender_domain, message_id_domain):
        findings.append(
            Finding(
                "low",
                "Message-ID domain differs from sender",
                f"Sender domain={sender_domain}; Message-ID domain={message_id_domain}",
                "Correlate the Message-ID and Received chain with the sending service before escalation.",
                "header",
            )
        )

    return findings


def extract_urls(text: str) -> list[str]:
    return [url.rstrip(").,]") for url in URL_RE.findall(text)]


def is_suspicious_url(url: str) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    try:
        ipaddress.ip_address(host)
        ip_literal = True
    except ValueError:
        ip_literal = False
    try:
        uncommon_port = parsed.port not in {None, 80, 443}
    except ValueError:
        uncommon_port = True
    return (
        any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)
        or parsed.username is not None
        or host.startswith("xn--")
        or ip_literal
        or host.count("-") >= 3
        or uncommon_port
    )


def extract_domains(text: str) -> list[str]:
    return sorted({urlparse(url).hostname or "" for url in extract_urls(text)})


def authentication_status(header: str) -> dict[str, str]:
    return {
        control: match.group(1).lower()
        for control in ("spf", "dkim", "dmarc")
        if (match := re.search(rf"\b{control}\s*=\s*([a-z]+)", header, re.IGNORECASE))
    }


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


def _same_domain(first: str, second: str) -> bool:
    first = first.lower().strip(".")
    second = second.lower().strip(".")
    return first == second or second.endswith("." + first) or first.endswith("." + second)


def _risky_attachment(filename: str) -> bool:
    lower = filename.lower()
    dangerous = (".exe", ".scr", ".js", ".vbs", ".iso", ".html", ".hta", ".lnk", ".cmd", ".ps1")
    if lower.endswith(dangerous):
        return True
    parts = lower.split(".")
    return len(parts) >= 3 and any(("." + suffix) in dangerous for suffix in parts[-2:])
