from __future__ import annotations

import argparse
from pathlib import Path

from .core import analyze, parse_email, risk_score, write_report


ROOT = Path(__file__).resolve().parents[2]


def main() -> int:
    parser = argparse.ArgumentParser(description="Analyze .eml files for phishing indicators.")
    parser.add_argument("--email", default=str(ROOT / "sample_data" / "sample_phish.eml"))
    parser.add_argument("--out", default="phishing_report.md")
    args = parser.parse_args()

    findings = analyze(parse_email(args.email))
    write_report(findings, args.out)
    print(f"Findings: {len(findings)}")
    print(f"Risk score: {risk_score(findings)}/100")
    print(f"Report: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
