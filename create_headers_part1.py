import os

# Create headers.py for the Email Analyzer
filepath = "analyzer/headers.py"

# We'll write the file in parts to avoid the 6000 char limit
# Part 1: imports and parse_auth_results

part1 = '''\"\"\"\"
Email Headers Forensics Module
\"\"\"\"
from email.message import EmailMessage
import re


def parse_auth_results(msg):
    """Parse Authentication-Results header for SPF, DKIM, DMARC results."""
    findings = []
    auth_results = msg.get("Authentication-Results", "")

    if not auth_results:
        return findings

    # Parse SPF
    spf_match = re.search(r"spf=(\\w+)(?:[^d]*d=([^;\\s]+))?", auth_results, re.IGNORECASE)
    if spf_match:
        spf_result = spf_match.group(1).lower()
        spf_domain = spf_match.group(2) if spf_match.group(2) else None
        severity = "high" if spf_result == "fail" else "medium" if spf_result == "pass" else "low"
        points = 10 if spf_result == "fail" else (5 if spf_result == "pass" else 0)
        findings.append(
            {
                "rule_id": "auth_spf",
                "severity": severity,
                "points": points,
                "evidence": f"SPF: {spf_result.upper()}",
                "explanation": f"SPF check result is {spf_result}. "
                "If pass, check that the sender domain aligns with the From header.",
            }
        )

        if spf_domain:
            findings.append(
                {
                    "rule_id": "auth_spf_alignment",
                    "severity": "medium",
                    "points": 5,
                    "evidence": f"SPF domain: {spf_domain}",
                    "explanation": f"SPF authentication uses domain {spf_domain}. "
                    "Alignment with the visible From domain is critical.",
                }
            )

    # Parse DKIM
    dkim_match = re.search(r"dkim=(\\w+)", auth_results, re.IGNORECASE)
    if dkim_match:
        dkim_result = dkim_match.group(1).lower()
        severity = "high" if dkim_result == "fail" else "medium" if dkim_result == "pass" else "low"
        points = 10 if dkim_result == "fail" else (5 if dkim_result == "pass" else 0)
        findings.append(
            {
                "rule_id": "auth_dkim",
                "severity": severity,
                "points": points,
                "evidence": f"DKIM: {dkim_result.upper()}",
                "explanation": f"DKIM signature result is {dkim_result}. "
                "A fail means the message could be spoofed.",
            }
        )

        dkim_domain_match = re.search(r"d=([^;\\s]+)", auth_results, re.IGNORECASE)
        if dkim_domain_match:
            dkim_domain = dkim_domain_match.group(1).lower()
            findings.append(
                {
                    "rule_id": "auth_dkim_alignment",
                    "severity": "medium",
                    "points": 5,
                    "evidence": f"DKIM d= domain: {dkim_domain}",
                    "explanation": f"DKIM signature d= domain is {dkim_domain}. "
                    "This must align with the From header domain for proper authentication.",
                }
            )

    # Parse DMARC
    dmarc_match = re.search(r"dmarc=(\\w+)", auth_results, re.IGNORECASE)
    if dmarc_match:
        dmarc_result = dmarc_match.group(1).lower()
        severity = "high" if dmarc_result == "fail" else "medium" if dmarc_result == "pass" else "low"
        points = 10 if dmarc_result == "fail" else (5 if dmarc_result == "pass" else 0)
        findings.append(
            {
                "rule_id": "auth_dmarc",
                "severity": severity,
                "points": points,
                "evidence": f"DMARC: {dmarc_result.upper()}",
                "explanation": f"DMARC result is {dmarc_result}. "
                "Fail means the message failed DMARC alignment checks.",
            }
        )

        dmarc_policy = re.search(r"p=([^;\\s]+)", auth_results, re.IGNORECASE)
        if dmarc_policy:
            findings.append(
                {
                    "rule_id": "auth_dmarc_policy",
                    "severity": "medium",
                    "points": 3,
                    "evidence": f"DMARC policy: {dmarc_policy.group(1)}",
                    "explanation": f"DMARC policy is {dmarc_policy.group(1)}. "
                    "Quarantine or reject policies are stronger.",
                }
            )

    return findings
'''

with open(filepath, "w", encoding="utf-8") as f:
    f.write(part1)

print("Part 1 written")