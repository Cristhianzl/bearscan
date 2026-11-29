from collections.abc import Sequence

from bearscan.core.models import Finding

# Why: an informational bridge for auditors, following each control's stated purpose; not a certification.
ISO_27001 = {
    "A.5.17": "Authentication information",
    "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management",
    "A.8.24": "Use of cryptography",
    "A.8.26": "Application security requirements",
    "A.8.28": "Secure coding",
}
SOC_2 = {
    "CC6.1": "Logical access security, including credentials and keys",
    "CC6.7": "Protection of information in transmission",
    "CC7.1": "Detection of vulnerabilities and configuration weaknesses",
    "CC8.1": "Change management of code and configuration",
}
OWASP_TO_ISO = {
    "A01": ("A.8.26",),
    "A02": ("A.8.9",),
    "A03": ("A.8.8",),
    "A04": ("A.8.24",),
    "A05": ("A.8.28",),
    "A06": ("A.8.26",),
    "A07": ("A.5.17",),
    "A08": ("A.8.28",),
}
OWASP_TO_SOC2 = {
    "A01": ("CC6.1",),
    "A02": ("CC7.1",),
    "A03": ("CC7.1",),
    "A04": ("CC6.7",),
    "A05": ("CC8.1",),
    "A06": ("CC8.1",),
    "A07": ("CC6.1",),
    "A08": ("CC8.1",),
}


def related_controls(finding: Finding) -> tuple[tuple[str, ...], tuple[str, ...]]:
    category = finding.owasp.split(":", 1)[0]
    iso = OWASP_TO_ISO.get(category, ("A.8.28",))
    soc2 = OWASP_TO_SOC2.get(category, ("CC7.1",))
    return iso, soc2


def control_counts(findings: Sequence[Finding]) -> tuple[dict[str, int], dict[str, int]]:
    iso: dict[str, int] = dict.fromkeys(ISO_27001, 0)
    soc2: dict[str, int] = dict.fromkeys(SOC_2, 0)
    for finding in findings:
        iso_ids, soc2_ids = related_controls(finding)
        for control in iso_ids:
            iso[control] += 1
        for control in soc2_ids:
            soc2[control] += 1
    return iso, soc2
