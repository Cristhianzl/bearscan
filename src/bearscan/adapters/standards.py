# Why: tools only give a CWE, so extra OWASP labels come from CWEs whose meaning is unambiguous.
CWE_STANDARDS: dict[str, tuple[str, ...]] = {
    "CWE-287": ("API2:2023",),
    "CWE-347": ("API2:2023",),
    "CWE-798": ("API2:2023",),
    "CWE-639": ("API1:2023",),
    "CWE-400": ("API4:2023",),
    "CWE-770": ("API4:2023",),
    "CWE-1333": ("API4:2023",),
    "CWE-918": ("API7:2023",),
    "CWE-319": ("API8:2023",),
    "CWE-942": ("API8:2023",),
    "CWE-295": ("API10:2023",),
    "CWE-1427": ("LLM01:2025", "LLM01:2026", "ASI01:2026"),
}
CREDENTIAL_STANDARDS = ("API2:2023",)
WEB_CONFIGURATION_STANDARDS = ("API8:2023",)


def standards_for_cwe(cwe: str) -> tuple[str, ...]:
    return CWE_STANDARDS.get(cwe, ())
