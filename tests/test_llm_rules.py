import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from bearscan.adapters.gitleaks import parse_gitleaks_report
from bearscan.adapters.semgrep import parse_semgrep_report
from bearscan.adapters.web import UrlIssue, build_url_finding
from bearscan.checks.engine import scan_text
from bearscan.checks.rules import RuleSpec, load_rules
from bearscan.core.severity import Severity

RULES = load_rules()


def rule_ids(text: str, path: str) -> list[str]:
    return [finding.rule_id for finding in scan_text(text, path, RULES) if finding.rule_id.startswith("llm.")]


@pytest.mark.parametrize(
    ("rule", "path", "line"),
    [
        ("llm.output-to-code-execution", "agent.py", "exec(completion.choices[0].message.content)"),
        ("llm.output-to-code-execution", "run.ts", "const result = eval(aiResponse.code);"),
        ("llm.output-to-html", "Chat.tsx", "<div dangerouslySetInnerHTML={{ __html: message.content }} />"),
        ("llm.agent-shell-tool", "agent.py", "tools = [ShellTool(), search]"),
        ("llm.agent-shell-tool", "agent.py", 'tools = load_tools(["serpapi", "terminal"], llm=llm)'),
        (
            "llm.dangerous-code-flag",
            "chain.py",
            "chain = PALChain.from_math_prompt(llm, allow_dangerous_code=True)",
        ),
        (
            "llm.dangerous-deserialization-flag",
            "rag.py",
            'FAISS.load_local("idx", emb, allow_dangerous_deserialization=True)',
        ),
        ("llm.trust-remote-code", "model.py", "AutoModel.from_pretrained(name, trust_remote_code=True)"),
        ("llm.unsafe-model-load", "model.py", 'state = torch.load("model.pt")'),
        (
            "llm.browser-exposed-key",
            "client.ts",
            "const openai = new OpenAI({ apiKey, dangerouslyAllowBrowser: true });",
        ),
        ("llm.public-env-llm-key", ".env.local", "NEXT_PUBLIC_OPENAI_API_KEY=placeholder"),
        (
            "llm.user-input-in-system-prompt",
            "bot.py",
            'messages=[{"role": "system", "content": f"Help {request.user}"}]',
        ),
    ],
)
def test_should_flag_llm_weakness_when_pattern_is_present(rule: str, path: str, line: str) -> None:
    assert rule in rule_ids(line + "\n", path)


@pytest.mark.parametrize(
    ("path", "line"),
    [
        ("agent.py", "data = json.loads(completion.choices[0].message.content)"),
        ("Chat.tsx", "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(message.content) }} />"),
        ("model.py", 'state = torch.load("model.pt", weights_only=True)'),
        ("model.py", "AutoModel.from_pretrained(name, trust_remote_code=False)"),
        ("bot.py", '{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": request.text}'),
        (".env", "OPENAI_API_KEY_NAME=primary"),
    ],
)
def test_should_not_flag_llm_rules_when_code_is_safe(path: str, line: str) -> None:
    assert rule_ids(line + "\n", path) == []


def test_should_carry_every_mapped_standard_when_rule_matches() -> None:
    [finding] = [
        f for f in scan_text("AutoModel.from_pretrained(n, trust_remote_code=True)\n", "m.py", RULES)
    ]

    assert finding.owasp == "A08:2025"
    assert finding.standards == ("LLM03:2025", "LLM04:2026", "ASI04:2026")


def test_should_reject_rule_when_a_standard_id_is_unknown() -> None:
    with pytest.raises(ValidationError):
        RuleSpec(
            id="py.example",
            title="Example",
            category="x",
            severity=Severity.LOW,
            cwe="CWE-1",
            owasp="A01:2025",
            pattern="x",
            remediation="y",
            standards=("LLM11:2025",),
        )


def test_should_derive_api_standard_from_cwe_when_semgrep_reports_ssrf(tmp_path: Path) -> None:
    result = {
        "check_id": "python.requests.security.ssrf",
        "path": "app.py",
        "start": {"line": 3},
        "extra": {"metadata": {"category": "security", "cwe": ["CWE-918: Server-Side Request Forgery"]}},
    }

    [finding] = parse_semgrep_report(json.dumps({"results": [result]}), tmp_path, None).findings

    assert finding.standards == ("API7:2023",)


def test_should_label_tool_secrets_and_url_findings_with_api_standards() -> None:
    leak = [{"RuleID": "generic-api-key", "File": "a.env", "StartLine": 1, "Secret": "q8Zr2LxV9mTn4KpW7sYb"}]
    issue = UrlIssue("testssl.sh", "HSTS", "HSTS: not offered", Severity.LOW, "not offered", "Send HSTS.")

    [secret] = parse_gitleaks_report(json.dumps(leak))
    url_finding = build_url_finding("https://staging.example.com/", issue)

    assert secret.standards == ("API2:2023",)
    assert url_finding.standards == ("API8:2023",)
