from pathlib import Path

from support import AWS_KEY, PEM_HEADER, make_jwt, write_tree

from bearscan.checks.engine import scan_path, scan_text
from bearscan.checks.refine import refine_findings
from bearscan.checks.rules import load_rules
from bearscan.core.models import Finding
from bearscan.core.severity import Severity

RULES = load_rules()


def findings_for(text: str, path: str) -> list[Finding]:
    return list(scan_text(text, path, RULES))


def test_should_report_aws_key_with_masked_evidence_when_present_in_source() -> None:
    findings = findings_for(f'const key = "{AWS_KEY}";\n', "src/config.ts")

    assert [f.rule_id for f in findings] == ["secrets.aws-access-key-id"]
    assert findings[0].severity is Severity.CRITICAL
    assert AWS_KEY not in findings[0].evidence.snippet
    assert "AKIA...[redacted:20]" in findings[0].evidence.snippet


def test_should_mask_secret_in_context_when_reporting_a_neighbouring_finding() -> None:
    text = f'const k = "{AWS_KEY}";\nel.innerHTML = userInput;\n'

    sink = next(f for f in findings_for(text, "src/a.ts") if f.rule_id == "js.raw-html-sink")

    assert all(AWS_KEY not in line for line in sink.evidence.context)


def test_should_report_dangerously_set_inner_html_when_value_is_not_sanitized() -> None:
    findings = findings_for("<div dangerouslySetInnerHTML={{ __html: html }} />\n", "src/Post.tsx")

    assert [f.rule_id for f in findings] == ["js.dangerously-set-inner-html"]


def test_should_skip_dangerously_set_inner_html_when_value_is_sanitized() -> None:
    text = "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />\n"

    assert findings_for(text, "src/Post.tsx") == []


def test_should_flag_service_role_jwt_as_critical_when_hardcoded() -> None:
    findings = findings_for(f'createClient(url, "{make_jwt("service_role")}")\n', "src/admin.ts")

    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert "service_role" in findings[0].title


def test_should_ignore_anon_jwt_and_its_generic_match_when_key_is_public_by_design() -> None:
    assert findings_for(f'const apiKey = "{make_jwt("anon")}";\n', "src/client.ts") == []


def test_should_skip_generic_secret_when_value_has_low_entropy() -> None:
    assert findings_for('password = "aaaaaaaaaaaa"\n', "settings.py") == []


def test_should_report_generic_secret_when_value_has_high_entropy() -> None:
    findings = findings_for('API_KEY = "q8Zr2LxV9mTn4KpW7sYb"\n', "settings.py")

    assert [f.rule_id for f in findings] == ["secrets.generic-assignment"]


def test_should_report_dotenv_secret_when_value_is_unquoted() -> None:
    findings = findings_for("PANDASCORE_API_KEY=q8Zr2LxV9mTn4KpW7sYbQ3\n", "docs/notes.md")

    assert [f.rule_id for f in findings] == ["secrets.dotenv-assignment"]
    assert "q8Zr2LxV9mTn4KpW7sYbQ3" not in findings[0].evidence.snippet


def test_should_skip_dotenv_form_when_value_is_a_variable_reference() -> None:
    assert findings_for("API_KEY=${API_KEY}\nSECRET_TOKEN=$(vault read token)\n", ".env.example") == []


def test_should_prefer_specific_rule_when_dotenv_line_holds_a_known_key() -> None:
    findings = findings_for(f"AWS_ACCESS_KEY={AWS_KEY}\n", ".env")

    assert [f.rule_id for f in findings] == ["secrets.aws-access-key-id"]


def test_should_apply_python_rules_only_when_file_is_python() -> None:
    line = "subprocess.run(cmd, shell=True)\n"

    assert [f.rule_id for f in findings_for(line, "app/run.py")] == ["py.subprocess-shell"]
    assert findings_for(line, "app/run.js") == []


def test_should_keep_fingerprint_when_finding_moves_to_another_line() -> None:
    before = findings_for("eval(x)\n", "a.js")
    after = findings_for("\n\n// moved\neval(x)\n", "a.js")

    assert before[0].id == after[0].id
    assert after[0].location.line == 4


def test_should_redact_context_when_private_key_block_is_found() -> None:
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"
    text = f"{PEM_HEADER}\n{body}\n-----END PRIVATE KEY-----\n"

    finding = findings_for(text, "deploy/key.pem")[0]

    assert finding.rule_id == "secrets.private-key"
    assert all(body not in line for line in finding.evidence.context)


def test_should_skip_ignored_dirs_and_binary_files_when_walking_a_tree(tmp_path: Path) -> None:
    write_tree(tmp_path, {"src/app.js": "eval(x)\n", "node_modules/lib/index.js": "eval(y)\n"})
    (tmp_path / "data.bin").write_bytes(b"\x00\x01eval(z)")

    result = scan_path(tmp_path, RULES)

    assert [f.location.path for f in result.findings] == ["src/app.js"]
    assert result.files_scanned == 1
    assert result.files_skipped == 1


def test_should_sort_findings_by_severity_when_scanning_a_tree(tmp_path: Path) -> None:
    write_tree(tmp_path, {"a.py": "hashlib.md5(data)\n", "b.py": f'KEY = "{AWS_KEY}"\n'})

    result = scan_path(tmp_path, RULES)

    assert [f.severity for f in result.findings] == [Severity.CRITICAL, Severity.LOW]


def test_should_keep_only_the_targeted_finding_when_two_rules_flag_one_weakness(tmp_path: Path) -> None:
    write_tree(tmp_path, {"agent.py": "exec(completion.choices[0].message.content)\n"})

    refined = refine_findings(scan_path(tmp_path, RULES).findings)

    assert [f.rule_id for f in refined] == ["llm.output-to-code-execution"]
    assert refined[0].related_rules == ("py.dynamic-code",)


def test_should_skip_code_rule_when_match_is_inside_a_python_docstring() -> None:
    text = 'def score():\n    """Rank names.\n\n    `line` serves the offline eval (leave it out).\n    """\n'

    assert findings_for(text, "app/name_match.py") == []


def test_should_skip_sql_rule_when_example_is_inside_a_python_docstring() -> None:
    text = (
        "def safe_identifier(name):\n"
        '    """Validate an identifier.\n\n'
        "    Usage:\n"
        '        await db.execute(text(f"SELECT COUNT(*) FROM {table}"))\n'
        '    """\n'
        "    return name\n"
    )

    assert findings_for(text, "app/utils/sql.py") == []


def test_should_skip_code_rule_when_match_is_inside_a_python_string_literal() -> None:
    text = 'RULES = {\n    "message": "subprocess shell=True is forbidden. Use a list of args.",\n}\n'

    assert findings_for(text, "hooks/check.py") == []


def test_should_report_code_rule_when_code_follows_a_docstring() -> None:
    text = 'def run(cmd):\n    """Run a command."""\n    subprocess.run(cmd, shell=True)\n'

    assert [f.rule_id for f in findings_for(text, "app/run.py")] == ["py.subprocess-shell"]


def test_should_keep_reporting_when_python_source_cannot_be_tokenized() -> None:
    text = 'NOTE = """never closed\nsubprocess.run(cmd, shell=True)\n'

    assert [f.rule_id for f in findings_for(text, "app/broken.py")] == ["py.subprocess-shell"]


def test_should_skip_code_rule_when_match_is_inside_a_javascript_comment() -> None:
    text = (
        "/** Highlights matches with React text\n"
        " *  nodes, never dangerouslySetInnerHTML (no XSS risk). */\n"
        "export function HighlightText() {}\n"
        "// eval(userCode) is not allowed here\n"
    )

    assert findings_for(text, "src/HighlightText.tsx") == []


def test_should_report_code_rule_when_a_url_string_precedes_it_on_the_line() -> None:
    text = 'const home = "https://example.com"; el.innerHTML = userInput;\n'

    assert [f.rule_id for f in findings_for(text, "src/page.ts")] == ["js.raw-html-sink"]


def test_should_report_code_rule_after_a_template_literal_holding_slashes() -> None:
    text = 'const s = `${ok ? `a` : "b"} // text`; el.innerHTML = value;\n'

    assert [f.rule_id for f in findings_for(text, "src/view.ts")] == ["js.raw-html-sink"]


def test_should_report_secret_when_it_sits_inside_a_comment() -> None:
    findings = findings_for(f"# old key: {AWS_KEY}\n", "app/settings.py")

    assert [f.rule_id for f in findings] == ["secrets.aws-access-key-id"]


def test_should_report_private_key_when_it_sits_inside_a_python_string() -> None:
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7" * 2
    text = f'KEY = "{PEM_HEADER}\\n{body}\\n-----END PRIVATE KEY-----"\n'

    assert [f.rule_id for f in findings_for(text, "app/settings.py")] == ["secrets.private-key"]


def test_should_skip_private_key_when_block_is_a_one_line_placeholder() -> None:
    fixture = f'    "{PEM_HEADER}\\\\nabc\\\\n-----END PRIVATE KEY-----",\n'
    docs = f'APP_STORE_PRIVATE_KEY="{PEM_HEADER}\\nMIGT...\\n-----END PRIVATE KEY-----"\n'

    assert findings_for(fixture, "tests/test_metrics.py") == []
    assert findings_for(docs, "docs/ops/METRICS.md") == []


def test_should_skip_generic_secret_when_value_is_a_shell_variable() -> None:
    text = '    -Pandroid.injected.signing.store.password="$KEYSTORE_PASSWORD"\n'

    assert findings_for(text, "scripts/verify-android.sh") == []
