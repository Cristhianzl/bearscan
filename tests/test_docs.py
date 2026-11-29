import json
from pathlib import Path

from bearscan.checks.rules import load_rules
from bearscan.core.run import ScanRun

DOCS = Path(__file__).resolve().parent.parent / "docs"


def test_should_list_every_builtin_rule_when_reading_rules_doc() -> None:
    text = (DOCS / "rules.md").read_text(encoding="utf-8")

    missing = [rule.spec.id for rule in load_rules() if f"| `{rule.spec.id}` |" not in text]

    assert missing == []


def test_should_match_run_model_when_reading_published_schema() -> None:
    published = json.loads((DOCS / "schema" / "scan-run.schema.json").read_text(encoding="utf-8"))

    assert published == ScanRun.model_json_schema()
