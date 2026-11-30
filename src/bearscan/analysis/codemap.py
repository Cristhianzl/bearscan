import re
from collections.abc import Sequence
from pathlib import Path, PurePosixPath

from bearscan.analysis.jsroutes import JS_SUFFIXES, javascript_routes
from bearscan.analysis.model import CodeMap, Route
from bearscan.analysis.pyindex import PythonIndex
from bearscan.analysis.pyparse import PythonModule, parse_module
from bearscan.checks.files import read_source_text
from bearscan.core.roles import classify_path

SENSITIVE_NAME = re.compile(
    r"(?:^|[_\-.])(auth\w*|security|sessions?|jwt|tokens?|csrf|passwords?|permissions?|oauth|login|cookies?|"
    r"crypto|deps|middleware|guards?|policy|policies|acl|rbac)(?:[_\-.]|$)",
    re.IGNORECASE,
)


def build_code_map(root: Path, files: Sequence[Path]) -> CodeMap:
    modules: list[PythonModule] = []
    routes: list[Route] = []
    sensitive: list[str] = []
    parsed = 0
    for path in files:
        relative = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        if classify_path(relative) != "code" or (suffix != ".py" and suffix not in JS_SUFFIXES):
            continue
        # Why: hidden folders (.claude, .github, .vscode) hold tooling, not the application under review.
        if any(part.startswith(".") for part in PurePosixPath(relative).parts[:-1]):
            continue
        text = _read(path)
        if text is None:
            continue
        parsed += 1
        if SENSITIVE_NAME.search(path.stem):
            sensitive.append(relative)
        if suffix == ".py":
            module = parse_module(text, relative)
            if module is not None:
                modules.append(module)
        else:
            routes.extend(javascript_routes(relative, text))
    routes.extend(PythonIndex(modules).routes())
    return CodeMap(tuple(routes), tuple(sensitive), parsed)


def _read(path: Path) -> str | None:
    try:
        return read_source_text(path)
    except OSError:
        return None
