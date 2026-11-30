import re
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field

from bearscan.analysis.model import CodeMap, Route, Symbol
from bearscan.checks.builder import SourceFile

MAX_UNIT_CHARS = 40_000
MAX_GUARD_CHARS = 8_000
MAX_FILE_CHARS = 20_000
MAX_AUTH_UNITS = 3
MAX_TRIAGE_ROWS = 300
AUTH_UNIT_PRIORITY = 8
BOOST = 10
AUTH_DEPENDENCY = re.compile(
    r"user|auth|admin|token|session|permission|role|scope|principal|login|guard|require|verify|api_?key|"
    r"current|staff|owner|member",
    re.IGNORECASE,
)
SENSITIVE_PATH = re.compile(
    r"auth|login|logout|password|reset|token|session|payment|billing|checkout|upload|export|import|webhook|"
    r"admin|invite|share|role|permission|delete|transfer|refund|account|user",
    re.IGNORECASE,
)
OBJECT_REFERENCE = re.compile(r"\{[^}]+\}|/:[A-Za-z_]|\[[^\]]+\]")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
Sources = Callable[[str], SourceFile | None]


@dataclass(frozen=True)
class ReviewUnit:
    title: str
    body: str
    files: tuple[str, ...]
    priority: int


@dataclass
class _Draft:
    title: str
    priority: int = 0
    sections: list[str] = field(default_factory=list)
    files: dict[str, None] = field(default_factory=dict)
    symbols: set[tuple[str, str]] = field(default_factory=set)
    size: int = 0


def is_guarded(route: Route) -> bool:
    return any(AUTH_DEPENDENCY.search(dependency) for dependency in route.dependencies)


def route_score(route: Route, boosted: set[tuple[str, int]]) -> int:
    score = 0 if is_guarded(route) else 3
    score += 3 if OBJECT_REFERENCE.search(route.url) else 0
    score += 2 if set(route.methods) - SAFE_METHODS else 0
    score += 2 if SENSITIVE_PATH.search(route.url) else 0
    score -= 1 if any("admin" in dependency.lower() for dependency in route.dependencies) else 0
    return score + (BOOST if (route.file, route.line) in boosted else 0)


def triage_rows(code_map: CodeMap, sources: Sources) -> list[list[list[str]]]:
    rows = [_triage_row(route, sources) for route in code_map.routes]
    return [rows[i : i + MAX_TRIAGE_ROWS] for i in range(0, len(rows), MAX_TRIAGE_ROWS)]


def build_units(code_map: CodeMap, sources: Sources, boosted: set[tuple[str, int]]) -> list[ReviewUnit]:
    units = [
        *_auth_units(code_map.sensitive_files, sources),
        *_route_units(code_map.routes, sources, boosted),
    ]
    return sorted(units, key=lambda unit: -unit.priority)


def render_symbol(symbol: Symbol, sources: Sources, label: str) -> str:
    source = sources(symbol.file)
    if source is None:
        return ""
    return render_lines(source, symbol.start, symbol.end, f"{label} {symbol.name} ({symbol.file})")


def render_lines(source: SourceFile, start: int, end: int, heading: str, limit: int = MAX_FILE_CHARS) -> str:
    numbered = [
        f"{n:>5} | {source.redacted[n - 1]}" for n in range(max(1, start), min(end, len(source.lines)) + 1)
    ]
    text = "\n".join(numbered)
    clipped = text if len(text) <= limit else text[:limit] + "\n      | ... (truncated)"
    return f"### {heading}, lines {start}-{end}\n{clipped}"


def _triage_row(route: Route, sources: Sources) -> list[str]:
    source = sources(route.file)
    line = source.redacted[route.line - 1].strip() if source and route.line <= len(source.lines) else ""
    guards = ", ".join(route.dependencies) or "none"
    return [f"{route.file}:{route.line}", route.label, guards, line[:160]]


def _route_units(
    routes: Sequence[Route], sources: Sources, boosted: set[tuple[str, int]]
) -> list[ReviewUnit]:
    by_file: dict[str, list[Route]] = {}
    for route in routes:
        by_file.setdefault(route.file, []).append(route)
    units: list[ReviewUnit] = []
    for file, file_routes in by_file.items():
        ranked = sorted(file_routes, key=lambda r: -route_score(r, boosted))
        units.extend(_pack(file, ranked, sources, boosted))
    return units


def _pack(
    file: str, routes: Sequence[Route], sources: Sources, boosted: set[tuple[str, int]]
) -> list[ReviewUnit]:
    units: list[ReviewUnit] = []
    draft = _Draft(f"{file} routes")
    for route in routes:
        sections = list(_route_sections(route, draft, sources))
        size = sum(len(section) for section in sections)
        if draft.sections and draft.size + size > MAX_UNIT_CHARS:
            units.append(_finish(draft))
            draft = _Draft(f"{file} routes (continued)")
            sections = list(_route_sections(route, draft, sources))
            size = sum(len(section) for section in sections)
        draft.sections.extend(sections)
        draft.size += size
        draft.priority = max(draft.priority, route_score(route, boosted))
        draft.files.update(dict.fromkeys(s.file for s in (route.handler, *route.helpers, *route.guards)))
    if draft.sections:
        units.append(_finish(draft))
    return units


def _route_sections(route: Route, draft: _Draft, sources: Sources) -> Iterable[str]:
    guards = ", ".join(route.dependencies) or "none detected"
    yield f"## Route {route.label} (handler at {route.file}:{route.line}; dependencies: {guards})"
    for label, symbols in (("Handler", (route.handler,)), ("Called", route.helpers), ("Guard", route.guards)):
        for symbol in symbols:
            if symbol.key in draft.symbols:
                continue
            draft.symbols.add(symbol.key)
            rendered = render_symbol(symbol, sources, label)
            if rendered and (label != "Guard" or len(rendered) <= MAX_GUARD_CHARS):
                yield rendered


def _auth_units(files: Sequence[str], sources: Sources) -> list[ReviewUnit]:
    ranked = sorted(
        files, key=lambda f: (not f.endswith(".py"), not re.search(r"api|server|backend|core", f))
    )
    units: list[ReviewUnit] = []
    draft = _Draft("authentication and session modules", priority=AUTH_UNIT_PRIORITY)
    for file in ranked:
        source = sources(file)
        if source is None or not source.lines:
            continue
        section = render_lines(source, 1, len(source.lines), f"File {file}")
        if draft.sections and draft.size + len(section) > MAX_UNIT_CHARS:
            units.append(_finish(draft))
            if len(units) >= MAX_AUTH_UNITS:
                return units
            draft = _Draft("authentication and session modules (continued)", priority=AUTH_UNIT_PRIORITY)
        draft.sections.append(section)
        draft.size += len(section)
        draft.files[file] = None
    if draft.sections and len(units) < MAX_AUTH_UNITS:
        units.append(_finish(draft))
    return units


def _finish(draft: _Draft) -> ReviewUnit:
    return ReviewUnit(draft.title, "\n\n".join(draft.sections), tuple(draft.files), draft.priority)
