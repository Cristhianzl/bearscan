import re
from collections.abc import Sequence
from pathlib import PurePosixPath

from bearscan.analysis.model import Route, Symbol

JS_SUFFIXES = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
SERVER_CALL = re.compile(
    r"""\b(?P<router>app|api|server|router|[A-Za-z_$][\w$]*Router)\.(?P<method>get|post|put|patch|delete|all)\(\s*"""
    r"""(?P<quote>['"`])(?P<path>[^'"`]+)(?P=quote)"""
)
# Why: client code calls APIs with the same shape (api.get("/x")), so only files that load a server
# framework are read as route definitions.
SERVER_FRAMEWORK = re.compile(
    r"""(?:require\(\s*|from\s+)['"](?:express|koa|@koa/router|koa-router|fastify|hono|hono/[\w-]+|"""
    r"""restify|polka|@hapi/hapi)['"]|\bexpress\(\)|\bexpress\.Router\(\)|\bnew\s+Hono\("""
)
NEXT_APP_ROUTE = re.compile(r"(?:^|/)app/(?P<path>(?:.+/)?)route\.(?:ts|js|tsx|jsx)$")
NEXT_PAGES_API = re.compile(r"(?:^|/)pages/api/(?P<path>.+)\.(?:ts|js|tsx|jsx)$")
SUPABASE_FUNCTION = re.compile(r"(?:^|/)supabase/functions/(?P<name>[^/]+)/index\.(?:ts|js)$")
NEXT_HANDLER = re.compile(
    r"export\s+(?:async\s+)?(?:function\s+|const\s+)(?P<method>GET|POST|PUT|PATCH|DELETE)\b"
)
EDGE_SERVE = re.compile(r"\b(?:Deno\.serve|serve)\s*\(")
AUTH_HINT = re.compile(
    r"\b(require\w*Auth\w*|isAuthenticated|authenticate\w*|authorize\w*|verify\w*Token|getUser|getSession|"
    r"getServerSession|currentUser|checkPermission\w*|requireRole\w*|passport\.authenticate|jwt\.verify|"
    r"auth\.getUser|withAuth)\b"
)
MAX_HANDLER_LINES = 150
FRAMEWORK = "javascript"


def javascript_routes(relative: str, text: str) -> list[Route]:
    lines = text.splitlines()
    next_app = NEXT_APP_ROUTE.search(relative)
    if next_app:
        return _next_app_routes(relative, lines, "/" + _segments(next_app.group("path")))
    pages = NEXT_PAGES_API.search(relative)
    if pages:
        url = "/api/" + _segments(pages.group("path").removesuffix("/index").removesuffix("index"))
        return [_route(relative, lines, 0, ("ANY",), url.rstrip("/") or "/api", "handler")]
    edge = SUPABASE_FUNCTION.search(relative)
    if edge:
        index = next((i for i, line in enumerate(lines) if EDGE_SERVE.search(line)), None)
        url = f"/functions/v1/{edge.group('name')}"
        return [] if index is None else [_route(relative, lines, index, ("ANY",), url, "serve")]
    return _server_routes(relative, lines) if SERVER_FRAMEWORK.search(text) else []


def _server_routes(relative: str, lines: Sequence[str]) -> list[Route]:
    routes: list[Route] = []
    for index, line in enumerate(lines):
        match = SERVER_CALL.search(line)
        if match:
            method = match.group("method").upper().replace("ALL", "ANY")
            name = f"{match.group('router')}.{match.group('method')}"
            routes.append(_route(relative, lines, index, (method,), match.group("path"), name))
    return routes


def _next_app_routes(relative: str, lines: Sequence[str], url: str) -> list[Route]:
    routes: list[Route] = []
    for index, line in enumerate(lines):
        match = NEXT_HANDLER.search(line)
        if match:
            routes.append(
                _route(relative, lines, index, (match.group("method"),), url.rstrip("/") or "/", "route")
            )
    return routes


def _route(
    relative: str, lines: Sequence[str], index: int, methods: tuple[str, ...], url: str, name: str
) -> Route:
    end = block_end(lines, index)
    body = "\n".join(lines[index : end + 1])
    guards = tuple(dict.fromkeys(match.group(1) for match in AUTH_HINT.finditer(body)))
    handler = Symbol(relative, f"{name}:{index + 1}", index + 1, end + 1)
    return Route(relative, index + 1, methods, url, FRAMEWORK, handler, dependencies=guards)


def block_end(lines: Sequence[str], start: int) -> int:
    depth, opened = 0, False
    for index in range(start, min(len(lines), start + MAX_HANDLER_LINES)):
        for char in _code_only(lines[index]):
            if char in "({[":
                depth, opened = depth + 1, True
            elif char in ")}]":
                depth -= 1
        if opened and depth <= 0:
            return index
    return min(len(lines), start + MAX_HANDLER_LINES) - 1


def _code_only(line: str) -> str:
    # Why: brackets inside strings or line comments must not end a handler early.
    stripped = re.sub(r"""(['"`])(?:\\.|(?!\1).)*\1""", "", line)
    return stripped.split("//", 1)[0]


def _segments(path: str) -> str:
    parts = [part for part in PurePosixPath(path).parts if not (part.startswith("(") and part.endswith(")"))]
    return "/".join(parts)
