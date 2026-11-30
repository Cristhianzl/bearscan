import ast
from dataclasses import dataclass, field
from pathlib import PurePosixPath

ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "api_route", "route"})
MULTI_METHOD_DECORATORS = frozenset({"api_route", "route"})
ROUTER_FACTORIES = frozenset({"APIRouter", "FastAPI", "Blueprint", "Flask"})
INCLUDE_CALLS = frozenset({"include_router", "register_blueprint"})
DEPENDENCY_CALLS = frozenset({"Depends", "Security"})
FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class ImportTarget:
    module: str
    name: str | None


@dataclass(frozen=True)
class RouterInfo:
    prefix: str
    dependencies: tuple[str, ...]


@dataclass(frozen=True)
class Include:
    router: str
    target: ImportTarget
    target_router: str
    prefix: str
    dependencies: tuple[str, ...]


@dataclass(frozen=True)
class RawRoute:
    line: int
    methods: tuple[str, ...]
    path: str
    router: str
    handler: str
    dependencies: tuple[str, ...]


@dataclass
class PythonModule:
    relative: str
    dotted: str
    imports: dict[str, ImportTarget] = field(default_factory=dict)
    functions: dict[str, FunctionNode] = field(default_factory=dict)
    routers: dict[str, RouterInfo] = field(default_factory=dict)
    includes: list[Include] = field(default_factory=list)
    routes: list[RawRoute] = field(default_factory=list)
    dependency_lists: dict[str, tuple[str, ...]] = field(default_factory=dict)


def dotted_name(relative: str) -> str:
    parts = list(PurePosixPath(relative).with_suffix("").parts)
    return ".".join(parts[:-1] if parts[-1] == "__init__" else parts)


def parse_module(text: str, relative: str) -> PythonModule | None:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    module = PythonModule(relative, dotted_name(relative))
    package = module.dotted if relative.endswith("__init__.py") else module.dotted.rpartition(".")[0]
    # Why: guards are often shared as a module-level list (dependencies=_admin_only), defined before use.
    for statement in tree.body:
        if isinstance(statement, ast.Assign) and isinstance(statement.value, ast.List | ast.Tuple):
            names = tuple(dependency_names(statement.value))
            module.dependency_lists.update(
                {t.id: names for t in statement.targets if isinstance(t, ast.Name)}
            )
    for statement in tree.body:
        _collect(module, statement, package)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            _collect_include(module, node)
    return module


def _collect(module: PythonModule, node: ast.stmt, package: str) -> None:
    if isinstance(node, ast.Import | ast.ImportFrom):
        module.imports.update(_imports(node, package))
    elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        module.functions[node.name] = node
        module.routes.extend(_routes(node, module.dependency_lists))
    elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
        router = _router_info(node.value, module.dependency_lists)
        if router is not None:
            module.routers.update({t.id: router for t in node.targets if isinstance(t, ast.Name)})


def _imports(node: ast.Import | ast.ImportFrom, package: str) -> dict[str, ImportTarget]:
    if isinstance(node, ast.Import):
        imported: dict[str, ImportTarget] = {}
        for alias in node.names:
            top = alias.name.split(".")[0]
            imported[alias.asname or top] = ImportTarget(alias.name if alias.asname else top, None)
        return imported
    base = node.module or ""
    if node.level:
        anchor = package.split(".")[: max(0, len(package.split(".")) - (node.level - 1))]
        base = ".".join([*anchor, *([base] if base else [])])
    return {(a.asname or a.name): ImportTarget(base, a.name) for a in node.names if a.name != "*"}


def _router_info(call: ast.Call, lists: dict[str, tuple[str, ...]]) -> RouterInfo | None:
    if _callee(call) not in ROUTER_FACTORIES:
        return None
    prefix = _keyword_text(call, "prefix") or _keyword_text(call, "url_prefix")
    return RouterInfo(prefix, _dependency_list(call, lists))


def _collect_include(module: PythonModule, call: ast.Call) -> None:
    func = call.func
    if not isinstance(func, ast.Attribute) or func.attr not in INCLUDE_CALLS or not call.args:
        return
    if not isinstance(func.value, ast.Name):
        return
    target = _included_router(module, call.args[0])
    if target is None:
        return
    prefix = _keyword_text(call, "prefix") or _keyword_text(call, "url_prefix")
    dependencies = _dependency_list(call, module.dependency_lists)
    module.includes.append(Include(func.value.id, target[0], target[1], prefix, dependencies))


def _included_router(module: PythonModule, node: ast.expr) -> tuple[ImportTarget, str] | None:
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
        imported = module.imports.get(node.value.id)
        return (imported, node.attr) if imported is not None else None
    if isinstance(node, ast.Name):
        imported = module.imports.get(node.id)
        if imported is not None and imported.name is not None:
            return ImportTarget(imported.module, None), imported.name
        return ImportTarget(module.dotted, None), node.id
    return None


def _routes(node: FunctionNode, lists: dict[str, tuple[str, ...]]) -> list[RawRoute]:
    routes: list[RawRoute] = []
    parameter_dependencies = tuple(dependency_names(node.args))
    for decorator in node.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        method = decorator.func.attr
        if method not in ROUTE_METHODS or not isinstance(decorator.func.value, ast.Name):
            continue
        path = _first_text(decorator) or _keyword_text(decorator, "path") or _keyword_text(decorator, "rule")
        methods = _methods(decorator) if method in MULTI_METHOD_DECORATORS else (method.upper(),)
        dependencies = _dependency_list(decorator, lists) + parameter_dependencies
        router = decorator.func.value.id
        routes.append(RawRoute(decorator.lineno, methods, path, router, node.name, dependencies))
    return routes


def dependency_names(node: ast.AST) -> list[str]:
    names: list[str] = []
    for child in ast.walk(node):
        if isinstance(child, ast.Call) and _callee(child) in DEPENDENCY_CALLS and child.args:
            argument = child.args[0]
            # Why: factories such as Depends(require_level("admin")) name the guard by the factory.
            name = _reference(argument.func if isinstance(argument, ast.Call) else argument)
            if name:
                names.append(name)
    return names


def called_names(node: ast.AST) -> list[tuple[str | None, str]]:
    calls: list[tuple[str | None, str]] = []
    for child in ast.walk(node):
        if not isinstance(child, ast.Call):
            continue
        if isinstance(child.func, ast.Name):
            calls.append((None, child.func.id))
        elif isinstance(child.func, ast.Attribute) and isinstance(child.func.value, ast.Name):
            calls.append((child.func.value.id, child.func.attr))
    return calls


def function_span(node: FunctionNode) -> tuple[int, int]:
    first = min([node.lineno, *(d.lineno for d in node.decorator_list)])
    return first, node.end_lineno or node.lineno


def _dependency_list(call: ast.Call, lists: dict[str, tuple[str, ...]]) -> tuple[str, ...]:
    for keyword in call.keywords:
        if keyword.arg != "dependencies":
            continue
        if isinstance(keyword.value, ast.Name):
            return lists.get(keyword.value.id, ())
        if isinstance(keyword.value, ast.BinOp):
            return tuple(_concatenated(keyword.value, lists))
        return tuple(dependency_names(keyword.value))
    return ()


def _concatenated(node: ast.expr, lists: dict[str, tuple[str, ...]]) -> list[str]:
    if isinstance(node, ast.BinOp):
        return [*_concatenated(node.left, lists), *_concatenated(node.right, lists)]
    if isinstance(node, ast.Name):
        return list(lists.get(node.id, ()))
    return dependency_names(node)


def _methods(call: ast.Call) -> tuple[str, ...]:
    for keyword in call.keywords:
        if keyword.arg == "methods" and isinstance(keyword.value, ast.List | ast.Tuple | ast.Set):
            found = [_constant_text(element).upper() for element in keyword.value.elts]
            return tuple(method for method in found if method) or ("GET",)
    return ("GET",)


def _callee(call: ast.Call) -> str:
    return _reference(call.func).rpartition(".")[2]


def _reference(node: ast.expr) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _reference(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _first_text(call: ast.Call) -> str:
    return _constant_text(call.args[0]) if call.args else ""


def _keyword_text(call: ast.Call, name: str) -> str:
    return next((_constant_text(k.value) for k in call.keywords if k.arg == name), "")


def _constant_text(node: ast.expr) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""
