from collections import deque
from collections.abc import Sequence

from bearscan.analysis.model import Route, Symbol
from bearscan.analysis.pyparse import (
    FunctionNode,
    ImportTarget,
    Include,
    PythonModule,
    called_names,
    function_span,
)

MAX_HELPER_DEPTH = 2
MAX_HELPERS = 10
MAX_HELPER_LINES = 250
MAX_INCLUDE_DEPTH = 8
FRAMEWORK = "python"


class PythonIndex:
    def __init__(self, modules: Sequence[PythonModule]) -> None:
        self._modules = {module.dotted: module for module in modules}
        self._suffixes: dict[str, list[PythonModule]] = {}
        for module in modules:
            parts = module.dotted.split(".")
            for start in range(len(parts)):
                self._suffixes.setdefault(".".join(parts[start:]), []).append(module)
        self._parents: dict[str, list[tuple[PythonModule, Include]]] = {}
        for module in modules:
            for include in module.includes:
                child = self.module(include.target.module, include.target.name)
                if child is not None:
                    self._parents.setdefault(child.dotted, []).append((module, include))

    def module(self, dotted: str, name: str | None = None) -> PythonModule | None:
        if name is not None:
            nested = self.module(f"{dotted}.{name}" if dotted else name)
            if nested is not None:
                return nested
        exact = self._modules.get(dotted)
        if exact is not None:
            return exact
        candidates = self._suffixes.get(dotted, [])
        return candidates[0] if len(candidates) == 1 else None

    def resolve(
        self, module: PythonModule, qualifier: str | None, name: str
    ) -> tuple[PythonModule, str] | None:
        if qualifier is None:
            if name in module.functions:
                return module, name
            target = module.imports.get(name)
            return self._function_in(target, None) if target is not None else None
        target = module.imports.get(qualifier)
        return self._function_in(target, name) if target is not None else None

    def routes(self) -> list[Route]:
        return [route for module in self._modules.values() for route in self._module_routes(module)]

    def _function_in(self, target: ImportTarget, attribute: str | None) -> tuple[PythonModule, str] | None:
        if attribute is None:
            if target.name is None:
                return None
            owner = self.module(target.module)
            return (owner, target.name) if owner is not None and target.name in owner.functions else None
        owner = self.module(target.module, target.name)
        return (owner, attribute) if owner is not None and attribute in owner.functions else None

    def _module_routes(self, module: PythonModule) -> list[Route]:
        routes: list[Route] = []
        for raw in module.routes:
            router = module.routers.get(raw.router)
            chain_prefix, chain_dependencies = self._chain(module, raw.router, 0)
            prefix = chain_prefix + (router.prefix if router else "")
            dependencies = (*chain_dependencies, *(router.dependencies if router else ()), *raw.dependencies)
            handler = _symbol(module, raw.handler)
            routes.append(
                Route(
                    file=module.relative,
                    line=raw.line,
                    methods=raw.methods,
                    url=prefix + raw.path,
                    framework=FRAMEWORK,
                    handler=handler,
                    dependencies=tuple(dict.fromkeys(dependencies)),
                    guards=self._guards(module, dependencies),
                    helpers=self._helpers(module, raw.handler),
                )
            )
        return routes

    def _chain(self, module: PythonModule, router: str, depth: int) -> tuple[str, tuple[str, ...]]:
        if depth >= MAX_INCLUDE_DEPTH:
            return "", ()
        prefix: str | None = None
        dependencies: list[str] = []
        for parent, include in self._parents.get(module.dotted, []):
            if include.target_router != router:
                continue
            parent_router = parent.routers.get(include.router)
            parent_prefix, parent_dependencies = self._chain(parent, include.router, depth + 1)
            if prefix is None:
                prefix = parent_prefix + (parent_router.prefix if parent_router else "") + include.prefix
            # Why: a router mounted twice is treated as guarded if any mount adds the guard, to avoid noise.
            dependencies.extend(parent_dependencies)
            dependencies.extend(parent_router.dependencies if parent_router else ())
            dependencies.extend(include.dependencies)
        return prefix or "", tuple(dependencies)

    def _guards(self, module: PythonModule, dependencies: Sequence[str]) -> tuple[Symbol, ...]:
        found: dict[tuple[str, str], Symbol] = {}
        for dependency in dependencies:
            qualifier, _, name = dependency.rpartition(".")
            resolved = self.resolve(module, qualifier or None, name)
            if resolved is not None:
                symbol = _symbol(*resolved)
                found.setdefault(symbol.key, symbol)
        return tuple(found.values())

    def _helpers(self, module: PythonModule, handler: str) -> tuple[Symbol, ...]:
        seen: dict[tuple[str, str], Symbol] = {(module.relative, handler): _symbol(module, handler)}
        queue: deque[tuple[PythonModule, FunctionNode, int]] = deque([(module, module.functions[handler], 0)])
        helpers: list[Symbol] = []
        while queue and len(helpers) < MAX_HELPERS:
            owner, node, depth = queue.popleft()
            for qualifier, name in called_names(node):
                resolved = self.resolve(owner, qualifier, name)
                if resolved is None or (resolved[0].relative, resolved[1]) in seen:
                    continue
                symbol = _symbol(*resolved)
                seen[symbol.key] = symbol
                if symbol.end - symbol.start > MAX_HELPER_LINES:
                    continue
                helpers.append(symbol)
                if depth + 1 < MAX_HELPER_DEPTH:
                    queue.append((resolved[0], resolved[0].functions[resolved[1]], depth + 1))
        return tuple(helpers[:MAX_HELPERS])


def _symbol(module: PythonModule, name: str) -> Symbol:
    start, end = function_span(module.functions[name])
    return Symbol(module.relative, name, start, end)
