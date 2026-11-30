from dataclasses import dataclass


@dataclass(frozen=True)
class Symbol:
    file: str
    name: str
    start: int
    end: int

    @property
    def key(self) -> tuple[str, str]:
        return self.file, self.name


@dataclass(frozen=True)
class Route:
    file: str
    line: int
    methods: tuple[str, ...]
    url: str
    framework: str
    handler: Symbol
    dependencies: tuple[str, ...] = ()
    guards: tuple[Symbol, ...] = ()
    helpers: tuple[Symbol, ...] = ()

    @property
    def label(self) -> str:
        return f"{'/'.join(self.methods)} {self.url or '/'}"


@dataclass(frozen=True)
class CodeMap:
    routes: tuple[Route, ...]
    sensitive_files: tuple[str, ...]
    files_parsed: int
