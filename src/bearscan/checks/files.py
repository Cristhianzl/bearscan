import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        ".turbo",
        ".cache",
        "vendor",
        "target",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".tox",
        ".idea",
        ".vscode",
    }
)
LOCKFILE_NAMES = frozenset(
    {
        "package-lock.json",
        "yarn.lock",
        "pnpm-lock.yaml",
        "bun.lockb",
        "poetry.lock",
        "uv.lock",
        "pipfile.lock",
        "cargo.lock",
        "composer.lock",
        "gemfile.lock",
        "go.sum",
    }
)
BINARY_SUFFIXES = frozenset(
    {
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".ico",
        ".bmp",
        ".svgz",
        ".pdf",
        ".zip",
        ".gz",
        ".tgz",
        ".tar",
        ".7z",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp3",
        ".mp4",
        ".mov",
        ".webm",
        ".so",
        ".dylib",
        ".dll",
        ".exe",
        ".class",
        ".jar",
        ".pyc",
        ".wasm",
        ".db",
        ".sqlite",
    }
)
MINIFIED_SUFFIXES = (".min.js", ".min.css", ".map")
MAX_FILE_BYTES = 1_000_000
BINARY_PROBE_BYTES = 8192
GIT_TIMEOUT_S = 60.0


@dataclass(frozen=True)
class FileInventory:
    files: tuple[Path, ...]
    skipped: int
    git_aware: bool


def collect_files(root: Path) -> FileInventory:
    listed = _git_listing(root)
    candidates = listed if listed is not None else _walk(root)
    kept = tuple(path for path in candidates if _is_scannable(path, root))
    return FileInventory(files=kept, skipped=len(candidates) - len(kept), git_aware=listed is not None)


def read_source_text(path: Path) -> str | None:
    data = path.read_bytes()
    if b"\x00" in data[:BINARY_PROBE_BYTES]:
        return None
    return data.decode("utf-8", errors="replace")


def _git_listing(root: Path) -> list[Path] | None:
    git = shutil.which("git")
    if git is None:
        return None
    command = [git, "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"]
    try:
        completed = subprocess.run(command, capture_output=True, check=False, timeout=GIT_TIMEOUT_S)  # noqa: S603
    except (OSError, subprocess.TimeoutExpired):
        return None
    if completed.returncode != 0:
        return None
    names = completed.stdout.decode("utf-8", errors="replace").split("\0")
    return [root / name for name in names if name]


def _walk(root: Path) -> list[Path]:
    found: list[Path] = []
    for current, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in IGNORED_DIRS]
        found.extend(Path(current) / name for name in filenames)
    return found


def _is_scannable(path: Path, root: Path) -> bool:
    if any(part in IGNORED_DIRS for part in path.relative_to(root).parts[:-1]):
        return False
    name = path.name.lower()
    if name in LOCKFILE_NAMES or name.endswith(MINIFIED_SUFFIXES) or path.suffix.lower() in BINARY_SUFFIXES:
        return False
    try:
        return path.is_file() and not path.is_symlink() and path.stat().st_size <= MAX_FILE_BYTES
    except OSError:
        return False
