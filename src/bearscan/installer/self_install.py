import importlib.util
import sys
from pathlib import Path
from typing import Literal

from bearscan import __version__

InstallMethod = Literal["uv", "pipx", "pip"]


def detect_install_method(prefix: str = sys.prefix) -> InstallMethod:
    # Why: uv and pipx leave a receipt in every environment they create, even in custom tool directories.
    root, normalized = Path(prefix), prefix.replace("\\", "/")
    if (root / "uv-receipt.toml").exists() or "/uv/tools/" in normalized:
        return "uv"
    return "pipx" if (root / "pipx_metadata.json").exists() or "/pipx/venvs/" in normalized else "pip"


def upgrade_command(method: InstallMethod, with_browser: bool = False) -> tuple[str, ...]:
    if method == "uv":
        # Why: `uv tool upgrade` keeps an exact pin such as bearscan==0.1.2; installing @latest replaces it.
        # PyPI lets indexes be cached for minutes, so without a refresh uv can reinstall the old release.
        requirement = "bearscan[browser]@latest" if with_browser else "bearscan@latest"
        return ("uv", "tool", "install", "--force", "--refresh-package", "bearscan", requirement)
    if method == "pipx":
        return ("pipx", "upgrade", "bearscan")
    return (sys.executable, "-m", "pip", "install", "--upgrade", "bearscan")


def browser_package_command(method: InstallMethod, version: str = __version__) -> tuple[str, ...]:
    if method == "uv":
        return ("uv", "tool", "install", "--force", f"bearscan[browser]=={version}")
    if method == "pipx":
        return ("pipx", "inject", "bearscan", "playwright")
    return (sys.executable, "-m", "pip", "install", "playwright")


def browser_installed() -> bool:
    return importlib.util.find_spec("playwright") is not None
