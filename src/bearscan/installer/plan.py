from collections.abc import Callable, Sequence
from dataclasses import dataclass

from bearscan.adapters.execution import locate
from bearscan.adapters.registry import CODE_ADAPTERS, URL_ADAPTERS
from bearscan.installer.recipes import RECIPES, Recipe

SPECS = {adapter.spec.name: adapter.spec for adapter in (*CODE_ADAPTERS, *URL_ADAPTERS)}


@dataclass(frozen=True)
class SystemInfo:
    platform: str
    which: Callable[[str], str | None]
    is_root: bool
    apt_has: Callable[[str], bool]


@dataclass(frozen=True)
class InstallStep:
    tools: tuple[str, ...]
    argv: tuple[str, ...] = ()
    download: bool = False

    @property
    def summary(self) -> str:
        return "download the release binary and verify its SHA-256" if self.download else " ".join(self.argv)


@dataclass(frozen=True)
class InstallPlan:
    steps: tuple[InstallStep, ...]
    installed: tuple[str, ...]
    manual: tuple[str, ...]


def build_plan(system: SystemInfo) -> InstallPlan:
    missing = [recipe for recipe in RECIPES if locate(SPECS[recipe.tool], system.which) is None]
    installed = tuple(recipe.tool for recipe in RECIPES if recipe not in missing)
    if not missing:
        return InstallPlan((), installed, ())
    if system.platform == "darwin" and system.which("brew"):
        formulas = tuple(recipe.brew for recipe in missing if recipe.brew)
        step = InstallStep(tuple(recipe.tool for recipe in missing), ("brew", "install", *formulas))
        return InstallPlan((step,), installed, ())
    if system.platform.startswith("linux") and system.which("apt-get"):
        return _debian_plan(missing, installed, system)
    return InstallPlan((), installed, tuple(recipe.tool for recipe in missing))


def _debian_plan(missing: Sequence[Recipe], installed: tuple[str, ...], system: SystemInfo) -> InstallPlan:
    sudo = () if system.is_root else ("sudo",)
    steps: list[InstallStep] = []
    manual: list[str] = []
    packaged = [recipe for recipe in missing if recipe.apt and system.apt_has(recipe.apt)]
    if packaged:
        tools = tuple(recipe.tool for recipe in packaged)
        packages = tuple(recipe.apt for recipe in packaged if recipe.apt)
        steps.append(InstallStep(tools, (*sudo, "apt-get", "update")))
        steps.append(InstallStep(tools, (*sudo, "apt-get", "install", "-y", *packages)))
    python_installer = _python_tool_installer(system)
    for recipe in missing:
        if recipe in packaged:
            continue
        if recipe.pipx and python_installer:
            steps.append(InstallStep((recipe.tool,), (*python_installer, recipe.pipx)))
        elif recipe.release_binary:
            steps.append(InstallStep((recipe.tool,), download=True))
        else:
            manual.append(recipe.tool)
    return InstallPlan(tuple(steps), installed, tuple(manual))


def _python_tool_installer(system: SystemInfo) -> tuple[str, ...] | None:
    if system.which("pipx"):
        return ("pipx", "install")
    return ("uv", "tool", "install") if system.which("uv") else None
