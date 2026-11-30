import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from bearscan.adapters.execution import locate
from bearscan.adapters.registry import CODE_ADAPTERS, URL_ADAPTERS
from bearscan.installer.recipes import RECIPES, Recipe
from bearscan.installer.self_install import InstallMethod, browser_package_command

SPECS = {adapter.spec.name: adapter.spec for adapter in (*CODE_ADAPTERS, *URL_ADAPTERS)}
BROWSER = "playwright"


@dataclass(frozen=True)
class SystemInfo:
    platform: str
    which: Callable[[str], str | None]
    is_root: bool
    apt_has: Callable[[str], bool]
    brew_has: Callable[[str], bool] = lambda _: True
    browser_ready: bool = True
    install_method: InstallMethod = "pip"
    python: str = sys.executable


@dataclass(frozen=True)
class InstallStep:
    tools: tuple[str, ...]
    argv: tuple[str, ...] = ()
    download: bool = False
    ruby_source: bool = False

    @property
    def summary(self) -> str:
        if self.ruby_source:
            return "build WhatWeb from its pinned release with Homebrew Ruby"
        return "download the release binary and verify its SHA-256" if self.download else " ".join(self.argv)


@dataclass(frozen=True)
class InstallPlan:
    steps: tuple[InstallStep, ...]
    installed: tuple[str, ...]
    manual: tuple[str, ...]


def build_plan(system: SystemInfo) -> InstallPlan:
    missing = [recipe for recipe in RECIPES if locate(SPECS[recipe.tool], system.which) is None]
    installed = tuple(recipe.tool for recipe in RECIPES if recipe not in missing)
    tools = _tools_plan(missing, installed, system)
    browser = _browser_plan(system)
    return InstallPlan(tools.steps + browser.steps, tools.installed + browser.installed, tools.manual)


def _tools_plan(missing: Sequence[Recipe], installed: tuple[str, ...], system: SystemInfo) -> InstallPlan:
    if not missing:
        return InstallPlan((), installed, ())
    if system.platform == "darwin" and system.which("brew"):
        return _homebrew_plan(missing, installed, system)
    if system.platform.startswith("linux") and system.which("apt-get"):
        return _debian_plan(missing, installed, system)
    return InstallPlan((), installed, tuple(recipe.tool for recipe in missing))


def _homebrew_plan(missing: Sequence[Recipe], installed: tuple[str, ...], system: SystemInfo) -> InstallPlan:
    # Why: one unknown formula makes `brew install` abort every other formula in the same command.
    brewed = [recipe for recipe in missing if recipe.brew and system.brew_has(recipe.brew)]
    built = [recipe for recipe in missing if recipe not in brewed and recipe.ruby_source]
    formulas = tuple(recipe.brew for recipe in brewed if recipe.brew) + (("ruby",) if built else ())
    steps = [InstallStep(tuple(r.tool for r in brewed), ("brew", "install", *formulas))] if formulas else []
    steps += [InstallStep((recipe.tool,), ruby_source=True) for recipe in built]
    manual = tuple(recipe.tool for recipe in missing if recipe not in brewed and recipe not in built)
    return InstallPlan(tuple(steps), installed, manual)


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


def _browser_plan(system: SystemInfo) -> InstallPlan:
    if system.browser_ready:
        return InstallPlan((), (BROWSER,), ())
    package = InstallStep((BROWSER,), browser_package_command(system.install_method))
    if system.platform.startswith("linux") and system.which("chromium"):
        return InstallPlan((package,), (), ())
    if system.platform.startswith("linux") and system.which("apt-get") and system.apt_has("chromium"):
        sudo = () if system.is_root else ("sudo",)
        return InstallPlan(
            (package, InstallStep((BROWSER,), (*sudo, "apt-get", "install", "-y", "chromium"))), (), ()
        )
    if system.platform.startswith("linux") and system.which("apt-get"):
        # Why: Playwright's own driver needs libatomic, which minimal Debian and Ubuntu images lack, and
        # --with-deps then installs the libraries its Chromium needs.
        sudo = () if system.is_root else ("sudo",)
        driver = InstallStep((BROWSER,), (*sudo, "apt-get", "install", "-y", "libatomic1"))
        chromium = (system.python, "-m", "playwright", "install", "--with-deps", "chromium")
        return InstallPlan((package, driver, InstallStep((BROWSER,), chromium)), (), ())
    download = InstallStep((BROWSER,), (system.python, "-m", "playwright", "install", "chromium"))
    return InstallPlan((package, download), (), ())
