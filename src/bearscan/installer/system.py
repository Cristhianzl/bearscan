import os
import shutil
import subprocess
import sys

from bearscan.installer.plan import SystemInfo
from bearscan.installer.self_install import browser_installed, detect_install_method

APT_TIMEOUT_S = 30.0


def current_system() -> SystemInfo:
    is_root = hasattr(os, "geteuid") and os.geteuid() == 0
    return SystemInfo(
        platform=sys.platform,
        which=shutil.which,
        is_root=is_root,
        apt_has=apt_has,
        brew_has=brew_has,
        browser_ready=browser_installed(),
        install_method=detect_install_method(),
    )


def apt_has(package: str) -> bool:
    apt_cache = shutil.which("apt-cache")
    if apt_cache is None:
        return False
    try:
        completed = subprocess.run(  # noqa: S603
            [apt_cache, "show", package], capture_output=True, check=False, timeout=APT_TIMEOUT_S
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0 and bool(completed.stdout.strip())


def brew_has(formula: str) -> bool:
    brew = shutil.which("brew")
    if brew is None:
        return False
    try:
        completed = subprocess.run(  # noqa: S603
            [brew, "info", "--json=v2", "--formula", formula],
            capture_output=True,
            check=False,
            timeout=APT_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0
