import os
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

from pydantic import ValidationError

from bearscan import __version__
from bearscan.core.run import ScanRun

IMAGE_REPOSITORY = "ghcr.io/cristhianzl/bearscan"
IMAGE_ENV = "BEARSCAN_DOCKER_IMAGE"
CONTAINER_ROOT = "/scan"
DOCKER_HINT = (
    "Docker was not found on PATH. Install Docker Desktop (macOS) or the docker.io package (Linux), "
    "or run without --docker after `bearscan setup`."
)

ContainerRunner = Callable[[list[str]], "subprocess.CompletedProcess[str]"]


class ContainerError(Exception):
    pass


def default_image() -> str:
    return os.environ.get(IMAGE_ENV) or f"{IMAGE_REPOSITORY}:{__version__}"


def container_argv(docker: str, image: str, root: Path | None, url: str | None) -> list[str]:
    argv = [docker, "run", "--rm"]
    if root is not None:
        # Why: read-only mount, so nothing inside the container can change the repository.
        argv += ["--volume", f"{root}:{CONTAINER_ROOT}:ro", image, "scan", "--path", CONTAINER_ROOT]
    else:
        argv += [image, "scan", "--url", str(url)]
    return [*argv, "--no-review", "--json"]


def scan_in_container(
    image: str,
    root: Path | None = None,
    url: str | None = None,
    *,
    runner: ContainerRunner | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> ScanRun:
    docker = which("docker")
    if docker is None:
        raise ContainerError(DOCKER_HINT)
    completed = (runner or _run_docker)(container_argv(docker, image, root, url))
    if completed.returncode != 0:
        raise ContainerError(f"The bearscan container exited with code {completed.returncode}.")
    try:
        run = ScanRun.model_validate_json(completed.stdout)
    except ValidationError as exc:
        raise ContainerError("The bearscan container did not return a valid run.") from exc
    target = str(root) if root is not None else run.target
    note = f"Tools ran in a local Kali container (image {image})."
    return run.model_copy(update={"target": target, "notes": (*run.notes, note)})


def _run_docker(argv: list[str]) -> "subprocess.CompletedProcess[str]":
    # Why: stderr stays on the terminal so image download progress and tool warnings remain visible.
    return subprocess.run(  # noqa: S603
        argv, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", check=False
    )
