import os
import shutil
import subprocess
import threading
from collections.abc import Callable, Sequence
from pathlib import Path

from pydantic import ValidationError

from bearscan import __version__
from bearscan.core.progress import PROGRESS_ENV, PROGRESS_LINES, STAGE_PREFIX
from bearscan.core.run import ScanRun

IMAGE_REPOSITORY = "ghcr.io/cristhianzl/bearscan"
IMAGE_ENV = "BEARSCAN_DOCKER_IMAGE"
CONTAINER_ROOT = "/scan"
DETAIL_LINES = 5
PULL_STAGE = "Downloading the Kali image (first run only, about 1.6 GB)"
DOCKER_HINT = (
    "Docker was not found on PATH. Install Docker Desktop (macOS) or the docker.io package (Linux), "
    "or run without --docker after `bearscan setup`."
)

StageFn = Callable[[str], None]
ContainerRunner = Callable[[list[str], StageFn], "subprocess.CompletedProcess[str]"]


class ContainerError(Exception):
    pass


def default_image() -> str:
    return os.environ.get(IMAGE_ENV) or f"{IMAGE_REPOSITORY}:{__version__}"


def container_argv(
    docker: str, image: str, root: Path | None, url: str | None, extra: Sequence[str] = ()
) -> list[str]:
    argv = [docker, "run", "--rm", "--env", f"{PROGRESS_ENV}={PROGRESS_LINES}"]
    if root is not None:
        # Why: read-only mount, so nothing inside the container can change the repository.
        argv += ["--volume", f"{root}:{CONTAINER_ROOT}:ro", image, "scan", "--path", CONTAINER_ROOT]
    else:
        argv += [image, "scan", "--url", str(url)]
    return [*argv, *extra, "--no-review", "--json"]


def scan_in_container(
    image: str,
    root: Path | None = None,
    url: str | None = None,
    *,
    extra: Sequence[str] = (),
    on_stage: StageFn | None = None,
    runner: ContainerRunner | None = None,
    which: Callable[[str], str | None] = shutil.which,
) -> ScanRun:
    docker = which("docker")
    if docker is None:
        raise ContainerError(DOCKER_HINT)
    run_docker, report = runner or stream_docker, on_stage or (lambda _: None)
    if run_docker([docker, "image", "inspect", image], report).returncode != 0:
        report(PULL_STAGE)
        _require_success(run_docker([docker, "pull", "--quiet", image], report), "Downloading the image")
    report("Starting the Kali container")
    completed = run_docker(container_argv(docker, image, root, url, extra), report)
    _require_success(completed, "The bearscan container")
    try:
        run = ScanRun.model_validate_json(completed.stdout)
    except ValidationError as exc:
        raise ContainerError("The bearscan container did not return a valid run.") from exc
    target = str(root) if root is not None else run.target
    note = f"Tools ran in a local Kali container (image {image})."
    return run.model_copy(update={"target": target, "notes": (*run.notes, note)})


def stream_docker(argv: list[str], on_stage: StageFn) -> "subprocess.CompletedProcess[str]":
    process = subprocess.Popen(  # noqa: S603
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace"
    )
    other: list[str] = []
    reader = threading.Thread(target=_read_stages, args=(process, on_stage, other), daemon=True)
    reader.start()
    stdout = process.stdout.read() if process.stdout is not None else ""
    returncode = process.wait()
    reader.join()
    return subprocess.CompletedProcess(argv, returncode, stdout, "".join(other))


def _read_stages(process: "subprocess.Popen[str]", on_stage: StageFn, other: list[str]) -> None:
    for line in process.stderr if process.stderr is not None else ():
        if line.startswith(STAGE_PREFIX):
            on_stage(line.removeprefix(STAGE_PREFIX).strip())
        else:
            other.append(line)


def _require_success(completed: "subprocess.CompletedProcess[str]", what: str) -> None:
    if completed.returncode == 0:
        return
    detail = "\n".join(completed.stderr.strip().splitlines()[-DETAIL_LINES:])
    raise ContainerError(f"{what} failed with exit code {completed.returncode}.\n{detail}".strip())
