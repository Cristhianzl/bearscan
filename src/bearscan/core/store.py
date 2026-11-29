import re
from pathlib import Path

from platformdirs import user_data_dir

from bearscan.core.run import ScanRun

APP_NAME = "bearscan"
RUN_ID = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]{6}")
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600


def default_runs_dir() -> Path:
    return Path(user_data_dir(APP_NAME, appauthor=False)) / "runs"


def save_run(run: ScanRun, directory: Path | None = None) -> Path:
    target_dir = directory or default_runs_dir()
    target_dir.mkdir(parents=True, exist_ok=True, mode=PRIVATE_DIR_MODE)
    path = target_dir / f"{run.run_id}.json"
    # Why: a run lists where the weaknesses are; keep it readable only by the user on shared machines.
    path.touch(mode=PRIVATE_FILE_MODE, exist_ok=True)
    path.write_text(run.model_dump_json(indent=2), encoding="utf-8")
    return path


def latest_run(target: str, directory: Path | None = None) -> ScanRun | None:
    # Why: run files are named by their UTC start time, so reverse name order is newest first.
    for path in sorted((directory or default_runs_dir()).glob("*.json"), reverse=True):
        try:
            run = ScanRun.model_validate_json(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if run.target == target:
            return run
    return None


def load_run(run_id: str, directory: Path | None = None) -> ScanRun | None:
    # Why: the ID becomes a file name, so anything but the run ID format could escape the runs directory.
    if not RUN_ID.fullmatch(run_id):
        return None
    path = (directory or default_runs_dir()) / f"{run_id}.json"
    try:
        return ScanRun.model_validate_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
