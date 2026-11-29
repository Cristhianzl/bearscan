import os
import sys
from typing import TextIO

from rich.console import Console
from rich.live import Live
from rich.text import Text

from bearscan.cli.bear import BearActivity
from bearscan.core.progress import PROGRESS_ENV, PROGRESS_LINES, STAGE_PREFIX, WARNING_PREFIX

REFRESHES_PER_SECOND = 12


class RichObserver:
    def __init__(self, console: Console) -> None:
        self._console = console
        self._activity = BearActivity()
        self._live: Live | None = None

    def stage(self, message: str) -> None:
        self._activity.update(message)
        if self._live is None:
            self._live = Live(
                self._activity, console=self._console, refresh_per_second=REFRESHES_PER_SECOND, transient=True
            )
            self._live.start()

    def review_progress(self, done: int, total: int) -> None:
        self._activity.update(f"Reviewing findings: batch {done}/{total} done")

    def warning(self, message: str) -> None:
        self._console.print(Text(message, style="warn"))

    def close(self) -> None:
        if self._live is not None:
            self._live.stop()
            self._live = None


class LineObserver:
    # Why: inside the --docker container there is no terminal; stages go to the host as plain stderr lines.
    def __init__(self, stream: TextIO) -> None:
        self._stream = stream

    def stage(self, message: str) -> None:
        self._emit(STAGE_PREFIX, message)

    def review_progress(self, done: int, total: int) -> None:
        self.stage(f"Reviewing findings: batch {done}/{total} done")

    def warning(self, message: str) -> None:
        self._emit(WARNING_PREFIX, message)

    def _emit(self, prefix: str, message: str) -> None:
        self._stream.write(f"{prefix}{message}\n")
        self._stream.flush()

    def close(self) -> None:
        self._stream.flush()


def make_observer(console: Console) -> RichObserver | LineObserver:
    if os.environ.get(PROGRESS_ENV) == PROGRESS_LINES:
        return LineObserver(sys.stderr)
    return RichObserver(console)
