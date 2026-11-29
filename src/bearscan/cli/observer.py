from rich.console import Console
from rich.status import Status
from rich.text import Text


class RichObserver:
    def __init__(self, console: Console) -> None:
        self._console = console
        self._status: Status | None = None

    def stage(self, message: str) -> None:
        if self._status is None:
            self._status = self._console.status(Text(message), spinner="dots")
            self._status.start()
        else:
            self._status.update(Text(message))

    def review_progress(self, done: int, total: int) -> None:
        if self._status is not None:
            self._status.update(Text(f"Reviewing findings: batch {done}/{total} done"))

    def warning(self, message: str) -> None:
        self._console.print(Text(message, style="warn"))

    def close(self) -> None:
        if self._status is not None:
            self._status.stop()
            self._status = None
