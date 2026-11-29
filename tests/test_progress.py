import io
from pathlib import Path

import pytest
from rich.console import Console

from bearscan.agents.container import container_argv
from bearscan.cli.bear import FRAME_SECONDS, FRAMES, MESSAGE_SECONDS, MESSAGES, BearActivity
from bearscan.cli.observer import LineObserver, RichObserver, make_observer


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def rendered(activity: BearActivity) -> str:
    buffer = io.StringIO()
    Console(file=buffer, width=120, color_system=None).print(activity)
    return buffer.getvalue()


def test_should_walk_the_bear_and_rotate_messages_as_time_passes() -> None:
    clock = FakeClock()
    activity = BearActivity(clock=clock)
    activity.update("Running gitleaks")

    first = rendered(activity)
    clock.now += FRAME_SECONDS
    walked = rendered(activity)
    clock.now += MESSAGE_SECONDS
    rotated = rendered(activity)

    assert first.startswith(FRAMES[0]) and MESSAGES["scan"][0] in first
    assert walked.startswith(FRAMES[1])
    assert MESSAGES["scan"][1] in rotated
    assert "Running gitleaks · 0:03" in rotated


def test_should_switch_message_pool_when_the_review_starts() -> None:
    activity = BearActivity(clock=FakeClock())

    activity.update("Reviewing 9 findings with claude-code")

    assert MESSAGES["review"][0] in rendered(activity)


def test_should_write_prefixed_lines_when_running_inside_the_container() -> None:
    stream = io.StringIO()
    observer = LineObserver(stream)

    observer.stage("Running semgrep")
    observer.warning("semgrep failed: offline")

    assert stream.getvalue() == "bearscan:stage:Running semgrep\nbearscan:warning:semgrep failed: offline\n"


def test_should_pick_line_observer_only_when_progress_env_is_set(monkeypatch: pytest.MonkeyPatch) -> None:
    console = Console(file=io.StringIO())

    monkeypatch.delenv("BEARSCAN_PROGRESS", raising=False)
    assert isinstance(make_observer(console), RichObserver)

    monkeypatch.setenv("BEARSCAN_PROGRESS", "lines")
    assert isinstance(make_observer(console), LineObserver)


def test_should_ask_the_container_for_progress_lines(tmp_path: Path) -> None:
    argv = container_argv("docker", "image:tag", tmp_path, None)

    assert argv[argv.index("--env") + 1] == "BEARSCAN_PROGRESS=lines"
