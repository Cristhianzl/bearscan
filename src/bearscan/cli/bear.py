import time
from collections.abc import Callable

from rich.console import Group
from rich.text import Text

FRAME_SECONDS = 0.15
MESSAGE_SECONDS = 3.0
FRAMES = (
    "ʕ•ᴥ•ʔ    ",
    " ʕ•ᴥ•ʔ   ",
    "  ʕ•ᴥ•ʔ  ",
    "   ʕ•ᴥ•ʔ ",
    "    ʕ•ᴥ•ʔ",
    "    ʕ·ᴥ·ʔ",
    "    ʕ•ᴥ•ʔ",
    "   ʕ•ᴥ•ʔ ",
    "  ʕ•ᴥ•ʔ  ",
    " ʕ•ᴥ•ʔ   ",
    "ʕ•ᴥ•ʔ    ",
    "ʕ·ᴥ·ʔ    ",
)
MESSAGES = {
    "scan": (
        "Sniffing the code for hardcoded secrets",
        "Digging through git history for keys you deleted",
        "Following user input to dangerous sinks",
        "Pawing through dependencies for known CVEs",
        "Hunting for SQL built from strings",
        "Looking for eval, exec, and shells that trust input",
        "Checking where model output ends up",
        "Making sure agents don't hold the keys to the cabin",
        "Matching findings to OWASP Top 10 2025",
        "Labeling API, LLM, and Agentic categories",
        "Masking secrets before anyone sees them",
        "Merging tracks: one finding per secret",
        "Foraging through config files",
        "Still sniffing: big forests have many trees",
    ),
    "review": (
        "Asking the reviewer to separate real threats from noise",
        "Weighing reachability, preconditions, and impact",
        "Looking for the strongest argument against each finding",
        "Spotting test fixtures and example keys",
        "Writing the smallest safe fix for each finding",
        "Double-checking before raising the alarm",
    ),
    "url": (
        "Shaking hands with your TLS server",
        "Counting cipher suites",
        "Checking the certificate chain",
        "Looking for HSTS and security headers",
        "Listening for banners that say too much",
        "Testing for known TLS vulnerabilities",
    ),
    "pull": (
        "Waking the bear from hibernation",
        "Downloading the Kali image (first run only, about 1.6 GB)",
        "Packing gitleaks, trufflehog, semgrep, and osv-scanner",
        "Unpacking testssl.sh, sslscan, and whatweb",
    ),
}
PHASE_PREFIXES = (("Reviewing", "review"), ("Checking", "url"), ("Downloading", "pull"))


class BearActivity:
    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self._clock = clock
        self._started = clock()
        self._phase_started = self._started
        self._phase = "scan"
        self._stage = ""

    def update(self, stage: str) -> None:
        phase = next((name for prefix, name in PHASE_PREFIXES if stage.startswith(prefix)), self._phase)
        if phase != self._phase:
            self._phase, self._phase_started = phase, self._clock()
        self._stage = stage

    def __rich__(self) -> Group:
        now = self._clock()
        frame = FRAMES[int((now - self._started) / FRAME_SECONDS) % len(FRAMES)]
        messages = MESSAGES[self._phase]
        message = messages[int((now - self._phase_started) / MESSAGE_SECONDS) % len(messages)]
        minutes, seconds = divmod(int(now - self._started), 60)
        detail = f"{self._stage} · {minutes}:{seconds:02d}" if self._stage else f"{minutes}:{seconds:02d}"
        return Group(
            Text.assemble((frame, "bear"), "  ", (f"{message}…", "heading")),
            Text(f"{' ' * len(FRAMES[0])}  {detail}", style="muted"),
        )
