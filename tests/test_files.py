import shutil
import subprocess
from pathlib import Path

import pytest
from support import write_tree

from bearscan.checks.files import collect_files


@pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed")
def test_should_skip_gitignored_files_when_target_is_a_git_repo(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    write_tree(tmp_path, {".gitignore": ".env.local\n", ".env.local": "SECRET=x\n", "src/app.ts": "x\n"})

    inventory = collect_files(tmp_path)

    assert sorted(p.relative_to(tmp_path).as_posix() for p in inventory.files) == [".gitignore", "src/app.ts"]
    assert inventory.git_aware


def test_should_skip_lockfiles_and_minified_bundles_when_collecting(tmp_path: Path) -> None:
    write_tree(tmp_path, {"package-lock.json": "{}", "public/app.min.js": "x", "src/a.ts": "x"})

    inventory = collect_files(tmp_path)

    assert [p.name for p in inventory.files] == ["a.ts"]
    assert inventory.skipped == 2
    assert not inventory.git_aware


def test_should_skip_symlinks_when_collecting(tmp_path: Path) -> None:
    outside = write_tree(tmp_path / "outside", {"secret.txt": "x"})
    repo = write_tree(tmp_path / "repo", {"a.ts": "x"})
    (repo / "link.txt").symlink_to(outside / "secret.txt")

    inventory = collect_files(repo)

    assert [p.name for p in inventory.files] == ["a.ts"]
