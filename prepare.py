#!/usr/bin/env python3
"""Fetch the pinned upstream services checkout; never overwrite local edits.

Some upstream perf fixture filenames cannot be packaged by the Go module proxy.
The local module replacement therefore uses this verified Git checkout.
"""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / ".deps" / "services"
REVISION = "9648cd9649df6283ad7eba3fbde11960620d2aac"
ORIGIN = "https://github.com/veraison/services.git"


def git(*args: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(SOURCE), *args], text=True
    ).strip()


def main() -> None:
    if not SOURCE.exists():
        SOURCE.parent.mkdir(exist_ok=True)
        subprocess.run(["git", "clone", "--no-checkout", ORIGIN, str(SOURCE)], check=True)
        subprocess.run(["git", "-C", str(SOURCE), "checkout", "--detach", REVISION], check=True)
    if SOURCE.is_symlink() or git("rev-parse", "HEAD") != REVISION:
        raise SystemExit("upstream checkout has an unexpected revision/path")
    if git("status", "--porcelain=v1", "--untracked-files=all"):
        raise SystemExit("upstream checkout has local changes")
    print(f"verified veraison/services {REVISION}")


if __name__ == "__main__":
    main()
