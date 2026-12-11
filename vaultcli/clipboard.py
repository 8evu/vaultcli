"""Clipboard access without extra dependencies (uses the OS's own tools)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from typing import List, Optional


def _command() -> Optional[List[str]]:
    if sys.platform == "darwin":
        candidates = [["pbcopy"]]
    elif sys.platform.startswith("win"):
        candidates = [["clip"]]
    else:
        candidates = [["wl-copy"], ["xclip", "-selection", "clipboard"], ["xsel", "--clipboard", "--input"]]
    for cmd in candidates:
        if shutil.which(cmd[0]):
            return cmd
    return None


def available() -> bool:
    return _command() is not None


def copy(text: str) -> bool:
    """Put text on the clipboard. Returns False if no clipboard tool works."""
    cmd = _command()
    if cmd is None:
        return False
    try:
        subprocess.run(cmd, input=text.encode("utf-8"), check=True, timeout=5,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def clear() -> bool:
    return copy("")
