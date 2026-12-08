"""Locate source files for a device-free whitebox scan.

Accepts a local directory or a remote git URL. A URL is shallow-cloned into a
temporary directory and removed by the caller. The walker skips dependency and
build directories, binaries, symlinks, and large files.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

MAX_SOURCE_FILE_BYTES = 1_048_576
MAX_SOURCE_FILES = 5_000
MAX_TOTAL_SOURCE_BYTES = 32 * 1024 * 1024
MAX_GIT_URL_LENGTH = 2_048
CLONE_TIMEOUT_SECONDS = 120

SOURCE_EXTENSIONS = frozenset(
    {
        ".cfg",
        ".conf",
        ".entitlements",
        ".env",
        ".gradle",
        ".h",
        ".ini",
        ".java",
        ".json",
        ".key",
        ".kt",
        ".kts",
        ".m",
        ".mm",
        ".pem",
        ".plist",
        ".properties",
        ".pbxproj",
        ".swift",
        ".xcconfig",
        ".xml",
        ".yaml",
        ".yml",
    }
)
KEY_FILENAMES = frozenset({"id_dsa", "id_ecdsa", "id_ed25519", "id_rsa"})
SKIP_DIR_NAMES = frozenset(
    {
        ".bzr",
        ".git",
        ".gradle",
        ".hg",
        ".idea",
        ".maya",
        ".svn",
        ".tox",
        ".venv",
        ".vscode",
        "__pycache__",
        "bower_components",
        "build",
        "carthage",
        "coverage",
        "deriveddata",
        "dist",
        "node_modules",
        "out",
        "pods",
        "target",
        "venv",
    }
)

_UNSAFE_URL = re.compile(r"[\s'\"|;&$`<>\\]")
_EMBEDDED_CREDENTIALS = re.compile(r"://[^/@\s]+:[^/@\s]+@")
_SCP_URL = re.compile(r"^[A-Za-z0-9_.+-]+@[A-Za-z0-9_.-]+:[A-Za-z0-9_./~-]+$")
_LABEL = re.compile(r"[^A-Za-z0-9._-]+")


class CloneError(RuntimeError):
    """The git URL could not be cloned."""


@dataclass(slots=True)
class WalkStats:
    """Files selected for scanning, plus why other files were left out."""

    files: list[Path]
    relatives: list[str]
    skipped_large: int = 0
    skipped_binary: int = 0
    skipped_symlink: int = 0
    skipped_unreadable: int = 0
    truncated: bool = False


def source_label(source: str) -> str:
    """Filesystem-safe name for a directory path or git URL."""
    text = source.strip().rstrip("/").rstrip("\\")
    remote = "://" in text or text.startswith("git@")
    tail = text.rsplit("/", 1)[-1].rsplit(":", 1)[-1] if remote else Path(text).name
    if tail.endswith(".git"):
        tail = tail[:-4]
    cleaned = _LABEL.sub("-", tail).strip("-.")
    return cleaned or "source"


def classify_source(source: str) -> str:
    """Return ``local``, ``git``, or ``missing``.

    Raises ``ValueError`` when the value is empty, a file, or a remote URL
    this scanner will not clone.
    """
    text = source.strip()
    if not text:
        raise ValueError("Source path is empty")
    path = Path(text)
    if path.exists():
        if path.is_file() or not path.is_dir():
            raise ValueError("Source must be a directory or a git URL")
        return "local"
    if _looks_like_remote(text):
        validate_git_url(text)
        return "git"
    return "missing"


def validate_git_url(url: str) -> None:
    """Reject URLs that are not a normal git remote.

    Embedded credentials are rejected so they cannot land in an error string.
    Remote helpers such as ``ext::`` are rejected so git does not execute a
    local command.
    """
    if not url or len(url) > MAX_GIT_URL_LENGTH:
        raise ValueError("Git URL is empty or too long")
    if url.startswith("-") or _UNSAFE_URL.search(url) or "\x00" in url:
        raise ValueError("Git URL contains unsupported characters")
    if url.startswith("git@"):
        if not _SCP_URL.fullmatch(url):
            raise ValueError("Git URL must look like git@host:org/repo")
        return
    lowered = url.lower()
    if not lowered.startswith(("https://", "http://", "ssh://", "git://")):
        raise ValueError("Git URL must start with https://, http://, ssh://, git://, or git@")
    if "::" in url:
        raise ValueError("Git URL must not use a remote helper")
    if _EMBEDDED_CREDENTIALS.search(url):
        raise ValueError("Git URL must not include embedded credentials")


def clone_repository(url: str, dest: Path) -> None:
    """Shallow-clone ``url`` into ``dest``. ``dest`` must not already exist."""
    validate_git_url(url)
    dest.parent.mkdir(parents=True, exist_ok=True)
    args = [
        "git",
        "clone",
        "--depth",
        "1",
        "--single-branch",
        "--no-tags",
        "--",
        url,
        str(dest),
    ]
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_LFS_SKIP_SMUDGE"] = "1"
    env["GCM_INTERACTIVE"] = "Never"
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=CLONE_TIMEOUT_SECONDS,
            env=env,
            check=False,
        )
    except FileNotFoundError as exc:
        raise CloneError("git is not installed, so the repository could not be cloned") from exc
    except subprocess.TimeoutExpired as exc:
        raise CloneError("git clone timed out") from exc
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "").strip().splitlines()
        tail = detail[-1][:300] if detail else f"exit {completed.returncode}"
        raise CloneError(f"git clone failed: {tail}")


def walk_source(root: Path) -> WalkStats:
    """Return source and config files under ``root``.

    Directory names in ``SKIP_DIR_NAMES`` are not descended. Symlinks are not
    followed. A file is binary when it contains a NUL byte or is a binary plist.
    """
    resolved = root.resolve()
    stats = WalkStats(files=[], relatives=[])
    total_bytes = 0
    for dirpath, dirnames, filenames in os.walk(resolved, followlinks=False):
        kept: list[str] = []
        for name in sorted(dirnames):
            if name.lower() in SKIP_DIR_NAMES:
                continue
            if (Path(dirpath) / name).is_symlink():
                stats.skipped_symlink += 1
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            if len(stats.files) >= MAX_SOURCE_FILES or total_bytes >= MAX_TOTAL_SOURCE_BYTES:
                stats.truncated = True
                return stats
            path = Path(dirpath) / name
            if not _is_source_candidate(path):
                continue
            if path.is_symlink():
                stats.skipped_symlink += 1
                continue
            if not path.is_file():
                continue
            try:
                size = path.stat().st_size
            except OSError:
                stats.skipped_unreadable += 1
                continue
            if size > MAX_SOURCE_FILE_BYTES:
                stats.skipped_large += 1
                continue
            if total_bytes + size > MAX_TOTAL_SOURCE_BYTES:
                stats.truncated = True
                return stats
            try:
                data = path.read_bytes()
            except OSError:
                stats.skipped_unreadable += 1
                continue
            if b"\x00" in data or data.startswith(b"bplist"):
                stats.skipped_binary += 1
                continue
            try:
                data.decode("utf-8")
            except UnicodeDecodeError:
                stats.skipped_binary += 1
                continue
            total_bytes += len(data)
            stats.files.append(path)
            stats.relatives.append(path.relative_to(resolved).as_posix())
    return stats


def read_source_text(path: Path) -> str | None:
    """Read a walked file as UTF-8, or return None when it is no longer text."""
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if len(data) > MAX_SOURCE_FILE_BYTES or b"\x00" in data or data.startswith(b"bplist"):
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.startswith("\ufeff"):
        text = text[1:]
    return text


def _looks_like_remote(text: str) -> bool:
    return "://" in text or text.startswith("git@") or "::" in text


def _is_source_candidate(path: Path) -> bool:
    name = path.name.lower()
    if name.startswith(".env") or name in KEY_FILENAMES:
        return True
    return path.suffix.lower() in SOURCE_EXTENSIONS
