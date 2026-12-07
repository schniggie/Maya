"""Build ``frida`` CLI argv that stays valid on Frida 16 and on older clients.

Frida 16.0.0 shipped with frida-tools 12.0.0 and removed ``--no-pause``.
The CLI resumes a spawned process by default, and the old flag is an
unrecognized argument that exits 2 before a script loads. Clients older
than 16 still pause on spawn unless ``--no-pause`` is set. The operations
guide still describes that 15.x behavior, so the flag stays for those
versions.

``frida --version`` prints ``frida.__version__`` (the core, such as
``16.7.19``), not the ``frida-tools`` package version. When that probe
fails, the flag is omitted: the dynamic extra pins 16.7.19, and an
unknown client must not be killed by an unrecognized argument.

This module is stdlib-only so the sandbox tool server can import it
without loading the tool registry.
"""

from __future__ import annotations

import re
import subprocess
from functools import lru_cache

NO_PAUSE_REMOVED_IN = 16
_VERSION_TIMEOUT_SECONDS = 8
_VERSION_LINE = re.compile(r"(?:frida\s+)?(\d+)\.(\d+)(?:\.(\d+))?(?:[.-].*)?", re.IGNORECASE)
_DEVICE_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,80}$")


def parse_frida_cli_version(text: str) -> tuple[int, int, int] | None:
    """Parse ``frida --version`` output. ``None`` when it is not a version line."""
    line = ""
    for raw in text.splitlines():
        stripped = raw.strip()
        if stripped:
            line = stripped
            break
    if not line:
        return None
    match = _VERSION_LINE.fullmatch(line)
    if match is None:
        return None
    patch = int(match.group(3) or 0)
    return (int(match.group(1)), int(match.group(2)), patch)


@lru_cache(maxsize=1)
def frida_cli_version() -> tuple[int, int, int] | None:
    """Major, minor, and patch from ``frida --version``, or ``None`` if it cannot be read."""
    try:
        proc = subprocess.run(
            ["frida", "--version"],
            text=True,
            capture_output=True,
            timeout=_VERSION_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return parse_frida_cli_version(f"{proc.stdout or ''}\n{proc.stderr or ''}")


def script_load_flags(version: tuple[int, int, int] | None) -> list[str]:
    """Flags that follow ``-l SCRIPT``.

    ``--no-pause`` is included only for a known CLI older than 16.
    """
    flags: list[str] = []
    if version is not None and version[0] < NO_PAUSE_REMOVED_IN:
        flags.append("--no-pause")
    flags.append("-q")
    return flags


def frida_script_command(
    package_name: str,
    script_path: str,
    *,
    host: str | None = None,
    device_id: str | None = None,
) -> list[str]:
    """Attach to ``package_name`` and load one script.

    ``host`` selects ``-H`` (remote). ``device_id`` selects ``-D`` (one adb serial,
    including an emulator). Otherwise the command uses ``-U`` (USB). An empty host
    stays on the device id or USB. A device id that is not a single token is ignored.
    """
    if host:
        target = ["-H", host, "-n", package_name]
    elif device_id and _DEVICE_ID_RE.fullmatch(device_id):
        target = ["-D", device_id, "-n", package_name]
    else:
        target = ["-U", "-n", package_name]
    return ["frida", *target, "-l", script_path, *script_load_flags(frida_cli_version())]
