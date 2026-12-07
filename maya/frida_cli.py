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
# Seconds added on top of the quiet hold so a spawned client can connect and exit
# before the subprocess timeout kills it.
SPAWN_CONNECT_GRACE_SECONDS = 15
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


def quiet_hold_seconds(timeout_seconds: int) -> int:
    """How long ``frida -q -t`` stays open after a spawn.

    ``-q`` with no ``-t`` exits as soon as ``-l`` has been loaded. A spawned
    process is still suspended then, so ``Java.perform`` has not run.
    """
    return max(1, int(timeout_seconds))


def script_subprocess_timeout(timeout_seconds: int, *, spawn: bool) -> int:
    """Subprocess budget. A spawn adds a short connect-and-exit grace past ``-t``."""
    hold = max(1, int(timeout_seconds))
    if spawn:
        return hold + SPAWN_CONNECT_GRACE_SECONDS
    return hold


def frida_script_command(
    package_name: str,
    script_path: str,
    *,
    host: str | None = None,
    device_id: str | None = None,
    spawn: bool = False,
    quiet_seconds: int | None = None,
) -> list[str]:
    """Load one script against ``package_name``.

    ``spawn`` selects ``-f``: Frida starts the app suspended, loads the script,
    and resumes. The default ``-n`` attaches to a process that is already running.
    ``host`` selects ``-H``. ``device_id`` selects ``-D`` (one adb serial, including
    an emulator). Otherwise the command uses ``-U``. An empty host stays on the
    device id or USB. A device id that is not a single token is ignored.

    ``quiet_seconds`` adds ``-t``. frida-tools 13.6.1 quits quiet mode immediately
    when ``-t`` is omitted, which is before a spawned VM runs ``Java.perform``.
    """
    selector = "-f" if spawn else "-n"
    if host:
        target = ["-H", host, selector, package_name]
    elif device_id and _DEVICE_ID_RE.fullmatch(device_id):
        target = ["-D", device_id, selector, package_name]
    else:
        target = ["-U", selector, package_name]
    flags = script_load_flags(frida_cli_version())
    if quiet_seconds is not None and int(quiet_seconds) > 0:
        flags.extend(["-t", str(int(quiet_seconds))])
    return ["frida", *target, "-l", script_path, *flags]
