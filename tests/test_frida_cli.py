"""Version gate for the Frida CLI ``--no-pause`` flag.

Subprocess is mocked. These tests do not need a device or a Frida install.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

from maya.frida_cli import (
    frida_cli_version,
    frida_script_command,
    parse_frida_cli_version,
    quiet_hold_seconds,
    script_load_flags,
    script_subprocess_timeout,
)
from maya.runtime.tool_server import FridaSessionManager
from maya.tools.compliance_tool import _frida_cmd
from maya.tools.frida_tool import frida_run_script

PACKAGE = "com.example.app"
SCRIPT = "console.log('fixture');"


@pytest.fixture(autouse=True)
def _clear_version_cache() -> Iterator[None]:
    frida_cli_version.cache_clear()
    yield
    frida_cli_version.cache_clear()


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("16.7.19\n", (16, 7, 19)),
        ("15.2.2", (15, 2, 2)),
        ("16.0.0", (16, 0, 0)),
        ("16.7.19.dev0", (16, 7, 19)),
        ("16.0.1-dev.7", (16, 0, 1)),
        ("Frida 15.1.28", (15, 1, 28)),
        ("17.0.0", (17, 0, 0)),
        ("16.7", (16, 7, 0)),
        ("", None),
        ("not a version", None),
        ("16", None),
        ("usage: frida [options] target\n", None),
    ],
)
def test_parse_frida_cli_version(text: str, expected: tuple[int, int, int] | None) -> None:
    assert parse_frida_cli_version(text) == expected


@pytest.mark.parametrize(
    ("version", "flags"),
    [
        ((15, 2, 2), ["--no-pause", "-q"]),
        ((15, 99, 0), ["--no-pause", "-q"]),
        ((16, 0, 0), ["-q"]),
        ((16, 7, 19), ["-q"]),
        ((17, 0, 0), ["-q"]),
        (None, ["-q"]),
    ],
)
def test_script_load_flags_gate_no_pause(version: tuple[int, int, int] | None, flags: list[str]) -> None:
    assert script_load_flags(version) == flags


def test_version_probe_reads_stdout_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[tuple[list[str], dict]] = []

    def fake_run(command, **kwargs):
        calls.append((list(command), kwargs))
        return subprocess.CompletedProcess(command, 0, "16.7.19\n", "")

    monkeypatch.setattr("maya.frida_cli.subprocess.run", fake_run)
    assert frida_cli_version() == (16, 7, 19)
    assert frida_cli_version() == (16, 7, 19)
    assert calls == [
        (
            ["frida", "--version"],
            {"text": True, "capture_output": True, "timeout": 8, "check": False},
        )
    ]


def test_version_probe_reads_stderr_when_stdout_is_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "", "15.2.2\n")

    monkeypatch.setattr("maya.frida_cli.subprocess.run", fake_run)
    assert frida_cli_version() == (15, 2, 2)


@pytest.mark.parametrize(
    "exc",
    [
        FileNotFoundError(2, "No such file or directory", "frida"),
        subprocess.TimeoutExpired(["frida", "--version"], 8),
    ],
)
def test_version_probe_errors_omit_the_flag(monkeypatch: pytest.MonkeyPatch, exc: BaseException) -> None:
    def fake_run(command, **kwargs):
        raise exc

    monkeypatch.setattr("maya.frida_cli.subprocess.run", fake_run)
    assert frida_cli_version() is None
    assert "--no-pause" not in frida_script_command(PACKAGE, "hook.js")


def test_version_probe_nonzero_exit_omits_the_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **kwargs):
        return subprocess.CompletedProcess(command, 2, "16.7.19\n", "frida: error")

    monkeypatch.setattr("maya.frida_cli.subprocess.run", fake_run)
    assert frida_cli_version() is None
    assert frida_script_command(PACKAGE, "hook.js")[-1:] == ["-q"]


def test_script_command_uses_host_or_usb(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (16, 7, 19))
    assert frida_script_command(PACKAGE, "hook.js") == ["frida", "-U", "-n", PACKAGE, "-l", "hook.js", "-q"]
    assert frida_script_command(PACKAGE, "hook.js", host="") == [
        "frida",
        "-U",
        "-n",
        PACKAGE,
        "-l",
        "hook.js",
        "-q",
    ]
    assert frida_script_command(PACKAGE, "hook.js", host="10.0.0.8:27042") == [
        "frida",
        "-H",
        "10.0.0.8:27042",
        "-n",
        PACKAGE,
        "-l",
        "hook.js",
        "-q",
    ]
    assert frida_script_command(PACKAGE, "hook.js", device_id="emulator-5554") == [
        "frida",
        "-D",
        "emulator-5554",
        "-n",
        PACKAGE,
        "-l",
        "hook.js",
        "-q",
    ]
    assert frida_script_command(PACKAGE, "hook.js", host="10.0.0.8:27042", device_id="emulator-5554")[1] == "-H"

    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (15, 2, 2))
    assert frida_script_command(PACKAGE, "hook.js", host="10.0.0.8:27042")[-2:] == ["--no-pause", "-q"]


def test_spawn_command_uses_file_target_and_quiet_hold(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (16, 7, 19))
    assert quiet_hold_seconds(25) == 25
    assert script_subprocess_timeout(25, spawn=True) == 40
    assert script_subprocess_timeout(25, spawn=False) == 25
    spawned = frida_script_command(
        PACKAGE,
        "hook.js",
        device_id="emulator-5554",
        spawn=True,
        quiet_seconds=25,
    )
    assert spawned == ["frida", "-D", "emulator-5554", "-f", PACKAGE, "-l", "hook.js", "-q", "-t", "25"]
    assert "-n" not in spawned

    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (15, 2, 2))
    legacy = frida_script_command(PACKAGE, "hook.js", spawn=True, quiet_seconds=8)
    assert legacy == ["frida", "-U", "-f", PACKAGE, "-l", "hook.js", "--no-pause", "-q", "-t", "8"]


def test_frida_run_script_gates_no_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(command, **kwargs):
        calls.append(list(command))
        script = Path(command[command.index("-l") + 1])
        assert script.read_text(encoding="utf-8") == SCRIPT
        return subprocess.CompletedProcess(command, 0, "script-ok", "")

    monkeypatch.setattr("maya.tools.proc.subprocess.run", fake_run)
    monkeypatch.delenv("FRIDA_HOST", raising=False)

    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (16, 7, 19))
    modern = frida_run_script(PACKAGE, SCRIPT, timeout="13")
    assert calls[0][0] == "frida"
    assert calls[0][-2:] == [modern["script_path"], "-q"]
    assert "--no-pause" not in calls[0]
    assert not Path(modern["script_path"]).exists()

    monkeypatch.setenv("FRIDA_HOST", "127.0.0.1:27042")
    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (15, 2, 2))
    legacy = frida_run_script(PACKAGE, SCRIPT, timeout="13")
    assert calls[1] == [
        "frida",
        "-H",
        "127.0.0.1:27042",
        "-n",
        PACKAGE,
        "-l",
        legacy["script_path"],
        "--no-pause",
        "-q",
    ]
    assert not Path(legacy["script_path"]).exists()

    monkeypatch.delenv("FRIDA_HOST", raising=False)
    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (16, 7, 19))
    spawned = frida_run_script(PACKAGE, SCRIPT, timeout="13", device_id="emulator-5554", spawn=True)
    assert calls[2] == [
        "frida",
        "-D",
        "emulator-5554",
        "-f",
        PACKAGE,
        "-l",
        spawned["script_path"],
        "-q",
        "-t",
        "13",
    ]
    assert not Path(spawned["script_path"]).exists()


def test_compliance_command_gates_no_pause(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    script = tmp_path / "fixture.js"
    script.write_text(SCRIPT, encoding="utf-8")
    monkeypatch.delenv("FRIDA_HOST", raising=False)

    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (16, 7, 19))
    assert _frida_cmd(PACKAGE, str(script)) == ["frida", "-U", "-n", PACKAGE, "-l", str(script), "-q"]

    monkeypatch.setenv("FRIDA_HOST", "10.0.0.9:27042")
    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (15, 1, 0))
    assert _frida_cmd(PACKAGE, str(script)) == [
        "frida",
        "-H",
        "10.0.0.9:27042",
        "-n",
        PACKAGE,
        "-l",
        str(script),
        "--no-pause",
        "-q",
    ]


def _cli_session(manager: FridaSessionManager) -> None:
    manager._sessions["agent"] = {"mode": "cli", "package_name": PACKAGE, "scripts": []}


def test_tool_server_gates_no_pause(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(command, **kwargs):
        calls.append(list(command))
        return subprocess.CompletedProcess(command, 0, "ok", "")

    monkeypatch.setattr("maya.runtime.tool_server.subprocess.run", fake_run)
    monkeypatch.delenv("FRIDA_HOST", raising=False)
    manager = FridaSessionManager()
    _cli_session(manager)

    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (16, 7, 19))
    modern = manager.run_script("agent", PACKAGE, SCRIPT)
    assert modern["mode"] == "cli"
    assert modern["exit_code"] == 0
    assert calls[0][:4] == ["frida", "-U", "-n", PACKAGE]
    assert calls[0][-1:] == ["-q"]
    assert "--no-pause" not in calls[0]

    monkeypatch.setenv("FRIDA_HOST", "10.0.0.8:27042")
    monkeypatch.setattr("maya.frida_cli.frida_cli_version", lambda: (15, 2, 2))
    legacy = manager.run_script("agent", PACKAGE, SCRIPT)
    assert legacy["exit_code"] == 0
    assert calls[1][:5] == ["frida", "-H", "10.0.0.8:27042", "-n", PACKAGE]
    assert calls[1][-2:] == ["--no-pause", "-q"]
