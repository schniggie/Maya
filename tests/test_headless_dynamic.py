"""Device-free tests for the headless dynamic smoke and its CLI flag."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import CliRunner

from maya.main import cli
from maya.tools.emulator import SdkLayout
from maya.tools.headless_dynamic import (
    apply_process_diagnostics,
    attach_with_retry,
    judge_injection,
    run_headless_dynamic,
    validate_smoke_script,
)


def _sdk(tmp_path: Path) -> SdkLayout:
    return SdkLayout(
        root=tmp_path,
        emulator=tmp_path / "emulator",
        adb=tmp_path / "adb",
        avdmanager=tmp_path / "avdmanager",
        sdkmanager=tmp_path / "sdkmanager",
    )


def test_probe_companion_reports_unavailable_when_nothing_listens() -> None:
    from maya.tools.headless_dynamic import probe_companion

    def runner(argv, timeout, input_text=None):
        assert argv[-2:] == ["tcp:9999", "tcp:9999"]
        return {"stdout": "", "stderr": "", "exit_code": 0}

    result = probe_companion("emulator-5554", Path("adb"), runner=runner)
    assert result["available"] is False
    assert result["status"] == "unavailable"


def test_smoke_script_allowlist() -> None:
    assert validate_smoke_script("enumerate/loaded_classes") is None
    assert validate_smoke_script("enumerate/class_methods.js") is None
    rejected = validate_smoke_script("exploit/webview_rce")
    assert rejected is not None
    assert "enumerate/" in rejected["error"]
    assert validate_smoke_script("../enumerate/loaded_classes") is not None


def test_exploit_script_does_not_touch_the_emulator(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.find_sdk",
        lambda *_args, **_kwargs: pytest.fail("sdk lookup"),
    )
    result = run_headless_dynamic(str(tmp_path / "missing.apk"), script="exploit/webview_rce")
    assert result["status"] == "error"
    assert "enumerate/" in result["error"]


_READY = '{"tag": "loaded_classes", "event": "ready", "data": {"script": "loaded_classes"}}'


def test_judge_injection() -> None:
    assert judge_injection({"exit_code": 0, "stdout": "class", "stderr": ""})["status"] == "ok"
    timed = judge_injection({"exit_code": None, "timed_out": True, "stdout": "{type: class}", "stderr": ""})
    assert timed["status"] == "ok"
    missing = judge_injection({"missing_binary": True, "error": "missing binary: frida", "exit_code": None})
    assert missing["missing"] == "frida"
    refused = judge_injection({"exit_code": 1, "stdout": "", "stderr": "Failed to spawn: timeout"})
    assert refused["status"] == "error"
    assert refused["error"] == "frida-server was not ready"
    assert refused["step"] == "attach"
    # frida-tools 13.6.1 prints this for `frida -n` when get_process misses.
    # The spawn flag is still set, so the line says "Failed to spawn".
    hidden = judge_injection(
        {
            "exit_code": 1,
            "stdout": "Failed to spawn: unable to find process with name 'com.app.damnvulnerablebank'",
            "stderr": "",
        }
    )
    assert hidden["error"] == "process never appeared"
    assert hidden["step"] == "attach"
    assert hidden["failure"] == "never"
    assert "unable to find process" in hidden["detail"]
    crashed = judge_injection(
        {"exit_code": 1, "stdout": "Process crashed: signal 11 (SIGSEGV)", "stderr": ""},
        spawned=True,
    )
    assert crashed["error"] == "app launched but exited or crashed"
    assert crashed["step"] == "spawn"
    assert crashed["failure"] == "crashed"
    spawned_ok = judge_injection(
        {"exit_code": 0, "stdout": f"Spawned `com.example.app`. Resuming main thread!\n{_READY}\n", "stderr": ""},
        spawned=True,
    )
    assert spawned_ok["status"] == "ok"
    banner_only = judge_injection(
        {
            "exit_code": 0,
            "stdout": "Spawned `com.example.app`. Resuming main thread!",
            "stderr": "",
        },
        spawned=True,
    )
    assert banner_only["error"] == "enumerate script produced no output after spawn"
    assert banner_only["failure"] == "silent"
    quiet = judge_injection({"exit_code": None, "timed_out": True, "stdout": "", "stderr": ""})
    assert quiet["status"] == "error"
    assert quiet["step"] == "attach"


def test_diagnostics_distinguish_crash_absence_and_a_live_process() -> None:
    never = judge_injection(
        {
            "exit_code": 1,
            "stdout": "Failed to spawn: unable to find process with name 'com.example.app'",
            "stderr": "",
        },
        spawned=True,
    )
    absent = apply_process_diagnostics(never, {"pid": None, "log": ""})
    assert absent["error"] == "process never appeared"
    assert absent["process_state"] == "absent"
    assert "pidof does not see the process" in absent["detail"]

    crashed = apply_process_diagnostics(
        never,
        {
            "pid": None,
            "log": "E AndroidRuntime: FATAL EXCEPTION: main\nE AndroidRuntime: Process: com.example.app, PID: 9",
        },
    )
    assert crashed["error"] == "app launched but exited or crashed"
    assert crashed["process_state"] == "exited"
    assert "FATAL EXCEPTION" in crashed["detail"]

    named = apply_process_diagnostics(never, {"pid": "321", "log": ""})
    assert named["error"] == "process is running but Frida could not find it by name"
    assert named["process_state"] == "running"
    assert named["process_pid"] == "321"

    server = judge_injection(
        {"exit_code": 1, "stdout": "Unable to connect to remote frida-server", "stderr": ""},
        spawned=True,
    )
    unchanged = apply_process_diagnostics(server, {"pid": None, "log": "E AndroidRuntime: FATAL EXCEPTION: main"})
    assert unchanged["error"] == "frida-server was not ready"
    assert "FATAL EXCEPTION" not in (unchanged.get("detail") or "")


class _EventLog(list):
    def __init__(self) -> None:
        super().__init__()
        self.seen: dict[str, list] = {}


_INJECT_OK = {
    "exit_code": None,
    "timed_out": True,
    "stdout": '{"tag": "loaded_classes", "event": "ready", "data": {"script": "loaded_classes"}}',
    "stderr": "",
}


def _patch_smoke(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    *,
    boot: dict,
    install: dict | None = None,
    inject: dict | None = None,
    diagnostics: dict | None = None,
) -> _EventLog:
    events = _EventLog()
    sdk = _sdk(tmp_path)

    def record(name, result):
        def _call(*_args, **kwargs):
            events.append(name)
            events.seen.setdefault(name, []).append(kwargs)
            return result

        return _call

    monkeypatch.setattr(
        "maya.tools.headless_dynamic.find_sdk",
        lambda *_args, **_kwargs: {"status": "ok", "sdk": sdk},
    )
    monkeypatch.setattr("maya.tools.headless_dynamic.boot_emulator", record("boot", boot))
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.install_apk",
        record("install", install or {"status": "ok"}),
    )
    monkeypatch.setattr("maya.tools.headless_dynamic.device_abi", lambda *_args, **_kwargs: "x86_64")
    monkeypatch.setattr("maya.tools.headless_dynamic.installed_frida_version", lambda: None)
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.provision_frida_server",
        record("frida", {"status": "ok", "version": "16.7.19"}),
    )
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.probe_companion",
        lambda *_args, **_kwargs: {"status": "unavailable", "available": False, "error": "connection refused"},
    )
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.frida_run_named_script",
        record("inject", inject or dict(_INJECT_OK)),
    )
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.collect_app_diagnostics",
        record("diag", diagnostics or {"status": "ok", "pid": None, "log": ""}),
    )
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.teardown_emulator",
        record("down", {"status": "ok"}),
    )
    return events


def test_smoke_loads_enumerate_script_and_tears_down(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    image = "system-images;android-34;google_apis;x86_64"
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={
            "status": "ok",
            "serial": "emulator-5554",
            "started_by_us": True,
            "avd": "maya",
            "abi": "x86_64",
            "image": image,
            "reused": False,
        },
    )
    out = tmp_path / "out"
    result = run_headless_dynamic(
        str(apk),
        target="com.example.app",
        script="enumerate/loaded_classes",
        output_dir=str(out),
        env={},
        machine="x86_64",
    )
    assert result["status"] == "ok"
    assert result["script"] == "enumerate/loaded_classes"
    assert result["catalog_count"] >= 1
    assert result["script_bytes"] > 0
    assert result["companion"]["available"] is False
    assert result["torn_down"] is True
    assert result["frida_version"] == "16.7.19"
    assert "activity" not in result
    assert events.seen["install"][0]["package_name"] == "com.example.app"
    assert events.seen["frida"][0]["abi"] == "x86_64"
    assert events.seen["frida"][0]["version"] == "16.7.19"
    assert events.seen["inject"][0]["device_id"] == "emulator-5554"
    assert events.seen["inject"][0]["spawn"] is True
    assert "launch" not in events
    assert "wait" not in events
    assert "diag" not in events
    assert events[0] == "boot"
    assert "inject" in events
    assert events[-1] == "down"
    saved = (out / "emulator-smoke.json").read_text(encoding="utf-8")
    assert "enumerate/loaded_classes" in saved
    assert "ready" in saved


def test_install_failure_still_tears_down(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "x86_64"},
        install={"status": "error", "error": "adb install failed"},
    )
    result = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "out"), env={})
    assert result["status"] == "error"
    assert result["error"] == "adb install failed"
    assert events == ["boot", "install", "down"]
    assert result["torn_down"] is True


def test_boot_failure_does_not_teardown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "error", "error": "Android SDK not found", "missing": "sdk"},
    )
    result = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "out"), env={})
    assert result["missing"] == "sdk"
    assert events == ["boot"]


def test_keep_emulator_skips_teardown(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "x86_64", "image": "img"},
    )
    result = run_headless_dynamic(
        str(apk),
        target="com.example.app",
        keep=True,
        output_dir=str(tmp_path / "out"),
        env={},
    )
    assert result["status"] == "ok"
    assert result["torn_down"] is False
    assert "down" not in events


def test_smoke_prefers_the_device_abi_over_the_boot_fallback(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "arm64-v8a"},
    )
    monkeypatch.setattr("maya.tools.headless_dynamic.device_abi", lambda *_args, **_kwargs: "x86_64")
    result = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "out"), env={})
    assert result["status"] == "ok"
    assert events.seen["frida"][0]["abi"] == "x86_64"
    assert events.seen["frida"][0]["version"] == "16.7.19"

    events_fallback = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "x86_64"},
    )
    monkeypatch.setattr("maya.tools.headless_dynamic.device_abi", lambda *_args, **_kwargs: None)
    fallback = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "fallback"), env={})
    assert fallback["status"] == "ok"
    assert events_fallback.seen["frida"][0]["abi"] == "x86_64"


def test_smoke_reports_a_crash_from_logcat(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "x86_64"},
        inject={
            "exit_code": 1,
            "stdout": "Failed to spawn: unable to find process with name 'com.example.app'",
            "stderr": "",
        },
        diagnostics={
            "status": "ok",
            "pid": None,
            "log": "E AndroidRuntime: FATAL EXCEPTION: main\nE AndroidRuntime: Process: com.example.app, PID: 9",
        },
    )
    result = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "out"), env={})
    assert result["status"] == "error"
    assert result["step"] == "spawn"
    assert result["error"] == "app launched but exited or crashed"
    assert result["process_state"] == "exited"
    assert "FATAL EXCEPTION" in result["detail"]
    assert events.seen["inject"][0]["spawn"] is True
    assert "diag" in events


def test_smoke_reports_a_process_that_never_appeared(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "x86_64"},
        inject={
            "exit_code": 1,
            "stdout": "Failed to spawn: unable to find application with identifier 'com.example.app'",
            "stderr": "",
        },
        diagnostics={"status": "ok", "pid": None, "log": ""},
    )
    result = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "out"), env={})
    assert result["error"] == "process never appeared"
    assert result["process_state"] == "absent"
    assert result["step"] == "spawn"


def test_smoke_reports_frida_server_not_ready(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    events = _patch_smoke(
        monkeypatch,
        tmp_path,
        boot={"status": "ok", "serial": "emulator-5554", "started_by_us": True, "abi": "x86_64"},
        inject={
            "exit_code": 1,
            "stdout": "Failed to spawn: unable to connect to remote frida-server",
            "stderr": "",
        },
        diagnostics={
            "status": "ok",
            "pid": None,
            "log": "E AndroidRuntime: FATAL EXCEPTION: main\nE AndroidRuntime: Process: com.example.app",
        },
    )
    result = run_headless_dynamic(str(apk), target="com.example.app", output_dir=str(tmp_path / "out"), env={})
    assert result["error"] == "frida-server was not ready"
    assert result["step"] == "spawn"
    assert "FATAL EXCEPTION" not in (result.get("detail") or "")
    assert len(events.seen["inject"]) == 4


def test_attach_retries_a_missing_process_then_succeeds() -> None:
    calls: list[tuple[str | None, bool]] = []

    def run_script(
        package_name: str,
        script: str,
        timeout: str = "90",
        device_id: str | None = None,
        spawn: bool = False,
    ) -> dict:
        calls.append((device_id, spawn))
        if len(calls) == 1:
            return {
                "exit_code": 1,
                "stdout": f"Failed to spawn: unable to find process with name '{package_name}'",
                "stderr": "",
            }
        return {"exit_code": None, "timed_out": True, "stdout": "class com.example.Main", "stderr": ""}

    slept: list[float] = []
    attached = attach_with_retry(
        "com.example.app",
        "enumerate/loaded_classes",
        timeout=25,
        device_id="emulator-5554",
        attempts=3,
        sleep=slept.append,
        run_script=run_script,
    )
    assert attached["judged"]["status"] == "ok"
    assert attached["attempts"] == 2
    assert calls == [("emulator-5554", False), ("emulator-5554", False)]
    assert slept == [0.5]


def test_spawn_retries_only_a_server_miss() -> None:
    calls: list[str] = []

    def run_script(
        package_name: str,
        script: str,
        timeout: str = "90",
        device_id: str | None = None,
        spawn: bool = False,
    ) -> dict:
        assert spawn is True
        calls.append(package_name)
        if len(calls) == 1:
            return {"exit_code": 1, "stdout": "Unable to connect to remote frida-server", "stderr": ""}
        return {"exit_code": 0, "stdout": _READY, "stderr": ""}

    slept: list[float] = []
    attached = attach_with_retry(
        "com.example.app",
        "enumerate/loaded_classes",
        timeout=25,
        device_id="emulator-5554",
        spawn=True,
        attempts=3,
        sleep=slept.append,
        run_script=run_script,
    )
    assert attached["judged"]["status"] == "ok"
    assert attached["attempts"] == 2
    assert slept == [0.5]

    crashed_calls: list[int] = []

    def crashed(
        package_name: str,
        script: str,
        timeout: str = "90",
        device_id: str | None = None,
        spawn: bool = False,
    ) -> dict:
        crashed_calls.append(1)
        return {"exit_code": 1, "stdout": "Process terminated", "stderr": ""}

    refused = attach_with_retry(
        "com.example.app",
        "enumerate/loaded_classes",
        timeout=25,
        spawn=True,
        attempts=4,
        sleep=lambda _seconds: pytest.fail("crash is not retried"),
        run_script=crashed,
    )
    assert refused["attempts"] == 1
    assert refused["judged"]["error"] == "app launched but exited or crashed"
    assert crashed_calls == [1]


def test_cli_help_lists_emulator_and_rejects_static_only(tmp_path: Path) -> None:
    runner = CliRunner()
    help_result = runner.invoke(cli, ["--help"])
    assert help_result.exit_code == 0
    assert "--emulator" in help_result.output
    assert "--static-only" in help_result.output
    assert "enumerate/loaded_classes" in help_result.output
    assert "--avd-abi" in help_result.output

    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    conflict = runner.invoke(cli, ["--emulator", "--static-only", "-p", str(apk)])
    assert conflict.exit_code != 0
    assert "separate paths" in conflict.output


def test_cli_emulator_runs_smoke(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict = {}

    def fake(package: str, **kwargs):
        seen["package"] = package
        seen.update(kwargs)
        return {
            "status": "ok",
            "serial": "emulator-5554",
            "package_name": "com.example.app",
            "image": "system-images;android-34;google_apis;x86_64",
            "frida_version": "16.7.19",
            "frida_source": "pin",
            "script": kwargs["script"],
            "catalog_count": 5,
            "companion": {"available": False},
            "output_dir": str(tmp_path / "out"),
        }

    monkeypatch.setattr("maya.tools.headless_dynamic.run_headless_dynamic", fake)
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    result = CliRunner().invoke(
        cli,
        ["--emulator", "-p", str(apk), "--avd-abi", "x86_64", "--smoke-script", "enumerate/class_methods"],
    )
    assert result.exit_code == 0, result.output
    assert seen["abi"] == "x86_64"
    assert seen["script"] == "enumerate/class_methods"
    assert "serial: emulator-5554" in result.output
    assert "companion: unavailable" in result.output


def test_cli_emulator_failure_exits_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(
        "maya.tools.headless_dynamic.run_headless_dynamic",
        lambda *_args, **_kwargs: {"status": "error", "error": "adb root is unavailable", "missing": "root"},
    )
    apk = tmp_path / "app.apk"
    apk.write_bytes(b"PK")
    result = CliRunner().invoke(cli, ["--emulator", "-p", str(apk)])
    assert result.exit_code == 2
    assert "adb root is unavailable" in result.output

    monkeypatch.setattr(
        "maya.tools.headless_dynamic.run_headless_dynamic",
        lambda *_args, **_kwargs: {
            "status": "error",
            "error": "process never appeared",
            "detail": "Failed to spawn: unable to find process with name 'com.example.app'",
            "step": "spawn",
        },
    )
    detailed = CliRunner().invoke(cli, ["--emulator", "-p", str(apk)])
    assert detailed.exit_code == 2
    assert "process never appeared" in detailed.output
    assert "unable to find process" in detailed.output
