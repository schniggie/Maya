"""Device-free tests for headless emulator orchestration.

No Android SDK, emulator, or frida-server is required. Live boot is marked
integration and skips unless MAYA_EMULATOR_INTEGRATION=1.
"""

from __future__ import annotations

import lzma
import os
import sys
from pathlib import Path

import pytest

from maya.tools.emulator import (
    EmulatorConfig,
    SdkLayout,
    avd_names,
    boot_completed,
    boot_emulator,
    build_config,
    collect_app_diagnostics,
    crash_log_excerpt,
    default_abi,
    device_abi,
    emulator_argv,
    emulator_down,
    emulator_up,
    ensure_avd_home,
    find_sdk,
    install_apk,
    launch_package,
    main,
    package_process_pid,
    parse_adb_devices,
    parse_package_dump_launcher,
    parse_resolve_activity,
    resolve_avd_home,
    run_command,
    spawn_emulator,
    system_image_dir,
    wait_for_boot,
    wait_for_package_process,
)
from maya.tools.frida_server import (
    DETACHED_START,
    PINNED_FRIDA_VERSION,
    download_file,
    ensure_frida_binary,
    exact_version,
    extract_xz,
    frida_server_asset,
    frida_server_listening,
    frida_server_running,
    provision_frida_server,
    read_server_version,
    resolve_frida_version,
    root_available,
)


def _ok(stdout: str = "", code: int = 0) -> dict:
    return {"stdout": stdout, "stderr": "", "exit_code": code}


def _sdk(root: Path) -> SdkLayout:
    emulator = root / "emulator" / "emulator"
    adb = root / "platform-tools" / "adb"
    avdmanager = root / "cmdline-tools" / "latest" / "bin" / "avdmanager"
    sdkmanager = root / "cmdline-tools" / "latest" / "bin" / "sdkmanager"
    for path in (emulator, adb, avdmanager, sdkmanager):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("#!/bin/sh\n", encoding="utf-8")
    return SdkLayout(root=root, emulator=emulator, adb=adb, avdmanager=avdmanager, sdkmanager=sdkmanager)


def test_default_abi_matches_host_and_apple_silicon() -> None:
    assert default_abi("x86_64") == ("x86_64", None)
    assert default_abi("amd64") == ("x86_64", None)
    assert default_abi("arm64") == ("arm64-v8a", None)
    assert default_abi("aarch64") == ("arm64-v8a", None)
    abi, problem = default_abi("riscv64")
    assert abi is None
    assert problem is not None
    assert problem["missing"] == "abi"
    assert "MAYA_AVD_ABI" in problem["error"]


def test_build_config_defaults_and_env_overrides() -> None:
    config, problem = build_config({}, machine="x86_64")
    assert problem is None
    assert config is not None
    assert config.api == 34
    assert config.abi == "x86_64"
    assert config.device == "pixel_6"
    assert config.name == "maya"
    assert config.port == 5554
    assert config.system_image() == "system-images;android-34;google_apis;x86_64"
    assert config.serial() == "emulator-5554"

    overridden, problem = build_config(
        {"MAYA_AVD_API": "33", "MAYA_AVD_ABI": "arm64-v8a", "MAYA_AVD_DEVICE": "pixel_5", "MAYA_AVD_NAME": "lab"},
        machine="x86_64",
    )
    assert problem is None
    assert overridden is not None
    assert (overridden.api, overridden.abi, overridden.device, overridden.name) == (33, "arm64-v8a", "pixel_5", "lab")

    flagged, problem = build_config({"MAYA_AVD_API": "33"}, api=35, abi="x86", machine="x86_64")
    assert problem is None
    assert flagged is not None
    assert flagged.api == 35
    assert flagged.abi == "x86"


@pytest.mark.parametrize(
    ("env", "kwargs"),
    [
        ({"MAYA_AVD_ABI": "mips"}, {}),
        ({"MAYA_AVD_API": "nope"}, {}),
        ({"MAYA_AVD_API": "15"}, {}),
        ({"MAYA_AVD_PORT": "5555"}, {}),
        ({"MAYA_AVD_NAME": "../maya"}, {}),
        ({"MAYA_AVD_IMAGE_TAG": "playstore"}, {}),
    ],
)
def test_build_config_rejects_bad_values(env: dict, kwargs: dict) -> None:
    config, problem = build_config(env, machine="x86_64", **kwargs)
    assert config is None
    assert problem is not None
    assert problem["status"] == "error"
    assert problem["error"]


def test_emulator_argv_is_headless() -> None:
    config = EmulatorConfig()
    argv = emulator_argv(Path("/sdk/emulator/emulator"), config)
    assert argv[:5] == ["/sdk/emulator/emulator", "-avd", "maya", "-port", "5554"]
    assert "-no-window" in argv
    assert "-no-audio" in argv
    assert argv[argv.index("-gpu") + 1] == "swiftshader_indirect"
    assert "-no-boot-anim" in argv


def test_boot_and_device_parsers() -> None:
    assert boot_completed("1\r\n")
    assert boot_completed(" 1 ")
    assert not boot_completed("0")
    assert not boot_completed("")
    devices = parse_adb_devices("List of devices attached\nemulator-5554\tdevice\nusb-serial\toffline\n")
    assert devices == [
        {"serial": "emulator-5554", "state": "device"},
        {"serial": "usb-serial", "state": "offline"},
    ]
    assert avd_names("Available Android Virtual Devices:\n    Name: maya\n    Name: other\n") == {"maya", "other"}


def test_find_sdk_under_android_home(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    _sdk(root)
    found = find_sdk({"ANDROID_HOME": str(root)}, which=lambda _name: None, home=tmp_path, system_roots=())
    assert found["status"] == "ok"
    assert found["sdk"].emulator == root / "emulator" / "emulator"
    assert found["sdk"].adb == root / "platform-tools" / "adb"
    assert found["sdk"].avdmanager == root / "cmdline-tools" / "latest" / "bin" / "avdmanager"


def test_find_sdk_missing_home_is_an_error(tmp_path: Path) -> None:
    missing = tmp_path / "no-sdk"
    result = find_sdk({"ANDROID_HOME": str(missing)}, which=lambda _name: None, home=tmp_path, system_roots=())
    assert result["status"] == "error"
    assert result["missing"] == "sdk"
    assert "ANDROID_HOME does not exist" in result["error"]
    assert "emulator" in result["error"]


def test_find_sdk_missing_emulator_binary(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    layout = _sdk(root)
    layout.emulator.unlink()
    result = find_sdk({"ANDROID_SDK_ROOT": str(root)}, which=lambda _name: None, home=tmp_path, system_roots=())
    assert result["status"] == "error"
    assert result["missing"] == "emulator"
    assert "sdkmanager" in result["error"]


def test_find_sdk_absent_without_env(tmp_path: Path) -> None:
    result = find_sdk({}, which=lambda _name: None, home=tmp_path / "empty-home", system_roots=())
    assert result["status"] == "error"
    assert result["missing"] == "sdk"
    assert "ANDROID_HOME" in result["error"]


def test_find_sdk_uses_path_when_home_is_unset(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    layout = _sdk(root)
    tools = {
        "emulator": str(layout.emulator),
        "adb": str(layout.adb),
        "avdmanager": str(layout.avdmanager),
        "sdkmanager": str(layout.sdkmanager),
    }
    result = find_sdk({}, which=tools.get, home=tmp_path / "empty-home", system_roots=())
    assert result["status"] == "ok"
    assert result["sdk"].root == root
    assert result["sdk"].adb == layout.adb


def test_wait_for_boot_succeeds_and_times_out() -> None:
    clock = {"now": 0.0}

    def monotonic() -> float:
        return clock["now"]

    def sleep(seconds: float) -> None:
        clock["now"] += seconds

    outputs = iter(["0\n", "1\r\n"])

    def runner(argv, timeout, input_text=None):
        assert argv[-2:] == ["getprop", "sys.boot_completed"]
        return _ok(next(outputs))

    ready = wait_for_boot(
        "emulator-5554",
        Path("adb"),
        timeout=10,
        runner=runner,
        sleep=sleep,
        monotonic=monotonic,
    )
    assert ready["status"] == "ok"

    def stalled(argv, timeout, input_text=None):
        return _ok("")

    clock["now"] = 0.0
    timed = wait_for_boot(
        "emulator-5554",
        Path("adb"),
        timeout=5,
        runner=stalled,
        sleep=sleep,
        monotonic=monotonic,
        poll_interval=2,
    )
    assert timed["status"] == "error"
    assert timed["timed_out"] is True
    assert "sys.boot_completed" in timed["error"]


def test_boot_reports_missing_system_image_without_spawning(tmp_path: Path) -> None:
    sdk = _sdk(tmp_path / "sdk")

    def runner(argv, timeout, input_text=None):
        if argv[-1] == "start-server":
            return _ok()
        if argv[-1] == "devices":
            return _ok("List of devices attached\n")
        raise AssertionError(argv)

    def spawn(argv, log_path):
        raise AssertionError("emulator should not start without a system image")

    config, problem = build_config({}, abi="x86_64", machine="x86_64")
    assert problem is None and config is not None
    result = boot_emulator(config, sdk, runner=runner, spawn=spawn, output_dir=tmp_path)
    assert result["status"] == "error"
    assert result["missing"] == "system-image"
    assert result["image"] == config.system_image()
    assert not system_image_dir(sdk.root, config).exists()  # type: ignore[arg-type]


def test_boot_reuses_an_already_booted_emulator(tmp_path: Path) -> None:
    sdk = _sdk(tmp_path / "sdk")

    def runner(argv, timeout, input_text=None):
        if argv[-1] == "start-server":
            return _ok()
        if argv[-1] == "devices":
            return _ok("List of devices attached\nemulator-5554\tdevice\n")
        if argv[-1] == "sys.boot_completed":
            return _ok("1\n")
        raise AssertionError(argv)

    config, _problem = build_config({}, abi="x86_64", machine="x86_64")
    assert config is not None
    result = boot_emulator(
        config,
        sdk,
        runner=runner,
        spawn=lambda *_args, **_kwargs: pytest.fail("spawned"),
        output_dir=tmp_path,
    )
    assert result["status"] == "ok"
    assert result["reused"] is True
    assert result["started_by_us"] is False
    assert result["serial"] == "emulator-5554"
    assert "process" not in result


def test_boot_creates_the_avd_and_starts_headless(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    sdk = _sdk(root)
    config, problem = build_config({}, abi="x86_64", machine="x86_64")
    assert problem is None and config is not None
    system_image_dir(root, config).mkdir(parents=True)
    spawned: dict[str, list[str]] = {}

    seen_env: list[dict[str, str]] = []

    def runner(argv, timeout, input_text=None, env=None):
        if argv[-1] == "start-server":
            return _ok()
        if argv[-1] == "devices":
            return _ok("List of devices attached\n")
        if argv[-2:] == ["list", "avd"]:
            seen_env.append(dict(env or {}))
            return _ok("Available Android Virtual Devices:\n")
        if "create" in argv:
            seen_env.append(dict(env or {}))
            assert input_text == "no\n"
            assert config.system_image() in argv
            assert config.device in argv
            return _ok()
        if argv[-1] == "wait-for-device":
            assert argv[1:3] == ["-s", "emulator-5554"]
            return _ok()
        if argv[-1] == "sys.boot_completed":
            return _ok("1\n")
        raise AssertionError(argv)

    class _Alive:
        pid = 4242

        def poll(self):
            return None

    def spawn(argv, log_path, env=None):
        spawned["argv"] = list(argv)
        spawned["env"] = dict(env or {})
        log_path.write_text("", encoding="utf-8")
        return {"status": "ok", "pid": 4242, "process": _Alive(), "log": str(log_path)}

    result = boot_emulator(
        config,
        sdk,
        runner=runner,
        spawn=spawn,
        sleep=lambda _seconds: None,
        output_dir=tmp_path,
        env={"XDG_CONFIG_HOME": str(tmp_path / "xdg")},
        home=tmp_path / "home",
    )
    assert result["status"] == "ok"
    assert result["started_by_us"] is True
    assert result["reused"] is False
    assert "-no-window" in spawned["argv"]
    assert "-no-audio" in spawned["argv"]
    assert spawned["argv"][spawned["argv"].index("-gpu") + 1] == "swiftshader_indirect"
    avd_home = (tmp_path / "home" / ".android" / "avd").resolve()
    assert result["avd_home"] == str(avd_home)
    assert avd_home.is_dir()
    assert seen_env
    assert all(item["ANDROID_AVD_HOME"] == str(avd_home) for item in seen_env)
    assert spawned["env"]["ANDROID_AVD_HOME"] == str(avd_home)
    assert not (tmp_path / "xdg" / ".android").exists()


def test_boot_reports_an_emulator_that_exits_immediately(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    sdk = _sdk(root)
    config, problem = build_config({}, abi="x86_64", machine="x86_64")
    assert config is not None and problem is None
    system_image_dir(root, config).mkdir(parents=True)

    def runner(argv, timeout, input_text=None, env=None):
        if argv[-1] == "start-server" or argv[-1] == "devices":
            return _ok("List of devices attached\n" if argv[-1] == "devices" else "")
        if argv[-2:] == ["list", "avd"]:
            assert env is not None
            assert Path(env["ANDROID_AVD_HOME"]).is_dir()
            return _ok("    Name: maya\n")
        raise AssertionError(argv)

    class _Dead:
        pid = 7

        def poll(self):
            return 1

        def wait(self, timeout=None):
            return 1

        def terminate(self):
            return None

        def kill(self):
            return None

    def spawn(argv, log_path, env=None):
        log_path.write_text("x86_64 emulation currently requires hardware acceleration\n", encoding="utf-8")
        return {"status": "ok", "pid": 7, "process": _Dead(), "log": str(log_path), "env": env}

    result = boot_emulator(
        config,
        sdk,
        runner=runner,
        spawn=spawn,
        sleep=lambda _seconds: None,
        output_dir=tmp_path,
        env={},
        home=tmp_path / "home",
    )
    assert result["status"] == "error"
    assert result["missing"] == "emulator"
    assert "hardware acceleration" in result["detail"]
    assert "/dev/kvm" in result["error"]


def _emulator_ini_dirs(env: dict[str, str], home: Path) -> list[Path]:
    """Search order printed by emulator 37.3: ANDROID_AVD_HOME, ANDROID_SDK_HOME/avd, HOME/.android/avd."""
    dirs: list[Path] = []
    explicit = env.get("ANDROID_AVD_HOME", "").strip()
    if explicit:
        dirs.append(Path(explicit))
    sdk_home = env.get("ANDROID_SDK_HOME", "").strip()
    if sdk_home:
        dirs.append(Path(sdk_home) / "avd")
    dirs.append(home / ".android" / "avd")
    return dirs


def _emulator_finds_avd(name: str, env: dict[str, str], home: Path) -> bool:
    return any((directory / f"{name}.ini").is_file() for directory in _emulator_ini_dirs(env, home))


def test_resolve_avd_home_ignores_xdg_and_matches_emulator_search(tmp_path: Path) -> None:
    """The CI failure: avdmanager follows XDG_CONFIG_HOME, the emulator does not."""
    home = tmp_path / "home"
    xdg = tmp_path / "xdg"
    # cmdline-tools 22 keeps using this directory once it exists.
    (xdg / ".android").mkdir(parents=True)
    env = {"XDG_CONFIG_HOME": str(xdg), "HOME": str(home)}
    resolved = resolve_avd_home(env, home=home)
    assert resolved == (home / ".android" / "avd").resolve()
    created, problem = ensure_avd_home(env, home=home)
    assert problem is None
    assert created == resolved
    assert created is not None and created.is_dir()

    xdg_dir = xdg / ".android" / "avd"
    xdg_dir.mkdir(parents=True)
    (xdg_dir / "maya.ini").write_text("path=/xdg/maya.avd\n", encoding="utf-8")
    # Ini only under $XDG_CONFIG_HOME/.android/avd is what CI produced, and emulator 37 cannot see it.
    hidden = {"HOME": str(home), "XDG_CONFIG_HOME": str(xdg)}
    assert not _emulator_finds_avd("maya", hidden, home)

    (created / "maya.ini").write_text("path=/home/maya.avd\n", encoding="utf-8")
    visible = {"ANDROID_AVD_HOME": str(created), "HOME": str(home), "XDG_CONFIG_HOME": str(xdg)}
    assert _emulator_finds_avd("maya", visible, home)
    # The fallback directory is also on the emulator's default search path.
    assert _emulator_finds_avd("maya", {"HOME": str(home)}, home)


def test_resolve_avd_home_honors_explicit_override_and_user_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom = tmp_path / "custom"
    user = tmp_path / "user-android"
    xdg = str(tmp_path / "xdg")
    explicit = resolve_avd_home(
        {"ANDROID_AVD_HOME": str(custom), "ANDROID_USER_HOME": str(user), "XDG_CONFIG_HOME": xdg},
        home=tmp_path / "home",
    )
    assert explicit == custom.resolve()
    from_user = resolve_avd_home(
        {"ANDROID_USER_HOME": str(user), "XDG_CONFIG_HOME": xdg},
        home=tmp_path / "home",
    )
    assert from_user == (user / "avd").resolve()

    monkeypatch.setenv("HOME", str(tmp_path))
    expanded = resolve_avd_home({"ANDROID_AVD_HOME": "~/avds"}, home=tmp_path / "ignored")
    assert expanded == (tmp_path / "avds").resolve()


def test_boot_reports_an_unusable_avd_home_without_raising(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    sdk = _sdk(root)
    config, problem = build_config({}, abi="x86_64", machine="x86_64")
    assert config is not None and problem is None
    system_image_dir(root, config).mkdir(parents=True)
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")

    def runner(argv, timeout, input_text=None, env=None):
        if argv[-1] == "start-server":
            return _ok()
        if argv[-1] == "devices":
            return _ok("List of devices attached\n")
        raise AssertionError(argv)

    result = boot_emulator(
        config,
        sdk,
        runner=runner,
        spawn=lambda *_args, **_kwargs: pytest.fail("spawned"),
        env={"ANDROID_AVD_HOME": str(blocker)},
        home=tmp_path / "home",
    )
    assert result["status"] == "error"
    assert result["missing"] == "avd-home"
    assert "not-a-directory" in result["error"]


def test_unknown_avd_log_is_not_reported_as_missing_kvm(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    sdk = _sdk(root)
    config, problem = build_config({}, abi="x86_64", machine="x86_64")
    assert config is not None and problem is None
    system_image_dir(root, config).mkdir(parents=True)

    def runner(argv, timeout, input_text=None, env=None):
        if argv[-1] == "start-server" or argv[-1] == "devices":
            return _ok("List of devices attached\n" if argv[-1] == "devices" else "")
        if argv[-2:] == ["list", "avd"]:
            return _ok("    Name: maya\n")
        raise AssertionError(argv)

    class _Dead:
        pid = 9

        def poll(self):
            return 1

        def wait(self, timeout=None):
            return 1

        def terminate(self):
            return None

        def kill(self):
            return None

    def spawn(argv, log_path, env=None):
        log_path.write_text(
            "ERROR        | Unknown AVD name [maya], use -list-avds to see valid list.\n"
            "ERROR        | HOME is defined but there is no file maya.ini in $HOME/.android/avd\n",
            encoding="utf-8",
        )
        return {"status": "ok", "pid": 9, "process": _Dead(), "log": str(log_path)}

    result = boot_emulator(
        config,
        sdk,
        runner=runner,
        spawn=spawn,
        sleep=lambda _seconds: None,
        output_dir=tmp_path,
        env={},
        home=tmp_path / "home",
    )
    assert result["status"] == "error"
    assert result["missing"] == "avd"
    assert "ANDROID_AVD_HOME" in result["error"]
    assert "/dev/kvm" not in result["error"]


def test_subprocess_env_reaches_avd_commands(tmp_path: Path) -> None:
    avd_home = tmp_path / "avd"
    script = tmp_path / "print_avd_home.py"
    script.write_text(
        "import os\nprint(os.environ.get('ANDROID_AVD_HOME', ''))\n",
        encoding="utf-8",
    )
    listed = run_command(
        [sys.executable, str(script)],
        timeout=20,
        env={"ANDROID_AVD_HOME": str(avd_home)},
    )
    assert listed["exit_code"] == 0
    assert listed["stdout"].strip() == str(avd_home)

    log_path = tmp_path / "emulator.log"
    spawned = spawn_emulator(
        [sys.executable, str(script)],
        log_path,
        env={"ANDROID_AVD_HOME": str(avd_home)},
    )
    process = spawned["process"]
    process.wait(timeout=20)
    assert log_path.read_text(encoding="utf-8").strip() == str(avd_home)


def test_emulator_down_uses_the_same_avd_home(tmp_path: Path) -> None:
    root = tmp_path / "sdk"
    layout = _sdk(root)
    tools = {
        "emulator": str(layout.emulator),
        "adb": str(layout.adb),
        "avdmanager": str(layout.avdmanager),
        "sdkmanager": str(layout.sdkmanager),
    }
    seen: dict[str, object] = {}

    def runner(argv, timeout, input_text=None, env=None):
        seen["argv"] = list(argv)
        seen["env"] = dict(env or {})
        return _ok()

    result = emulator_down(
        env={"XDG_CONFIG_HOME": str(tmp_path / "xdg")},
        home=tmp_path / "home",
        which=tools.get,
        runner=runner,
        system_roots=(),
        port=5554,
        name="maya",
    )
    assert result["status"] == "ok"
    avd_home = (tmp_path / "home" / ".android" / "avd").resolve()
    assert seen["env"]["ANDROID_AVD_HOME"] == str(avd_home)
    assert avd_home.is_dir()
    assert seen["argv"][-2:] == ["emu", "kill"]


def test_emulator_up_returns_sdk_error_without_raising(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        "maya.tools.emulator.find_sdk",
        lambda *_args, **_kwargs: {"status": "error", "error": "Android SDK not found", "missing": "sdk"},
    )
    result = emulator_up(env={}, abi="x86_64", machine="x86_64")
    assert result == {"status": "error", "error": "Android SDK not found", "missing": "sdk"}


def test_emulator_cli_missing_sdk_exits_2(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(
        "maya.tools.emulator.find_sdk",
        lambda *_args, **_kwargs: {"status": "error", "error": "Android SDK not found", "missing": "sdk"},
    )
    assert main(["status"]) == 2
    captured = capsys.readouterr()
    assert "Android SDK not found" in captured.err
    assert captured.out == ""


def test_frida_version_resolution_order() -> None:
    flagged = resolve_frida_version("16.7.19", installed="17.0.0", env={"MAYA_FRIDA_VERSION": "16.1.0"})
    assert flagged == {"status": "ok", "version": "16.7.19", "source": "flag"}

    from_env = resolve_frida_version(None, installed="17.0.0", env={"MAYA_FRIDA_VERSION": "16.5.9"})
    assert from_env["source"] == "env"
    assert from_env["version"] == "16.5.9"

    packaged = resolve_frida_version(None, installed="16.7.19.dev0", env={})
    assert packaged == {"status": "ok", "version": "16.7.19", "source": "package"}

    pinned = resolve_frida_version(None, installed=None, env={})
    assert pinned == {"status": "ok", "version": PINNED_FRIDA_VERSION, "source": "pin"}

    rejected = resolve_frida_version("16.7.19/../../evil", env={})
    assert rejected["status"] == "error"
    assert exact_version("16.7.19") == "16.7.19"
    assert exact_version("16.7") is None


def test_frida_server_asset_names_and_url() -> None:
    x86 = frida_server_asset("16.7.19", "x86_64")
    assert x86["asset"] == "frida-server-16.7.19-android-x86_64.xz"
    assert x86["url"] == ("https://github.com/frida/frida/releases/download/16.7.19/" + x86["asset"])
    arm = frida_server_asset("16.7.19", "arm64-v8a")
    assert arm["arch"] == "arm64"
    assert arm["asset"].endswith("-android-arm64.xz")
    assert frida_server_asset("16.7.19", "armeabi-v7a")["arch"] == "arm"
    assert frida_server_asset("16.7.19", "x86")["arch"] == "x86"
    bad = frida_server_asset("../16.7.19", "x86_64")
    assert bad["status"] == "error"
    assert "url" not in bad


def test_download_refuses_unexpected_host(tmp_path: Path) -> None:
    result = download_file("https://example.com/frida-server.xz", tmp_path / "server.xz")
    assert result["status"] == "error"
    assert "unexpected URL" in result["error"]
    assert not (tmp_path / "server.xz").exists()


def test_extract_xz_round_trip(tmp_path: Path) -> None:
    payload = b"\x7fELFfrida-server-fixture"
    archive = tmp_path / "frida-server.xz"
    archive.write_bytes(lzma.compress(payload))
    dest = tmp_path / "frida-server"
    result = extract_xz(archive, dest)
    assert result["status"] == "ok"
    assert dest.read_bytes() == payload
    assert dest.stat().st_mode & 0o111


def test_root_and_process_detection() -> None:
    assert root_available({"exit_code": 0, "stdout": "restarting adbd as root", "stderr": ""})
    assert not root_available({"exit_code": 1, "stdout": "", "stderr": "adbd cannot run as root in production builds"})
    assert root_available(
        {"exit_code": 1, "stdout": "", "stderr": "adbd cannot run as root in production builds"},
        {"stdout": "uid=0(root)", "exit_code": 0},
    )
    assert frida_server_running("4321\n")
    assert frida_server_running("root 4321 1 frida-server\n")
    assert not frida_server_running("grep frida-server\n")
    assert not frida_server_running("")


def test_provision_missing_adb_and_missing_root(tmp_path: Path) -> None:
    binary_dir = tmp_path / "16.7.19" / "x86_64"
    binary_dir.mkdir(parents=True)
    binary = binary_dir / "frida-server"
    binary.write_bytes(b"\x7fELF")

    def missing(argv, timeout, input_text=None):
        return {"error": "missing binary: adb", "missing_binary": True, "stdout": "", "stderr": "", "exit_code": None}

    absent = provision_frida_server(
        serial="emulator-5554",
        adb=Path("adb"),
        abi="x86_64",
        version="16.7.19",
        runner=missing,
        cache_dir=tmp_path,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert absent["status"] == "error"
    assert absent["missing"] == "adb"

    def no_root(argv, timeout, input_text=None):
        if argv[-1] == "root":
            return {"stdout": "", "stderr": "adbd cannot run as root in production builds", "exit_code": 1}
        if argv[-1] == "id":
            return _ok("uid=2000(shell) gid=2000(shell)")
        raise AssertionError(argv)

    denied = provision_frida_server(
        serial="emulator-5554",
        adb=Path("adb"),
        abi="x86_64",
        version="16.7.19",
        runner=no_root,
        cache_dir=tmp_path,
        sleep=lambda _seconds: None,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert denied["status"] == "error"
    assert denied["missing"] == "root"
    assert "google_apis" in denied["error"]


def _provision_runner(calls: list[list[str]], *, version: str = "16.7.19", pidof: str = "4321", tcp: str = ""):
    def runner(argv, timeout, input_text=None):
        calls.append(list(argv))
        if argv[-1] == "root":
            return _ok("restarting adbd as root")
        if argv[-1] == "id":
            return _ok("uid=0(root) gid=0(root)")
        if argv[-1] == "--version":
            return _ok(f"{version}\n")
        if argv[-1] == "pidof" or (len(argv) >= 2 and argv[-2] == "pidof"):
            return _ok(pidof)
        if "/proc/net/tcp" in argv:
            return _ok(tcp or "  0: 0100007F:69A2 00000000:0000 0A\n")
        return _ok()

    return runner


def test_device_abi_reads_getprop_not_the_host() -> None:
    seen: list[list[str]] = []

    def runner(argv, timeout, input_text=None):
        seen.append(list(argv))
        return _ok("x86_64\r\n")

    assert device_abi("emulator-5554", Path("adb"), runner=runner) == "x86_64"
    assert seen[0][-2:] == ["getprop", "ro.product.cpu.abi"]
    assert device_abi("emulator-5554", Path("adb"), runner=lambda *_a, **_k: _ok("arm64-v8a\n")) == "arm64-v8a"
    assert device_abi("emulator-5554", Path("adb"), runner=lambda *_a, **_k: _ok("aarch64\n")) is None
    assert default_abi("aarch64")[0] == "arm64-v8a"
    asset = frida_server_asset("16.7.19", "x86_64")
    assert asset["arch"] == "x86_64"
    assert asset["asset"] == "frida-server-16.7.19-android-x86_64.xz"
    assert "android-arm" not in asset["asset"]


def test_listen_mark_and_server_version_parse() -> None:
    assert frida_server_listening("  0: 0100007F:69A2 00000000:0000 0A\n")
    assert not frida_server_listening("  0: 0100007F:270F 00000000:0000 0A\n")
    assert read_server_version("16.7.19\n") == "16.7.19"
    assert read_server_version("error: missing\n") is None
    assert package_process_pid("\n222 333\n") == "222"
    assert package_process_pid("grep frida\n") is None


def test_provision_pushes_cached_server_and_health_checks(tmp_path: Path) -> None:
    binary = tmp_path / "16.7.19" / "x86_64" / "frida-server"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF")
    calls: list[list[str]] = []
    slept: list[float] = []
    result = provision_frida_server(
        serial="emulator-5554",
        adb=Path("/sdk/platform-tools/adb"),
        abi="x86_64",
        version="16.7.19",
        runner=_provision_runner(calls),
        cache_dir=tmp_path,
        sleep=slept.append,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert result["status"] == "ok"
    assert result["cached"] is True
    assert result["listening"] is True
    assert result["version"] == "16.7.19"
    assert result["arch"] == "x86_64"
    assert result["remote"] == "/data/local/tmp/frida-server"
    assert slept == []
    push = next(argv for argv in calls if "push" in argv)
    assert push[-2:] == [str(binary), "/data/local/tmp/frida-server"]
    assert "x86_64" in push[-2]
    assert any(argv[-1] == DETACHED_START for argv in calls)
    assert any(argv[-2:] == ["/data/local/tmp/frida-server", "--version"] for argv in calls)
    assert all(argv[1:3] == ["-s", "emulator-5554"] for argv in calls)


def test_provision_waits_until_the_server_listens(tmp_path: Path) -> None:
    binary = tmp_path / "16.7.19" / "x86_64" / "frida-server"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF")
    calls: list[list[str]] = []
    pidof_calls = {"n": 0}

    def runner(argv, timeout, input_text=None):
        calls.append(list(argv))
        if argv[-1] == "root":
            return _ok("adbd is already running as root")
        if argv[-1] == "id":
            return _ok("uid=0(root)")
        if argv[-1] == "--version":
            return _ok("16.7.19\n")
        if len(argv) >= 2 and argv[-2] == "pidof" and argv[-1] == "frida-server":
            pidof_calls["n"] += 1
            return _ok("" if pidof_calls["n"] == 1 else "4321\n")
        if "/proc/net/tcp" in argv:
            return _ok("  0: 0100007F:69A2 00000000:0000 0A\n")
        return _ok()

    slept: list[float] = []
    result = provision_frida_server(
        serial="emulator-5554",
        adb=Path("adb"),
        abi="x86_64",
        version="16.7.19",
        runner=runner,
        cache_dir=tmp_path,
        sleep=slept.append,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert result["status"] == "ok"
    assert slept == [0.5]
    assert pidof_calls["n"] == 2


def test_provision_rejects_wrong_arch_and_wrong_version(tmp_path: Path) -> None:
    binary = tmp_path / "16.7.19" / "x86_64" / "frida-server"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF")

    def wrong_arch(argv, timeout, input_text=None):
        if argv[-1] == "root":
            return _ok("adbd is already running as root")
        if argv[-1] == "id":
            return _ok("uid=0(root)")
        if argv[-1] == "--version":
            return {"stdout": "", "stderr": "/data/local/tmp/frida-server: Exec format error", "exit_code": 1}
        return _ok()

    rejected = provision_frida_server(
        serial="emulator-5554",
        adb=Path("adb"),
        abi="x86_64",
        version="16.7.19",
        runner=wrong_arch,
        cache_dir=tmp_path,
        sleep=lambda _seconds: None,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert rejected["status"] == "error"
    assert rejected["step"] == "start"
    assert "ro.product.cpu.abi" in rejected["error"]
    assert "Exec format error" in rejected["detail"]

    mismatched = provision_frida_server(
        serial="emulator-5554",
        adb=Path("adb"),
        abi="x86_64",
        version="16.7.19",
        runner=_provision_runner([], version="16.1.4"),
        cache_dir=tmp_path,
        sleep=lambda _seconds: None,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert mismatched["step"] == "start"
    assert "16.1.4" in mismatched["error"]
    assert "16.7.19" in mismatched["error"]


def test_provision_reports_when_the_server_never_listens(tmp_path: Path) -> None:
    binary = tmp_path / "16.7.19" / "x86_64" / "frida-server"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF")
    result = provision_frida_server(
        serial="emulator-5554",
        adb=Path("adb"),
        abi="x86_64",
        version="16.7.19",
        runner=_provision_runner([], pidof="", tcp="  0: 0100007F:0050 00000000:0000 0A\n"),
        cache_dir=tmp_path,
        sleep=lambda _seconds: None,
        ready_attempts=2,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert result["status"] == "error"
    assert result["step"] == "start"
    assert "not listening" in result["error"]


def test_wait_for_package_process_retries_then_returns_the_pid() -> None:
    calls = {"n": 0}

    def runner(argv, timeout, input_text=None):
        assert argv[-2:] == ["pidof", "com.example.app"]
        calls["n"] += 1
        if calls["n"] == 1:
            return _ok("")
        return _ok("222\n")

    slept: list[float] = []
    result = wait_for_package_process(
        "emulator-5554",
        Path("adb"),
        "com.example.app",
        runner=runner,
        sleep=slept.append,
        attempts=3,
    )
    assert result == {"status": "ok", "package_name": "com.example.app", "pid": "222"}
    assert slept == [0.5]
    missing = wait_for_package_process(
        "emulator-5554",
        Path("adb"),
        "com.example.app",
        runner=lambda *_a, **_k: _ok(""),
        sleep=lambda _seconds: None,
        attempts=2,
    )
    assert missing["step"] == "attach"
    assert "not running before frida attach" in missing["error"]


def test_crash_log_excerpt_keeps_only_this_package() -> None:
    text = "\n".join(
        [
            "E/AndroidRuntime: FATAL EXCEPTION: main",
            "E/AndroidRuntime: Process: com.android.systemui, PID: 400",
            "E/AndroidRuntime: java.lang.RuntimeException: system",
            "I/ActivityManager: Process system (pid 1) has died",
            "E/AndroidRuntime: FATAL EXCEPTION: main",
            "E/AndroidRuntime: Process: com.example.app, PID: 9",
            "E/AndroidRuntime: java.lang.RuntimeException: boom",
            "I/ActivityManager: Process com.example.app (pid 9) has died",
        ]
    )
    excerpt = crash_log_excerpt(text, "com.example.app")
    assert "com.example.app" in excerpt
    assert "boom" in excerpt
    assert "systemui" not in excerpt
    assert "Process system" not in excerpt


def test_collect_app_diagnostics_reads_pidof_and_logcat() -> None:
    seen: list[list[str]] = []

    def runner(argv, timeout, input_text=None):
        seen.append(list(argv))
        if argv[-2:] == ["pidof", "com.example.app"]:
            return _ok("")
        assert argv[-4:] == ["logcat", "-d", "-t", "200"]
        return _ok("E/AndroidRuntime: FATAL EXCEPTION: main\nE/AndroidRuntime: Process: com.example.app, PID: 9\n")

    result = collect_app_diagnostics("emulator-5554", Path("adb"), "com.example.app", runner=runner)
    assert result["status"] == "ok"
    assert result["pid"] is None
    assert "FATAL EXCEPTION" in result["log"]
    assert seen[0][-2:] == ["pidof", "com.example.app"]
    assert "shell" not in seen[1]


def test_ensure_binary_reuses_cache(tmp_path: Path) -> None:
    binary = tmp_path / "16.7.19" / "arm64-v8a" / "frida-server"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"cached")
    result = ensure_frida_binary(
        "16.7.19",
        "arm64-v8a",
        cache_dir=tmp_path,
        fetcher=lambda *_args, **_kwargs: pytest.fail("download"),
    )
    assert result["status"] == "ok"
    assert result["cached"] is True
    assert result["arch"] == "arm64"


_DVBA = "com.app.damnvulnerablebank"
_SPLASH = "com.app.damnvulnerablebank/.SplashScreen"
_RESOLVE_BRIEF = (
    "priority=0 preferredOrder=0 match=0x108000 specificIndex=-1 isDefault=true\n"
    "com.app.damnvulnerablebank/.SplashScreen\n"
)
_DUMP_LAUNCHER = """Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.MAIN:
        4a2b1c0d com.app.damnvulnerablebank/.SplashScreen filter 9f8e7d
          Action: "android.intent.action.MAIN"
          Category: "android.intent.category.LAUNCHER"

      android.intent.action.VIEW:
        aabbccdd com.app.damnvulnerablebank/.CurrencyRates filter 112233
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
          Category: "android.intent.category.BROWSABLE"
"""
_DUMP_NO_LAUNCHER = """Activity Resolver Table:
  Non-Data Actions:
      android.intent.action.VIEW:
        aabbccdd com.app.damnvulnerablebank/.CurrencyRates filter 112233
          Action: "android.intent.action.VIEW"
          Category: "android.intent.category.DEFAULT"
"""
_PATH_OK = "package:/data/app/~~x==/com.app.damnvulnerablebank-y==/base.apk\n"
_START_OK = "Starting: Intent { cmp=com.app.damnvulnerablebank/.SplashScreen }\n"


def _dispatch(responses: list[tuple[str, dict]]) -> tuple[list[list[str]], object]:
    calls: list[list[str]] = []

    def runner(argv, timeout, input_text=None):
        calls.append(list(argv))
        for needle, result in responses:
            if needle in argv:
                return result
        raise AssertionError(argv)

    return calls, runner


def test_resolve_activity_and_dump_parsers_keep_the_dvba_launcher() -> None:
    assert parse_resolve_activity(_RESOLVE_BRIEF, _DVBA) == _SPLASH
    absolute = "com.app.damnvulnerablebank/com.app.damnvulnerablebank.SplashScreen"
    assert parse_resolve_activity(absolute + "\n", _DVBA) == absolute
    assert parse_resolve_activity("cmp=" + _SPLASH, _DVBA) == _SPLASH
    assert parse_resolve_activity("No activity found\n", _DVBA) is None
    assert parse_resolve_activity("com.android.launcher3/.Launcher\n", _DVBA) is None
    assert parse_resolve_activity(_SPLASH + "; id\n", _DVBA) is None
    assert parse_resolve_activity(_RESOLVE_BRIEF, "not a package") is None

    assert parse_package_dump_launcher(_DUMP_LAUNCHER, _DVBA) == _SPLASH
    assert parse_package_dump_launcher(_DUMP_NO_LAUNCHER, _DVBA) is None
    other = _DUMP_LAUNCHER.replace(_DVBA, "com.android.settings")
    assert parse_package_dump_launcher(other, _DVBA) is None
    named = "\n".join(
        [
            "Activity #4:",
            "  name=com.app.damnvulnerablebank.SplashScreen",
            "  packageName=com.app.damnvulnerablebank",
            *["  taskAffinity=null"] * 12,
            "  intentFilters:",
            '    Action: "android.intent.action.MAIN"',
            '    Category: "android.intent.category.LAUNCHER"',
        ]
    )
    assert parse_package_dump_launcher(named, _DVBA) == (
        "com.app.damnvulnerablebank/com.app.damnvulnerablebank.SplashScreen"
    )
    same_line = (
        "intent={act=android.intent.action.MAIN "
        "cat=[android.intent.category.LAUNCHER] cmp=com.app.damnvulnerablebank/.SplashScreen}"
    )
    assert parse_package_dump_launcher(same_line, _DVBA) == _SPLASH


def test_install_requires_success_and_pm_path(tmp_path: Path) -> None:
    apk = tmp_path / "dvba.apk"
    apk.write_bytes(b"PK")
    calls, runner = _dispatch(
        [
            ("install", _ok("Performing Streamed Install\nSuccess\n")),
            ("path", _ok(_PATH_OK)),
        ]
    )
    installed = install_apk("emulator-5554", Path("/sdk/adb"), apk, package_name=_DVBA, runner=runner)
    assert installed["status"] == "ok"
    assert installed["package_name"] == _DVBA
    assert calls[0][-3:] == ["install", "-r", str(apk)]
    assert calls[1][-3:] == ["pm", "path", _DVBA]
    assert all(argv[:3] == ["/sdk/adb", "-s", "emulator-5554"] for argv in calls)

    quiet, quiet_runner = _dispatch([("install", _ok("Performing Streamed Install\n"))])
    missing_success = install_apk("emulator-5554", Path("adb"), apk, package_name=_DVBA, runner=quiet_runner)
    assert missing_success["status"] == "error"
    assert missing_success["error"] == "adb install failed"
    assert len(quiet) == 1

    failed, failed_runner = _dispatch([("install", _ok("Failure [INSTALL_FAILED_NO_MATCHING_ABIS: x]\n", code=1))])
    abi = install_apk("emulator-5554", Path("adb"), apk, package_name=_DVBA, runner=failed_runner)
    assert abi["error"] == "adb install failed"
    assert "INSTALL_FAILED_NO_MATCHING_ABIS" in abi["detail"]
    assert len(failed) == 1

    both, both_runner = _dispatch([("install", _ok("Failure [INSTALL_FAILED_UPDATE_INCOMPATIBLE]\nSuccess\n"))])
    contradicted = install_apk("emulator-5554", Path("adb"), apk, package_name=_DVBA, runner=both_runner)
    assert contradicted["status"] == "error"
    assert len(both) == 1

    absent, absent_runner = _dispatch(
        [
            ("install", _ok("Success\n")),
            ("path", _ok("", code=1)),
        ]
    )
    not_installed = install_apk("emulator-5554", Path("adb"), apk, package_name=_DVBA, runner=absent_runner)
    assert not_installed["status"] == "error"
    assert not_installed["error"] == f"adb install reported Success but {_DVBA} is not installed"
    assert len(absent) == 2

    unchecked, unchecked_runner = _dispatch([("install", _ok("Success\r\n"))])
    legacy = install_apk("emulator-5554", Path("adb"), apk, runner=unchecked_runner)
    assert legacy == {"status": "ok", "serial": "emulator-5554"}
    assert len(unchecked) == 1

    def boom(*_args, **_kwargs):
        raise AssertionError("adb should not run")

    missing = install_apk("emulator-5554", Path("adb"), tmp_path / "missing.apk", package_name=_DVBA, runner=boom)
    assert missing["missing"] == "apk"
    invalid = install_apk("emulator-5554", Path("adb"), apk, package_name="not a package", runner=boom)
    assert "invalid package name" in invalid["error"]
    no_adb = install_apk(
        "emulator-5554",
        Path("adb"),
        apk,
        package_name=_DVBA,
        runner=lambda *_args, **_kwargs: {
            "missing_binary": True,
            "error": "missing binary: adb",
            "stdout": "",
            "stderr": "",
            "exit_code": None,
        },
    )
    assert no_adb["missing"] == "adb"


def test_launch_starts_the_resolved_dvba_activity() -> None:
    calls, runner = _dispatch(
        [
            ("path", _ok(_PATH_OK)),
            ("resolve-activity", _ok(_RESOLVE_BRIEF)),
            ("start", _ok(_START_OK)),
        ]
    )
    launched = launch_package("emulator-5554", Path("/sdk/adb"), _DVBA, runner=runner)
    assert launched == {"status": "ok", "package_name": _DVBA, "activity": _SPLASH}
    resolve = next(argv for argv in calls if "resolve-activity" in argv)
    assert resolve[-6:] == [
        "--brief",
        "-a",
        "android.intent.action.MAIN",
        "-c",
        "android.intent.category.LAUNCHER",
        _DVBA,
    ]
    assert calls[-1][-4:] == ["am", "start", "-n", _SPLASH]
    assert all("monkey" not in arg for argv in calls for arg in argv)
    assert not any("dump" in argv for argv in calls)


def test_launch_falls_back_to_pm_dump_when_resolve_activity_is_empty() -> None:
    calls, runner = _dispatch(
        [
            ("path", _ok(_PATH_OK)),
            ("resolve-activity", _ok("No activity found\n", code=1)),
            ("dump", _ok(_DUMP_LAUNCHER)),
            ("start", _ok(_START_OK)),
        ]
    )
    launched = launch_package("emulator-5554", Path("adb"), _DVBA, runner=runner)
    assert launched["status"] == "ok"
    assert launched["activity"] == _SPLASH
    assert any("dump" in argv for argv in calls)
    assert calls[-1][-2:] == ["-n", _SPLASH]

    wrong, wrong_runner = _dispatch(
        [
            ("path", _ok(_PATH_OK)),
            ("resolve-activity", _ok("com.android.launcher3/.Launcher\n")),
            ("dump", _ok(_DUMP_LAUNCHER)),
            ("start", _ok(_START_OK)),
        ]
    )
    ignored = launch_package("emulator-5554", Path("adb"), _DVBA, runner=wrong_runner)
    assert ignored["activity"] == _SPLASH
    assert any("dump" in argv for argv in wrong)


def test_launch_reports_a_missing_package_and_no_launchable_activity() -> None:
    def boom(*_args, **_kwargs):
        raise AssertionError("adb should not run")

    invalid = launch_package("emulator-5554", Path("adb"), "../evil", runner=boom)
    assert "invalid package name" in invalid["error"]

    missing_calls, missing_runner = _dispatch([("path", _ok("", code=1))])
    missing = launch_package("emulator-5554", Path("adb"), _DVBA, runner=missing_runner)
    assert missing["status"] == "error"
    assert missing["error"] == f"{_DVBA} is not installed"
    assert missing["missing"] == "package"
    assert len(missing_calls) == 1

    none_calls, none_runner = _dispatch(
        [
            ("path", _ok(_PATH_OK)),
            ("resolve-activity", _ok("No activity found\n")),
            ("dump", _ok(_DUMP_NO_LAUNCHER)),
        ]
    )
    none = launch_package("emulator-5554", Path("adb"), _DVBA, runner=none_runner)
    assert none["status"] == "error"
    assert none["error"] == f"{_DVBA} has no launchable activity"
    assert none["missing"] == "activity"
    assert not any("monkey" in argv or {"am", "start"} <= set(argv) for argv in none_calls)

    failed_start, start_runner = _dispatch(
        [
            ("path", _ok(_PATH_OK)),
            ("resolve-activity", _ok(_RESOLVE_BRIEF)),
            (
                "start",
                _ok(
                    "Starting: Intent { cmp=com.app.damnvulnerablebank/.SplashScreen }\n"
                    "Error: Activity class {com.app.damnvulnerablebank/.SplashScreen} does not exist.\n",
                    code=0,
                ),
            ),
        ]
    )
    refused = launch_package("emulator-5554", Path("adb"), _DVBA, runner=start_runner)
    assert refused["error"] == "could not launch the app"
    assert refused["activity"] == _SPLASH
    assert "does not exist" in refused["detail"]
    assert len(failed_start) == 3


@pytest.mark.integration
def test_live_emulator_is_opt_in() -> None:
    if os.environ.get("MAYA_EMULATOR_INTEGRATION") != "1":
        pytest.skip("set MAYA_EMULATOR_INTEGRATION=1 to boot a real emulator")
    result = emulator_up(boot_timeout=60)
    assert result["status"] in {"ok", "error"}
