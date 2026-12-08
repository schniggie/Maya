from __future__ import annotations

import asyncio
import json
import os
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import click

from maya.agents.checkpointing import apply_checkpoint, load_latest_checkpoint
from maya.agents.graph import AgentGraph
from maya.agents.maya_agent import MayaAgent
from maya.commands.apk_builder import build_apk as build_apk_command
from maya.decision.broker import get_decision_broker
from maya.llm import LLMClient, LLMConfig
from maya.models import ScanConfig
from maya.skills import list_available_skills_with_sources, set_cli_skills_dir
from maya.static.scan import FAIL_ON_LEVELS, run_static_ipa_scan, run_static_scan, static_scan_exit_code
from maya.telemetry import Tracer
from maya.telemetry.event_bus import Event, EventBus, EventType
from maya.whitebox.ingest import source_label
from maya.whitebox.scan import run_whitebox_scan

# ── Ensure unbuffered output for Docker / headless ──────────
os.environ.setdefault("PYTHONUNBUFFERED", "1")


def _detect_platform(package_path: str | None) -> str | None:
    """Infer platform from binary file extension."""
    if not package_path:
        return None
    path = Path(package_path)
    ext = path.suffix.lower()
    if ext == ".apk":
        return "android"
    if ext == ".ipa" or (ext == ".app" and path.is_dir()):
        return "ios"
    return None


def _static_input_kind(package: str) -> str | None:
    """Return ``apk`` or ``ipa`` when ``--static-only`` can read this path."""
    path = Path(package)
    suffix = path.suffix.lower()
    if suffix == ".apk":
        return "apk"
    if suffix == ".ipa" or (suffix == ".app" and path.is_dir()):
        return "ipa"
    return None


def _build_task(target: str, platform: str | None, scan_mode: str) -> str:
    """Auto-generate a task description from target context."""
    plat = platform or "mobile"
    return (
        f"Perform a {scan_mode} mobile security assessment of {target} on {plat}. "
        f"Analyze the application statically, test dynamically on the connected device, "
        f"enumerate all attack surfaces (activities, services, content providers, broadcast "
        f"receivers, deep links, API endpoints), and report all security findings with "
        f"severity ratings, proof-of-concept steps, and remediation advice."
    )


def _run_static_only(package: str | None, target: str | None, output_dir: str | None, fail_on: str) -> None:
    """Scan an APK, IPA, or .app bundle without an LLM or a device."""
    if not package:
        raise click.UsageError("Missing option '--package'. Example: maya --static-only -p app.apk")
    kind = _static_input_kind(package)
    if kind is None:
        raise click.UsageError("--static-only reads an APK (.apk), an IPA (.ipa), or an .app bundle directory.")
    if output_dir is None:
        output_dir = f"maya_runs/{target or Path(package).stem}"
    try:
        if kind == "ipa":
            result = run_static_ipa_scan(package, output_dir=output_dir, target=target)
        else:
            result = run_static_scan(package, output_dir=output_dir, target=target)
    except Exception as exc:
        click.echo(f"static scan failed: {exc}", err=True)
        raise SystemExit(2) from exc
    code = static_scan_exit_code(result, fail_on)
    if code == 2:
        click.echo(str(result.get("error") or "static scan failed"), err=True)
        raise SystemExit(2)
    stats = result["stats"]
    click.echo(f"package: {result['package']}")
    click.echo(
        "findings: "
        f"{stats['findings']} ({stats['critical']} critical, {stats['high']} high, "
        f"{stats['medium']} medium, {stats['low']} low, {stats['info']} info)"
    )
    click.echo(f"fail-on: {fail_on}")
    click.echo(f"output: {output_dir}")
    click.echo(f"sarif: {output_dir}/report.sarif")
    if code == 1:
        click.echo(f"fail-on {fail_on}: a finding is at or above the threshold", err=True)
        raise SystemExit(1)


def _run_whitebox(source: str, target: str | None, output_dir: str | None, fail_on: str) -> None:
    """Scan a source directory or git URL. No LLM and no device."""
    if output_dir is None:
        output_dir = f"maya_runs/{target or source_label(source)}"
    try:
        result = run_whitebox_scan(source, output_dir=output_dir, target=target)
    except Exception as exc:
        click.echo(f"whitebox scan failed: {exc}", err=True)
        raise SystemExit(2) from exc
    code = static_scan_exit_code(result, fail_on)
    if code == 2:
        click.echo(str(result.get("error") or "whitebox scan failed"), err=True)
        raise SystemExit(2)
    stats = result["stats"]
    click.echo(f"source: {result['source']}")
    click.echo(
        "findings: "
        f"{stats['findings']} ({stats['critical']} critical, {stats['high']} high, "
        f"{stats['medium']} medium, {stats['low']} low, {stats['info']} info)"
    )
    click.echo(f"fail-on: {fail_on}")
    click.echo(f"output: {output_dir}")
    click.echo(f"sarif: {output_dir}/report.sarif")
    if code == 1:
        click.echo(f"fail-on {fail_on}: a finding is at or above the threshold", err=True)
        raise SystemExit(1)


def _run_emulator(
    package: str | None,
    target: str | None,
    output_dir: str | None,
    *,
    avd_api: int | None,
    avd_abi: str | None,
    avd_device: str | None,
    avd_name: str | None,
    frida_version: str | None,
    smoke_script: str,
    keep_emulator: bool,
) -> None:
    """Boot a headless AVD and smoke one enumerate script. No LLM."""
    if not package:
        raise click.UsageError("Missing option '--package'. Example: maya --emulator --package dvba_v1.1.0.apk")
    if _detect_platform(package) != "android":
        raise click.UsageError("--emulator installs an APK. Pass a file ending in .apk.")
    from maya.tools.headless_dynamic import run_headless_dynamic

    try:
        result = run_headless_dynamic(
            package,
            target=target,
            api=avd_api,
            abi=avd_abi,
            device=avd_device,
            avd_name=avd_name,
            frida_version=frida_version,
            script=smoke_script,
            keep=keep_emulator,
            output_dir=output_dir,
        )
    except Exception as exc:
        click.echo(f"emulator path failed: {exc}", err=True)
        raise SystemExit(2) from exc
    if result.get("status") != "ok":
        click.echo(str(result.get("error") or "emulator path failed"), err=True)
        detail = result.get("detail")
        if detail:
            click.echo(str(detail), err=True)
        raise SystemExit(2)
    click.echo(f"serial: {result.get('serial')}")
    click.echo(f"package: {result.get('package_name')}")
    if result.get("activity"):
        click.echo(f"activity: {result['activity']}")
    click.echo(f"image: {result.get('image')}")
    click.echo(f"frida-server: {result.get('frida_version')} ({result.get('frida_source')})")
    click.echo(f"script: {result.get('script')}")
    click.echo(f"catalog: {result.get('catalog_count')} scripts")
    companion = result.get("companion") or {}
    if companion.get("available"):
        click.echo("companion: reachable")
    else:
        click.echo("companion: unavailable (port 9999). The enumerate smoke does not need the companion app.")
    click.echo(f"output: {result.get('output_dir')}")


def _is_headless() -> bool:
    """True when running without a TTY (e.g. Docker container)."""
    return not sys.stdout.isatty()


@click.command()
# ── Core args (the only ones you need) ──────────────────────
@click.option("-t", "--target", default=None, help="Target package name (e.g. com.app.example), or APK/IPA path")
@click.option("-p", "--package", default=None, type=click.Path(), help="Path to APK or IPA file")
@click.option("--device", default=None, help="Device serial (adb serial / iOS UDID)")
# ── Optional overrides ──────────────────────────────────────
@click.option("--platform", default=None, type=click.Choice(["android", "ios"]), help="Override auto-detected platform")
@click.option("--task", default=None, help="Override auto-generated task description")
@click.option(
    "-n", "--non-interactive", is_flag=True, default=False, help="Force headless mode (auto-detected in Docker)"
)
@click.option("--model", default=None, help="LiteLLM model string (default from env/config)")
@click.option("--api-key", default=None, help="LLM API key (default from env/config)")
@click.option(
    "--static-only",
    is_flag=True,
    default=False,
    help="Deterministic APK, IPA, or source scan. No LLM or device. Writes report.sarif.",
)
@click.option(
    "--source",
    default=None,
    help=(
        "With --static-only, scan a source directory or git URL for hardcoded secrets, "
        "bundled Semgrep rules, and source-to-sink taint. No LLM or device."
    ),
)
@click.option(
    "--fail-on",
    default="none",
    show_default=True,
    type=click.Choice(list(FAIL_ON_LEVELS)),
    help="With --static-only, exit 1 when a finding is at or above this severity. Exit 2 if the scan cannot run.",
)
@click.option(
    "--emulator",
    is_flag=True,
    default=False,
    help=(
        "Boot a headless Android emulator, install the APK, start frida-server, and inject one "
        "enumerate/ script. No LLM. Torn down afterward. Separate from --static-only."
    ),
)
@click.option("--avd-api", default=None, type=int, help="Emulator API level. Default: 34 or MAYA_AVD_API.")
@click.option(
    "--avd-abi",
    default=None,
    help="Emulator ABI (x86_64, arm64-v8a, x86, armeabi-v7a). Default: host architecture or MAYA_AVD_ABI.",
)
@click.option("--avd-device", default=None, help="AVD device profile. Default: pixel_6 or MAYA_AVD_DEVICE.")
@click.option("--avd-name", default=None, help="AVD name. Default: maya or MAYA_AVD_NAME.")
@click.option(
    "--frida-version",
    default=None,
    help="frida-server version (X.Y.Z). Default: installed frida package, then 16.7.19.",
)
@click.option(
    "--smoke-script",
    default="enumerate/loaded_classes",
    show_default=True,
    help="Enumerate script to inject with --emulator. Must live under enumerate/.",
)
@click.option(
    "--keep-emulator",
    is_flag=True,
    default=False,
    help="With --emulator, leave the AVD running after the smoke.",
)
# ── Advanced (hidden from --help) ───────────────────────────
@click.option(
    "--scan-mode", default="comprehensive", type=click.Choice(["quick", "standard", "comprehensive"]), hidden=True
)
@click.option("--instruction", default="", hidden=True)
@click.option("--instruction-file", default=None, hidden=True)
@click.option(
    "--output-dir",
    default=None,
    help="Directory for the scan reports. --static-only also writes report.sarif.",
)
@click.option("--max-agents", default=7, type=int, hidden=True)
@click.option("--resume", default=None, hidden=True)
@click.option("--api-base", default=None, hidden=True)
@click.option("--skills-dir", default=None, hidden=True)
@click.option("--skills", default="", hidden=True)
@click.option("--default-skills", default="", hidden=True)
@click.option("--agent-skill", "agent_skills", multiple=True, hidden=True)
@click.option("--list-skills", "list_skills_flag", is_flag=True, default=False, help="List available skills and exit")
@click.option("--role", default="root", type=click.Choice(["root", "static", "dynamic", "api", "exploit"]), hidden=True)
@click.option("--sandbox-mode", default="strict", type=click.Choice(["strict", "permissive"]), hidden=True)
@click.option("--decision-timeout-seconds", default=30, type=int, hidden=True)
@click.option(
    "--decision-mode",
    default="human_or_auto",
    type=click.Choice(["human_or_auto", "auto_only"]),
    hidden=True,
)
@click.option("--scan-time-budget-minutes", default=60.0, type=float, hidden=True)
# ── APK Build options (hidden, activated with --build-apk) ─────
@click.option("--build-apk", is_flag=True, default=False, hidden=True, help="Build and sign companion APK")
@click.option("--apk-sign-mode", default="uber", type=click.Choice(["uber", "keystore"]), hidden=True)
@click.option("--apk-keystore", default=None, type=click.Path(exists=True), hidden=True)
@click.option("--apk-key-alias", default=None, hidden=True)
@click.option("--apk-store-pass", default=None, hidden=True)
@click.option("--apk-key-pass", default=None, hidden=True)
def cli(
    target: str | None,
    package: str | None,
    device: str | None,
    platform: str | None,
    task: str | None,
    non_interactive: bool,
    model: str | None,
    api_key: str | None,
    static_only: bool,
    source: str | None,
    fail_on: str,
    emulator: bool,
    avd_api: int | None,
    avd_abi: str | None,
    avd_device: str | None,
    avd_name: str | None,
    frida_version: str | None,
    smoke_script: str,
    keep_emulator: bool,
    scan_mode: str,
    instruction: str,
    instruction_file: str | None,
    output_dir: str | None,
    max_agents: int,
    resume: str | None,
    api_base: str | None,
    skills_dir: str | None,
    skills: str,
    default_skills: str,
    agent_skills: tuple[str, ...],
    list_skills_flag: bool,
    role: str,
    sandbox_mode: str,
    decision_timeout_seconds: int,
    decision_mode: str,
    scan_time_budget_minutes: float,
    build_apk: bool,
    apk_sign_mode: str,
    apk_keystore: str | None,
    apk_key_alias: str | None,
    apk_store_pass: str | None,
    apk_key_pass: str | None,
) -> None:
    """Maya \u2014 autonomous mobile security agent.

    \b
    Simple usage:
      maya --target com.app.example --package app.apk --device SERIAL
      maya --static-only --package app.apk
      maya --static-only --package app.ipa
      maya --static-only --package app.apk --fail-on high
      maya --static-only --source ./app
      maya --static-only --source https://github.com/org/app.git
      maya --emulator --package dvba_v1.1.0.apk
      maya --target com.app.example --package app.ipa
    """

    # ── Handle --build-apk (runs independently of scans) ──────
    if build_apk:
        exit_code = build_apk_command(
            sign_mode=apk_sign_mode,
            keystore_path=apk_keystore,
            key_alias=apk_key_alias,
            store_pass=apk_store_pass,
            key_pass=apk_key_pass,
        )
        raise SystemExit(exit_code)

    # ── Handle --list-skills before requiring --target ──────
    if list_skills_flag:
        set_cli_skills_dir(skills_dir)
        entries = list_available_skills_with_sources()
        if not entries:
            click.echo("No skills available")
            return
        click.echo("Available skills:")
        for entry in entries:
            description = f": {entry['description']}" if entry.get("description") else ""
            click.echo(f"- {entry['category']}/{entry['skill']}{description}")
        return

    # ── Compatibility shortcut: maya -t app.apk / app.ipa ──
    if target and not package:
        maybe_path = Path(target)
        if _detect_platform(target) and maybe_path.exists():
            package = target
            target = maybe_path.stem

    # ── If only --package is provided, derive target name ───
    if package and not target:
        target = Path(package).stem

    if source and package:
        raise click.UsageError("--source and --package are separate scans. Pass one of them.")
    if source and emulator:
        raise click.UsageError("--source is a device-free scan. It does not use --emulator.")
    if source and not static_only:
        raise click.UsageError("--source requires --static-only. Example: maya --static-only --source ./app")
    if emulator and static_only:
        raise click.UsageError("--emulator and --static-only are separate paths. Run one at a time.")
    if emulator:
        if fail_on != "none":
            raise click.UsageError("--fail-on applies to --static-only.")
        _run_emulator(
            package,
            target,
            output_dir,
            avd_api=avd_api,
            avd_abi=avd_abi,
            avd_device=avd_device,
            avd_name=avd_name,
            frida_version=frida_version,
            smoke_script=smoke_script,
            keep_emulator=keep_emulator,
        )
        return
    if static_only:
        if source:
            _run_whitebox(source, target, output_dir, fail_on)
            return
        _run_static_only(package, target, output_dir, fail_on)
        return
    if fail_on != "none":
        raise click.UsageError("--fail-on applies to --static-only.")

    # ── Validate --target is provided for scans ─────────────
    if not target:
        raise click.UsageError("Missing option '--target'. Required for scanning. Tip: you can use 'maya -t app.apk'.")

    # ── Auto-detect platform from package extension ─────────
    if platform is None:
        platform = _detect_platform(package)

    # ── Auto-generate task if not provided ──────────────────
    if task is None:
        task = _build_task(target, platform, scan_mode)

    # ── Auto-set output directory ───────────────────────────
    if output_dir is None:
        output_dir = f"maya_runs/{target}"

    # ── Build targets list ──────────────────────────────────
    targets: list[dict[str, str]] = [{"type": "package", "value": target}]
    if package:
        targets.append({"type": "binary", "value": package})

    # ── Auto-detect headless (Docker / no TTY) ──────────────
    if not non_interactive and _is_headless():
        non_interactive = True

    async def _run() -> dict[str, Any]:
        set_cli_skills_dir(skills_dir)
        await AgentGraph.instance().set_max_agents(max_agents)

        instruction_text = instruction
        if instruction_file:
            instruction_text = Path(instruction_file).read_text(encoding="utf-8")

        scan_config = ScanConfig(
            targets=targets,
            device_id=device,
            platform=platform,
            instruction=instruction_text,
            instruction_file=instruction_file,
            scan_mode=scan_mode,
            non_interactive=non_interactive,
            output_dir=output_dir,
            max_agents=max_agents,
            skills_dir=skills_dir,
            resume=resume,
            sandbox_mode=sandbox_mode,
            decision_timeout_seconds=decision_timeout_seconds,
            decision_mode=decision_mode,
            scan_time_budget_minutes=scan_time_budget_minutes,
        )
        get_decision_broker().configure(
            decision_mode=scan_config.decision_mode,
            timeout_seconds=scan_config.decision_timeout_seconds,
        )

        config = LLMConfig.load().apply_overrides(
            model=model,
            api_key=api_key,
            api_base=api_base,
        )
        llm = LLMClient(config=config)

        # Validate LLM connection before starting scan
        await llm.validate()

        tracer = Tracer(run_dir=Path(scan_config.output_dir))
        tracer.log("scan_config", asdict(scan_config))

        run_name = Path(scan_config.output_dir).name

        parsed_skills = [s.strip() for s in skills.split(",") if s.strip()]
        parsed_default_skills = [s.strip() for s in default_skills.split(",") if s.strip()]
        merged_skills = list(
            dict.fromkeys(parsed_default_skills + parsed_skills + [s for s in agent_skills if s.strip()])
        )

        agent = MayaAgent(
            task=task,
            targets=targets,
            scan_mode=scan_mode,
            instruction=instruction_text,
            skills=merged_skills,
            llm=llm,
            device_id=device,
            platform=platform,
            role=role,
            run_name=run_name,
            sandbox_mode=scan_config.sandbox_mode,
            decision_timeout_seconds=scan_config.decision_timeout_seconds,
            decision_mode=scan_config.decision_mode,
            scan_time_budget_minutes=scan_config.scan_time_budget_minutes,
        )

        if resume:
            checkpoint = load_latest_checkpoint(run_name=resume)
            if checkpoint:
                apply_checkpoint(agent.state, checkpoint)
                tracer.log("resume", {"run": resume, "iteration": agent.state.iteration_count})

        return await agent.execute_scan()

    # ── Configure JSONL event logging ───────────────────────
    run_dir = Path(output_dir)
    run_dir.mkdir(parents=True, exist_ok=True)
    bus = EventBus.instance()
    bus.set_log_path(run_dir / "events.jsonl")

    def _persist_extended_artifacts(result: dict[str, Any], target_dir: Path) -> None:
        (target_dir / "decision_history.json").write_text(
            json.dumps(result.get("decision_history", []), indent=2, default=str),
            encoding="utf-8",
        )
        (target_dir / "leads.json").write_text(
            json.dumps(result.get("leads", []), indent=2, default=str),
            encoding="utf-8",
        )

    if non_interactive:
        # ── Headless mode: print live progress to stderr ────
        async def _headless_subscriber(event: Event) -> None:
            t = event.type.value
            name = event.agent_name
            d = event.data
            if t == "agent_started":
                print(f"[+] Agent '{name}' started \u2014 {d.get('task', '')[:120]}", file=sys.stderr, flush=True)
            elif t == "agent_spawned":
                print(f"[+] Sub-agent '{name}' spawned", file=sys.stderr, flush=True)
            elif t == "iteration_start":
                print(f"  [{name}] iteration {d.get('iteration', '?')}", file=sys.stderr, flush=True)
            elif t == "llm_response":
                tokens = d.get("total_tokens", 0)
                cost = d.get("total_cost_usd", 0.0)
                cost_s = f"${cost:.4f}" if cost < 1 else f"${cost:.2f}"
                print(f"  [{name}] LLM response (cumulative: {tokens:,} tokens, {cost_s})", file=sys.stderr, flush=True)
            elif t == "tool_call_start":
                print(f"  [{name}] tool: {d.get('tool', '?')}", file=sys.stderr, flush=True)
            elif t == "tool_call_error":
                print(
                    f"  [{name}] TOOL ERROR: {d.get('tool', '?')} \u2014 {d.get('error', '')[:200]}",
                    file=sys.stderr,
                    flush=True,
                )
            elif t == "finding_added":
                sev = d.get("severity", "?").upper()
                print(f"  [{name}] FINDING [{sev}]: {d.get('title', '')}", file=sys.stderr, flush=True)
            elif t == "agent_completed":
                print(
                    f"[\u2713] Agent '{name}' completed \u2014 {d.get('findings', 0)} findings",
                    file=sys.stderr,
                    flush=True,
                )
            elif t == "agent_failed":
                print(f"[\u2717] Agent '{name}' FAILED: {d.get('error', '')[:200]}", file=sys.stderr, flush=True)

        bus.subscribe(_headless_subscriber)

        print(f"\n{'=' * 60}", file=sys.stderr, flush=True)
        print("  Maya \u2014 Autonomous Mobile Security Agent", file=sys.stderr, flush=True)
        print(f"  Target:   {target}", file=sys.stderr, flush=True)
        if package:
            print(f"  Package:  {package}", file=sys.stderr, flush=True)
        if device:
            print(f"  Device:   {device}", file=sys.stderr, flush=True)
        print(f"  Platform: {platform or 'auto'}", file=sys.stderr, flush=True)
        print(f"  Mode:     {scan_mode}", file=sys.stderr, flush=True)
        print(f"  Output:   {output_dir}", file=sys.stderr, flush=True)
        print(f"{'=' * 60}\n", file=sys.stderr, flush=True)

        try:
            result = asyncio.run(_run())
        except Exception as exc:
            import traceback

            print(f"\n[FATAL] Scan crashed: {exc}", file=sys.stderr, flush=True)
            traceback.print_exc(file=sys.stderr)
            sys.stderr.flush()
            raise SystemExit(1) from exc

        tracer = Tracer(run_dir=run_dir)
        for f in result.get("findings", []):
            tracer.record_finding(f)
        for ep in result.get("api_endpoints", []):
            tracer.record_api_endpoint(ep)
        tracer.log("scan_result", {"status": result.get("status"), "iterations": result.get("iterations")})
        tracer.persist()
        _persist_extended_artifacts(result, run_dir)

        print(f"\n{'=' * 60}", file=sys.stderr, flush=True)
        print("  Maya scan complete", file=sys.stderr, flush=True)
        print(f"  Status:     {result['status']}", file=sys.stderr, flush=True)
        print(f"  Iterations: {result['iterations']}", file=sys.stderr, flush=True)
        print(f"  Tool calls: {result['tool_calls']}", file=sys.stderr, flush=True)
        print(f"  Findings:   {len(result['findings'])}", file=sys.stderr, flush=True)
        print(f"  Output:     {output_dir}", file=sys.stderr, flush=True)
        print(f"{'=' * 60}", file=sys.stderr, flush=True)
    else:
        # ── Interactive: launch Textual TUI ─────────────────
        from maya.ui.app import MayaUI

        _scan_ui_config = {
            "target": targets[0].get("value", "—") if targets else "—",
            "package": package or "—",
            "device": device or "—",
            "platform": platform or "auto",
            "model": model or os.environ.get("MAYA_LLM", "—"),
            "scan_mode": scan_mode or "comprehensive",
            "sandbox_mode": sandbox_mode,
            "decision_mode": decision_mode,
            "decision_timeout_seconds": decision_timeout_seconds,
            "scan_time_budget_minutes": scan_time_budget_minutes,
        }

        _agent_ref: dict[str, Any] = {}

        async def _on_user_input(message: str, agent_id: str | None) -> None:
            agent = _agent_ref.get("agent")
            if agent and hasattr(agent, "state"):
                agent.state.add_message("user", message)

        async def _scan_worker() -> None:
            await bus.emit(
                Event(
                    type=EventType.SCAN_STARTED,
                    agent_id="root",
                    agent_name="root",
                    data={"task": task, "targets": targets},
                )
            )
            result = await _build_and_run_agent()
            await bus.emit(
                Event(
                    type=EventType.SCAN_COMPLETED,
                    agent_id="root",
                    agent_name="root",
                    data=result,
                )
            )
            tracer = Tracer(run_dir=run_dir)
            for f in result.get("findings", []):
                tracer.record_finding(f)
            for ep in result.get("api_endpoints", []):
                tracer.record_api_endpoint(ep)
            tracer.log("scan_result", {"status": result.get("status"), "iterations": result.get("iterations")})
            tracer.persist()
            _persist_extended_artifacts(result, run_dir)

        async def _build_and_run_agent() -> dict[str, Any]:
            set_cli_skills_dir(skills_dir)
            await AgentGraph.instance().set_max_agents(max_agents)
            instruction_text = instruction
            if instruction_file:
                instruction_text = Path(instruction_file).read_text(encoding="utf-8")

            scan_config = ScanConfig(
                targets=targets,
                device_id=device,
                platform=platform,
                instruction=instruction_text,
                instruction_file=instruction_file,
                scan_mode=scan_mode,
                non_interactive=False,
                output_dir=output_dir,
                max_agents=max_agents,
                skills_dir=skills_dir,
                resume=resume,
                sandbox_mode=sandbox_mode,
                decision_timeout_seconds=decision_timeout_seconds,
                decision_mode=decision_mode,
                scan_time_budget_minutes=scan_time_budget_minutes,
            )
            get_decision_broker().configure(
                decision_mode=scan_config.decision_mode,
                timeout_seconds=scan_config.decision_timeout_seconds,
            )

            config = LLMConfig.load().apply_overrides(
                model=model,
                api_key=api_key,
                api_base=api_base,
            )
            llm = LLMClient(config=config)

            # Validate LLM connection before starting scan
            await llm.validate()

            run_name = Path(scan_config.output_dir).name
            parsed_skills = [s.strip() for s in skills.split(",") if s.strip()]
            parsed_default_skills = [s.strip() for s in default_skills.split(",") if s.strip()]
            merged_skills = list(
                dict.fromkeys(parsed_default_skills + parsed_skills + [s for s in agent_skills if s.strip()])
            )

            agent = MayaAgent(
                task=task,
                targets=targets,
                scan_mode=scan_mode,
                instruction=instruction_text,
                skills=merged_skills,
                llm=llm,
                device_id=device,
                platform=platform,
                role=role,
                run_name=run_name,
                sandbox_mode=scan_config.sandbox_mode,
                decision_timeout_seconds=scan_config.decision_timeout_seconds,
                decision_mode=scan_config.decision_mode,
                scan_time_budget_minutes=scan_config.scan_time_budget_minutes,
            )
            _agent_ref["agent"] = agent

            if resume:
                checkpoint = load_latest_checkpoint(run_name=resume)
                if checkpoint:
                    apply_checkpoint(agent.state, checkpoint)

            return await agent.execute_scan()

        app = MayaUI(
            run_dir=run_dir,
            scan_config=_scan_ui_config,
            scan_worker=_scan_worker,
            on_user_input=_on_user_input,
        )
        app.run()


if __name__ == "__main__":
    cli()
