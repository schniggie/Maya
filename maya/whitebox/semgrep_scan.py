"""Run the bundled Semgrep mobile pack without a network call.

Rules ship inside this package, including the taint rules under
``semgrep_rules/taint``. The scan sets metrics, version checks, registry
config, and secret validation off, and it does not post findings anywhere.
Matched text is masked with the secrets scanner before it is stored.
Taint findings keep a source-to-sink trace taken from Semgrep's dataflow_trace.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

import yaml

from maya.whitebox.ingest import SKIP_DIR_NAMES
from maya.whitebox.secrets import (
    MAX_FINDINGS,
    RULES,
    SEVERITIES,
    is_placeholder,
    mask_secret,
    shannon_entropy,
)

RULES_DIR = Path(__file__).resolve().parent / "semgrep_rules"
SEMGREP_TIMEOUT_SECONDS = 180
MAX_TARGET_BYTES = 1_048_576
_SEMGREP_SUFFIXES = frozenset({".gradle", ".java", ".kt", ".kts", ".m", ".mm", ".plist", ".swift", ".xml"})
_INCLUDE_GLOBS = (
    "*.gradle",
    "*.java",
    "*.kt",
    "*.kts",
    "*.m",
    "*.mm",
    "*.plist",
    "*.swift",
    "*.xml",
)
_SEMGREP_TO_MAYA = {
    "CRITICAL": "critical",
    "ERROR": "high",
    "HIGH": "high",
    "INFO": "low",
    "INVENTORY": "info",
    "LOW": "low",
    "MEDIUM": "medium",
    "WARNING": "medium",
}
_SECRET_CATEGORIES = frozenset({"hardcoded", "secrets"})
_SECRET_RULE_MARKERS = (
    "hardcoded-credential",
    "hardcoded-key",
    "hardcoded-password",
    "hardcoded-secret",
    "hardcoded-token",
)
_QUOTED = re.compile(r"""(?P<q>["'])(?P<body>[^"'\\\n]{16,200})(?P=q)""")
_ENV_DROP = frozenset(
    {
        "all_proxy",
        "http_proxy",
        "https_proxy",
        "semgrep_app_token",
        "semgrep_baseline_commit",
        "semgrep_enable_version_check",
        "semgrep_repo_name",
        "semgrep_repo_url",
        "semgrep_rules",
    }
)

MISSING_NOTE = (
    "Semgrep is not installed, so the bundled mobile rule pack was skipped. "
    "Install the whitebox extra (`pip install maya-agent[whitebox]`) to enable it. "
    "Secret scanning still ran."
)
OFFLINE_NOTE = (
    "Semgrep ran offline with the bundled mobile rule pack. "
    "Metrics, version checks, registry rules, and secret validation are disabled."
)
TAINT_NOTE = (
    "Taint tracking is intraprocedural. A value that crosses a method or a file is not reported. "
    "Objective-C rules do not treat method parameters as sources."
)
# Semgrep 1.188 omits dataflow_trace unless a settings file contains a token.
# This placeholder is not a credential and is never exported as SEMGREP_APP_TOKEN.
_TRACE_SETTINGS = (
    "has_shown_metrics_notification: false\n"
    "anonymous_user_id: 00000000-0000-4000-8000-000000000001\n"
    "api_token: maya-offline-trace\n"
)
_MAX_TRACE_STEPS = 12
_SKIPPED_NOTE = "Semgrep failed, so the bundled mobile rule pack was skipped. Secret scanning still ran."


@dataclass(frozen=True, slots=True)
class SemgrepPass:
    """Findings and catalog entries from one offline Semgrep invocation."""

    findings: list[dict[str, object]]
    notes: list[str]
    rules: list[dict[str, str]]
    ran: bool


def semgrep_executable() -> list[str] | None:
    """Return the semgrep argv prefix, or None when the binary is not installed."""
    found = shutil.which("semgrep")
    if found:
        return [found]
    # sys.executable is often a venv symlink into the base interpreter. The
    # console script lives next to that symlink, not next to the real binary.
    sibling = Path(sys.executable).parent / "semgrep"
    if sibling.is_file() and os.access(sibling, os.X_OK):
        return [str(sibling)]
    return None


def has_semgrep_targets(relatives: list[str]) -> bool:
    """True when the walker selected a file the bundled pack can read."""
    return any(Path(relative).suffix.lower() in _SEMGREP_SUFFIXES for relative in relatives)


def build_semgrep_command(executable: list[str], root: Path, rules_dir: Path | None = None) -> list[str]:
    """Argv for an offline scan. The config is the local pack, never a registry id."""
    pack = (rules_dir or RULES_DIR).resolve()
    if pack.as_posix().startswith(("http://", "https://")) or not pack.is_dir():
        raise ValueError("Semgrep config must be the bundled rule directory")
    command = [
        *executable,
        "scan",
        "--metrics=off",
        "--disable-version-check",
        "--oss-only",
        "--no-git-ignore",
        "--no-rewrite-rule-ids",
        "--no-secrets-validation",
        "--quiet",
        "--json",
        "--dataflow-traces",
        "--timeout=20",
        "--timeout-threshold=10",
        f"--max-target-bytes={MAX_TARGET_BYTES}",
        "--config",
        str(pack),
    ]
    for name in sorted(SKIP_DIR_NAMES):
        command.extend(["--exclude", name])
    for pattern in _INCLUDE_GLOBS:
        command.extend(["--include", pattern])
    command.append(str(root))
    return command


def semgrep_environment(home: Path) -> dict[str, str]:
    """Child environment that cannot inherit a registry token or a metrics opt-in."""
    env = {key: value for key, value in os.environ.items() if key.lower() not in _ENV_DROP}
    env["HOME"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["SEMGREP_SEND_METRICS"] = "off"
    return env


def map_severity(severity: str, metadata: dict | None = None) -> str:
    """Map a Semgrep severity onto Maya's scale.

    ``metadata.maya-severity`` wins when it is one of critical, high, medium,
    low, or info. Otherwise ERROR is high, WARNING is medium, and INFO is low.
    """
    data = metadata or {}
    explicit = str(data.get("maya-severity") or "").strip().lower()
    if explicit in SEVERITIES:
        return explicit
    return _SEMGREP_TO_MAYA.get(str(severity or "").strip().upper(), "info")


def mask_evidence(text: str) -> str:
    """Mask secret-like substrings on one line of Semgrep evidence."""
    line = text.splitlines()[0] if text else ""
    line = "".join(char for char in line if char.isprintable() or char == "\t")
    line = line.replace("`", "")[:500]
    spans: list[tuple[int, int, str]] = []
    for rule in RULES:
        for match in rule.pattern.finditer(line):
            value = match.group(rule.group) if rule.group else match.group(0)
            if not value or is_placeholder(value):
                continue
            start, end = match.span(rule.group) if rule.group else match.span()
            spans.append((start, end, mask_secret(value)))
    chosen: list[tuple[int, int, str]] = []
    cursor = -1
    for start, end, replacement in sorted(spans, key=lambda item: (item[0], -(item[1] - item[0]))):
        if start < cursor:
            continue
        chosen.append((start, end, replacement))
        cursor = end
    for start, end, replacement in reversed(chosen):
        line = line[:start] + replacement + line[end:]
    return _QUOTED.sub(_mask_quoted, line)


def merge_findings(
    secret_findings: list[dict[str, object]],
    semgrep_findings: list[dict[str, object]],
) -> list[dict[str, object]]:
    """Keep both passes, dropping a Semgrep secret hit that repeats a secrets finding.

    A logging or crypto-misuse hit on the same line stays. A hardcoded-secret
    Semgrep hit on a line the secrets scanner already reported is dropped,
    because that finding is already masked and more specific.
    """
    secret_lines = {
        (str(item.get("file")), int(item.get("line") or 0))
        for item in secret_findings
        if str(item.get("category") or "") == "secrets"
    }
    merged = list(secret_findings)
    seen = {
        (str(item.get("file")), int(item.get("line") or 0), str(item.get("rule_id") or "")) for item in secret_findings
    }
    for finding in semgrep_findings:
        key = (str(finding.get("file")), int(finding.get("line") or 0), str(finding.get("rule_id") or ""))
        if key in seen:
            continue
        if key[:2] in secret_lines and _overlaps_secret(finding):
            continue
        seen.add(key)
        merged.append(finding)
    return _prefer_traced_findings(merged)


def load_rule_catalog(rules_dir: Path | None = None) -> tuple[list[dict[str, str]], list[str]]:
    """Read id, title, and Maya severity from the bundled YAML pack."""
    pack = rules_dir or RULES_DIR
    catalog: list[dict[str, str]] = []
    notes: list[str] = []
    if not pack.is_dir():
        return [], ["The bundled Semgrep rule pack is missing."]
    for path in sorted(pack.rglob("*.yaml")):
        try:
            loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            notes.append(f"ignored an unreadable Semgrep rule file {path.name}")
            continue
        rules = loaded.get("rules") if isinstance(loaded, dict) else None
        if not isinstance(rules, list):
            notes.append(f"ignored Semgrep rule file {path.name}")
            continue
        for rule in rules:
            if not isinstance(rule, dict) or not rule.get("id"):
                continue
            metadata = rule.get("metadata") if isinstance(rule.get("metadata"), dict) else {}
            severity = map_severity(str(rule.get("severity") or ""), metadata)
            title = str(metadata.get("title") or rule["id"])
            catalog.append(
                {
                    "id": str(rule["id"]),
                    "name": title[:240],
                    "severity": severity,
                    "source": "semgrep",
                }
            )
    return catalog, notes


def run_semgrep(root: Path, relatives: list[str]) -> SemgrepPass:
    """Scan ``root`` with the bundled pack. A missing binary is a skipped pass."""
    if not has_semgrep_targets(relatives):
        return SemgrepPass([], [], [], False)
    catalog, catalog_notes = load_rule_catalog()
    executable = semgrep_executable()
    if executable is None:
        return SemgrepPass([], [MISSING_NOTE, *catalog_notes], [], False)
    if not RULES_DIR.is_dir():
        return SemgrepPass([], catalog_notes or ["The bundled Semgrep rule pack is missing."], [], False)
    try:
        command = build_semgrep_command(executable, root)
    except ValueError as exc:
        return SemgrepPass([], [f"{_SKIPPED_NOTE} {exc}"], [], False)
    try:
        with tempfile.TemporaryDirectory(prefix="maya-semgrep-home-") as home_name:
            home = Path(home_name)
            _enable_offline_traces(home)
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=SEMGREP_TIMEOUT_SECONDS,
                env=semgrep_environment(home),
                cwd=str(root),
                check=False,
            )
    except subprocess.TimeoutExpired:
        return SemgrepPass(
            [],
            ["Semgrep timed out, so the bundled mobile rule pack was skipped. Secret scanning still ran."],
            [],
            False,
        )
    except (OSError, subprocess.SubprocessError):
        return SemgrepPass([], [_SKIPPED_NOTE], [], False)
    findings, notes, parsed = _parse_semgrep_output(root, completed, catalog)
    if not parsed:
        return SemgrepPass([], [*notes, *catalog_notes], [], False)
    return SemgrepPass(findings[:MAX_FINDINGS], [OFFLINE_NOTE, TAINT_NOTE, *catalog_notes, *notes], catalog, True)


def _parse_semgrep_output(
    root: Path,
    completed: subprocess.CompletedProcess[str],
    catalog: list[dict[str, str]],
) -> tuple[list[dict[str, object]], list[str], bool]:
    payload, notes = _load_json(completed)
    if payload is None:
        return [], notes, False
    errors = payload.get("errors") if isinstance(payload.get("errors"), list) else []
    if errors:
        notes.append(
            f"Semgrep reported {len(errors)} error(s) while scanning. Findings from rules that completed are included."
        )
    known = {item["id"]: item for item in catalog}
    findings: list[dict[str, object]] = []
    seen: set[tuple[str, int, str]] = set()
    results = payload.get("results") if isinstance(payload.get("results"), list) else []
    for result in results:
        if not isinstance(result, dict) or len(findings) >= MAX_FINDINGS:
            break
        finding = _result_to_finding(root, result, known)
        if finding is None:
            continue
        key = (str(finding["file"]), int(finding["line"]), str(finding["rule_id"]))
        if key in seen:
            continue
        seen.add(key)
        findings.append(finding)
    if completed.returncode not in (0, 1) and not findings:
        detail = _failure_detail(completed.stderr, completed.stdout)
        notes.append(f"{_SKIPPED_NOTE} {detail}".strip())
        return [], notes, False
    return findings, notes, True


def _load_json(completed: subprocess.CompletedProcess[str]) -> tuple[dict | None, list[str]]:
    text = completed.stdout or ""
    start = text.find("{")
    if start < 0:
        detail = _failure_detail(completed.stderr, text)
        return None, [f"{_SKIPPED_NOTE} {detail}".strip()]
    try:
        payload = json.loads(text[start:])
    except json.JSONDecodeError:
        detail = _failure_detail(completed.stderr, text[:300])
        return None, [f"{_SKIPPED_NOTE} {detail}".strip()]
    if not isinstance(payload, dict):
        return None, [_SKIPPED_NOTE]
    return payload, []


def _result_to_finding(
    root: Path,
    result: dict,
    known: dict[str, dict[str, str]],
) -> dict[str, object] | None:
    extra = result.get("extra") if isinstance(result.get("extra"), dict) else {}
    metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
    rule_id = _canonical_rule_id(str(result.get("check_id") or ""), known)
    relative = _relative(root, str(result.get("path") or ""))
    start = result.get("start") if isinstance(result.get("start"), dict) else {}
    line = start.get("line")
    column = start.get("col", start.get("column"))
    if not relative or not isinstance(line, int) or line < 1:
        return None
    column_no = column if isinstance(column, int) and column > 0 else 1
    catalog = known.get(rule_id, {})
    severity = map_severity(str(extra.get("severity") or ""), metadata)
    if catalog.get("severity"):
        severity = catalog["severity"]
    title = str(metadata.get("title") or catalog.get("name") or rule_id)[:240]
    message = str(extra.get("message") or metadata.get("message") or title).strip()
    category = str(metadata.get("category") or "semgrep")[:80]
    masvs = str(metadata.get("masvs") or "")[:80]
    impact = str(metadata.get("maya-impact") or "").strip() or (
        "This source pattern weakens a mobile security control."
    )
    remediation = str(metadata.get("remediation") or "").strip() or (
        "Replace the flagged call with the platform API recommended for this control."
    )
    # Semgrep 1.188 replaces extra.lines with "requires login" unless the CLI
    # is authenticated. Read the local line and mask it here instead.
    masked = mask_evidence(_source_line(root, relative, line) or message)
    safe_path = relative.replace("`", "").replace("\n", "")[:500]
    evidence = f"{safe_path}:{line}: {masked}"[:2000]
    trace = parse_dataflow_trace(root, extra.get("dataflow_trace"))
    source = next((step for step in trace if step["kind"] == "source"), None)
    if source:
        poc = (
            f"Open {safe_path}:{line}. Untrusted data at {source['file']}:{source['line']} "
            "reaches this sink. The text stored in this report is masked."
        )
    else:
        poc = (
            f"Open {safe_path}:{line}. Bundled rule {rule_id} matched this source. "
            "The text stored in this report is masked."
        )
    finding: dict[str, object] = {
        "id": _finding_id(rule_id, safe_path, line, column_no),
        "title": title,
        "severity": severity,
        "category": category,
        "masvs": masvs,
        "description": message[:2000],
        "poc": poc[:2000],
        "impact": impact[:2000],
        "remediation": remediation[:2000],
        "evidence": evidence,
        "rule_id": rule_id,
        "rule_name": title,
        "file": safe_path,
        "line": line,
        "column": column_no,
        "match": masked[:200],
        "engine": "semgrep",
    }
    if trace:
        finding["trace"] = trace
    return finding


def parse_dataflow_trace(root: Path, trace: object) -> list[dict[str, object]]:
    """Turn Semgrep's dataflow_trace into masked source, propagator, and sink steps."""
    if not isinstance(trace, dict):
        return []
    steps: list[dict[str, object]] = []
    _walk_trace(root, trace.get("taint_source"), "source", steps)
    for var in trace.get("intermediate_vars") or []:
        if isinstance(var, dict):
            step = _trace_step(root, "propagator", var.get("location"), var.get("content"))
            if step:
                steps.append(step)
    _walk_trace(root, trace.get("taint_sink"), "sink", steps)
    compact: list[dict[str, object]] = []
    seen: set[tuple[str, str, int, str]] = set()
    for step in steps:
        key = (str(step["kind"]), str(step["file"]), int(step["line"]), str(step["snippet"]))
        if key in seen:
            continue
        seen.add(key)
        compact.append(step)
        if len(compact) >= _MAX_TRACE_STEPS:
            break
    return compact


def _enable_offline_traces(home: Path) -> None:
    """Write the local settings Semgrep needs in order to keep dataflow traces.

    The file lives only in the temporary home passed to that process.
    """
    text = _TRACE_SETTINGS
    for folder in (home / ".semgrep", home / ".config" / ".semgrep"):
        folder.mkdir(parents=True, exist_ok=True)
        (folder / "settings.yml").write_text(text, encoding="utf-8")


def _prefer_traced_findings(findings: list[dict[str, object]]) -> list[dict[str, object]]:
    """Drop a pattern finding that repeats a traced finding on the same line and category."""
    traced = {
        (str(item.get("file")), int(item.get("line") or 0), str(item.get("category") or ""))
        for item in findings
        if item.get("trace")
    }
    if not traced:
        return findings
    kept: list[dict[str, object]] = []
    for item in findings:
        key = (str(item.get("file")), int(item.get("line") or 0), str(item.get("category") or ""))
        if not item.get("trace") and key in traced and item.get("engine") == "semgrep":
            continue
        kept.append(item)
    return kept


def _walk_trace(root: Path, node: object, kind: str, steps: list[dict[str, object]]) -> None:
    if not isinstance(node, list) or len(node) != 2 or not isinstance(node[0], str):
        return
    tag, payload = node
    if tag == "CliLoc" and isinstance(payload, list) and len(payload) >= 2:
        step = _trace_step(root, kind, payload[0], payload[1])
        if step:
            steps.append(step)
        return
    if tag != "CliCall" or not isinstance(payload, list) or len(payload) < 3:
        return
    loc = payload[0]
    if isinstance(loc, list) and len(loc) >= 2:
        step = _trace_step(root, "propagator", loc[0], loc[1])
        if step:
            steps.append(step)
    for var in payload[1] or []:
        if isinstance(var, dict):
            step = _trace_step(root, "propagator", var.get("location"), var.get("content"))
            if step:
                steps.append(step)
    _walk_trace(root, payload[2], kind, steps)


def _trace_step(root: Path, kind: str, location: object, content: object) -> dict[str, object] | None:
    if not isinstance(location, dict):
        return None
    relative = _relative(root, str(location.get("path") or ""))
    start = location.get("start") if isinstance(location.get("start"), dict) else {}
    line = start.get("line")
    column = start.get("col", start.get("column"))
    if not relative or not isinstance(line, int) or line < 1:
        return None
    column_no = column if isinstance(column, int) and column > 0 else 1
    raw = content if isinstance(content, str) else ""
    if not raw.strip() or raw.strip() == "requires login":
        raw = _source_line(root, relative, line)
    snippet = mask_evidence(raw)
    if not snippet.strip():
        return None
    safe_path = relative.replace("`", "").replace("\n", "")[:500]
    return {
        "kind": kind,
        "file": safe_path,
        "line": line,
        "column": column_no,
        "snippet": snippet[:240],
    }


def _source_line(root: Path, relative: str, line: int) -> str:
    path = (root / relative).resolve()
    try:
        path.relative_to(root.resolve())
    except ValueError:
        return ""
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return ""
    rows = text.splitlines()
    if line > len(rows):
        return ""
    return rows[line - 1]


def _canonical_rule_id(check_id: str, known: dict[str, dict[str, str]]) -> str:
    if check_id in known:
        return check_id
    for rule_id in known:
        if check_id.endswith("." + rule_id):
            return rule_id
    return check_id


def _relative(root: Path, raw: str) -> str | None:
    text = raw.replace("\\", "/").strip()
    if not text:
        return None
    path = Path(text)
    if path.is_absolute():
        try:
            relative = path.resolve().relative_to(root.resolve())
        except ValueError:
            return None
    else:
        relative = Path(os.path.normpath(text))
        if ".." in relative.parts:
            return None
    if any(part.lower() in SKIP_DIR_NAMES for part in relative.parts):
        return None
    rendered = relative.as_posix()
    if rendered in {"", "."}:
        return None
    return rendered


def _overlaps_secret(finding: dict[str, object]) -> bool:
    category = str(finding.get("category") or "")
    rule_id = str(finding.get("rule_id") or "")
    if category in _SECRET_CATEGORIES:
        return True
    return any(marker in rule_id for marker in _SECRET_RULE_MARKERS)


def _mask_quoted(match: re.Match[str]) -> str:
    body = match.group("body")
    if is_placeholder(body) or "/" in body or " " in body or "*" in body:
        return match.group(0)
    if not _literal_entropy(body):
        return match.group(0)
    return match.group("q") + mask_secret(body) + match.group("q")


def _literal_entropy(value: str) -> bool:
    if len(value) < 16 or len(set(value)) < 6 or re.search(r"\d", value) is None:
        return False
    return shannon_entropy(value) >= 3.5


def _finding_id(rule_id: str, path: str, line: int, column: int) -> str:
    return hashlib.sha256(f"{rule_id}|{path}|{line}|{column}".encode()).hexdigest()[:16]


def _failure_detail(stderr: str, stdout: str) -> str:
    text = (stderr or stdout or "").strip().splitlines()
    if not text:
        return ""
    return mask_evidence(text[-1])[:300]
