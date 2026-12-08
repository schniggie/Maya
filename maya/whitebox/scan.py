"""Run a device-free source scan and write the static reports."""

from __future__ import annotations

import tempfile
from pathlib import Path

from maya.static.rules import severity_stats
from maya.static.scan import write_scan_reports
from maya.whitebox.ingest import (
    CloneError,
    classify_source,
    clone_repository,
    read_source_text,
    source_label,
    walk_source,
)
from maya.whitebox.secrets import MAX_FINDINGS, RULES, load_allowlist, scan_text
from maya.whitebox.semgrep_scan import merge_findings, run_semgrep


def run_whitebox_scan(source: str, output_dir: str | None = None, target: str | None = None) -> dict:
    """Scan a source directory or a git URL for secrets, patterns, and taint.

    A git URL is shallow-cloned into a temporary directory that is removed
    before this function returns. Findings use paths relative to that tree.
    The raw secret is not stored on the report. Semgrep uses the bundled rule
    pack, including taint rules, and does not contact a registry. When
    ``output_dir`` is set and the scan succeeds, the four static reports are
    written.
    """
    try:
        kind = classify_source(source)
    except ValueError as exc:
        return _error(str(exc))
    if kind == "missing":
        return _error(f"Source not found: {source}")
    if kind == "git":
        try:
            with tempfile.TemporaryDirectory(prefix="maya-whitebox-") as tmp:
                dest = Path(tmp) / "src"
                clone_repository(source, dest)
                report = _scan_directory(dest, display=source, target=target)
        except CloneError as exc:
            return _error(str(exc))
    else:
        report = _scan_directory(Path(source), display=source, target=target)
    if output_dir and report.get("status") == "ok":
        write_scan_reports(output_dir, report)
        report["output_dir"] = str(output_dir)
    return report


def _scan_directory(root: Path, *, display: str, target: str | None) -> dict:
    if not root.is_dir():
        return _error(f"Source not found: {display}")
    allowlist, notes = load_allowlist(root)
    walked = walk_source(root)
    findings: list[dict[str, object]] = []
    scanned = 0
    for path, relative in zip(walked.files, walked.relatives, strict=True):
        text = read_source_text(path)
        if text is None:
            walked.skipped_unreadable += 1
            continue
        scanned += 1
        findings.extend(scan_text(relative, text, allowlist))
        if len(findings) >= MAX_FINDINGS:
            notes.append(f"stopped after {MAX_FINDINGS} findings")
            findings = findings[:MAX_FINDINGS]
            break
    semgrep = run_semgrep(root, walked.relatives)
    notes.extend(semgrep.notes)
    findings = merge_findings(findings, semgrep.findings)
    findings.sort(key=lambda item: (str(item["file"]), int(item["line"]), int(item["column"]), str(item["rule_id"])))
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
        if not any(note.startswith("stopped after") for note in notes):
            notes.append(f"stopped after {MAX_FINDINGS} findings")
    skipped = walked.skipped_large + walked.skipped_binary + walked.skipped_symlink + walked.skipped_unreadable
    notes = _notes(
        notes,
        walked.skipped_large,
        walked.skipped_binary,
        walked.skipped_symlink,
        walked.truncated,
        scanned,
    )
    label = target or source_label(display)
    stats = severity_stats(findings)  # type: ignore[arg-type]
    return {
        "status": "ok",
        "scanner": "maya-whitebox",
        "kind": "whitebox",
        "summary": f"{stats['findings']} whitebox findings for {label}",
        "target": label,
        "source": display,
        "artifact": display,
        "package": label,
        "files_scanned": scanned,
        "files_skipped": skipped,
        "rules": [
            {"id": rule.rule_id, "name": rule.name, "severity": rule.severity, "source": "secrets"} for rule in RULES
        ]
        + semgrep.rules,
        "findings": findings,
        "api_endpoints": [],
        "stats": stats,
        "notes": notes,
    }


def _notes(
    notes: list[str],
    skipped_large: int,
    skipped_binary: int,
    skipped_symlink: int,
    truncated: bool,
    scanned: int,
) -> list[str]:
    collected = [
        "Detection only. Matched values are masked and are not sent anywhere.",
        *notes,
    ]
    if skipped_large:
        collected.append(f"Skipped {skipped_large} file(s) larger than 1 MiB.")
    if skipped_binary:
        collected.append(f"Skipped {skipped_binary} binary file(s).")
    if skipped_symlink:
        collected.append(f"Skipped {skipped_symlink} symlink(s).")
    if truncated:
        collected.append("Stopped early because the source tree exceeded the file or byte budget.")
    if scanned == 0:
        collected.append("No source or configuration files matched the whitebox include list.")
    return collected


def _error(message: str) -> dict[str, str]:
    return {"status": "error", "error": message, "scanner": "maya-whitebox"}
