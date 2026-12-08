"""Detect hardcoded secrets in source text.

Matched values are masked before they are stored on a finding. This module
does not print a full secret, transmit it, or contact a remote service with it.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from pathlib import Path

MAX_FINDINGS = 500
ALLOWLIST_NAME = ".maya-secrets-allow"
MAX_ALLOWLIST_BYTES = 64 * 1024
MAX_ALLOWLIST_PATTERN_CHARS = 256
MAX_LINE_CHARS = 100_000

IMPACT = "Anyone who can read this source can copy the credential and use it until it is rotated."
_EDGE_L = r"(?<![A-Za-z0-9_-])"
_EDGE_R = r"(?![A-Za-z0-9_-])"
_PLACEHOLDER = re.compile(
    r"(?i)(example|changeme|change[-_]?me|placeholder|redacted|your[-_]?(?:api[-_]?)?(?:key|secret|token))"
)
_PLACEHOLDER_EXACT = re.compile(
    r"(?i)^(?:example|changeme|change[-_]?me|placeholder|redacted|dummy|fake|sample|fixture|"
    r"password|secret|token|apikey|api[-_]?key|none|null|undefined|test|todo|fixme|"
    r"your[-_]?(?:api[-_]?)?(?:key|secret|token)|insert[-_]?(?:key|secret|token)|"
    r"x{4,}|y{4,}|\*{4,}|0{4,}|1{4,})$"
)
_TEMPLATE = re.compile(r"^(?:\$\{.*\}|\{\{.*\}\}|<.*>|%[sd])$")
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_INLINE = re.compile(r"maya-ignore-secrets(?!-file)(?:\s*:\s*([A-Za-z0-9._-]+))?", re.IGNORECASE)
_FILE_IGNORE = re.compile(r"maya-ignore-secrets-file", re.IGNORECASE)
# A single-character boundary. The keyword itself carries `.`, `_`, and `-`,
# so this does not nest quantifiers on the text before the name.
_ASSIGN_PREFIX = r"(?:^|[^A-Za-z0-9])"


@dataclass(frozen=True, slots=True)
class SecretRule:
    rule_id: str
    name: str
    severity: str
    description: str
    remediation: str
    pattern: re.Pattern[str]
    group: int = 0
    entropy: bool = False
    literal: bool = False


@dataclass(frozen=True, slots=True)
class AllowEntry:
    rule_id: str | None
    path: str | None
    line: int | None


@dataclass(frozen=True, slots=True)
class Allowlist:
    entries: tuple[AllowEntry, ...] = ()

    def suppresses(self, rule_id: str, relative: str, line: int) -> bool:
        for entry in self.entries:
            if entry.rule_id is not None and entry.rule_id != rule_id:
                continue
            if entry.path is not None and not path_matches(entry.path, relative):
                continue
            if entry.line is not None and entry.line != line:
                continue
            return True
        return False

    def for_file(self, relative: str) -> Allowlist:
        """Entries that apply to ``relative``, with the path check already done."""
        kept = [
            AllowEntry(entry.rule_id, None, entry.line)
            for entry in self.entries
            if entry.path is None or path_matches(entry.path, relative)
        ]
        return Allowlist(tuple(kept))


def _token(body: str) -> str:
    return _EDGE_L + body + _EDGE_R


RULES: tuple[SecretRule, ...] = (
    SecretRule(
        rule_id="maya.secrets.private-key",
        name="Private key material",
        severity="critical",
        description=(
            "A private key header is present in source. This includes a PEM block embedded "
            "in a GCP service-account JSON file and an OpenSSH private key."
        ),
        remediation=(
            "Remove the private key from the repository, rotate it, and store the replacement "
            "in a keystore or secret manager. A public key may stay in source."
        ),
        pattern=re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
    ),
    SecretRule(
        rule_id="maya.secrets.aws-access-key-id",
        name="AWS access key ID",
        severity="high",
        description="An AWS access key id (AKIA or ASIA) is hardcoded. It identifies an IAM principal.",
        remediation="Rotate the IAM access key and keep the replacement outside the repository. Prefer a role.",
        pattern=re.compile(_token(r"(?:AKIA|ASIA)[0-9A-Z]{16}")),
    ),
    SecretRule(
        rule_id="maya.secrets.aws-secret-access-key",
        name="AWS secret access key",
        severity="critical",
        description="An AWS secret access key is assigned in source.",
        remediation="Rotate the IAM secret access key and purge it from source. Prefer a role over long-lived keys.",
        pattern=re.compile(
            r"(?i)(?:aws[_.-]?secret[_.-]?access[_.-]?key|aws[_.-]?secret[_.-]?key)"
            r"\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"
        ),
        group=1,
    ),
    SecretRule(
        rule_id="maya.secrets.gcp-api-key",
        name="Google API key",
        severity="high",
        description="A Google API key (AIza) is hardcoded.",
        remediation="Restrict the API key and load it from an uncommitted config file or a secret manager.",
        pattern=re.compile(_token(r"AIza[0-9A-Za-z_-]{35}")),
    ),
    SecretRule(
        rule_id="maya.secrets.google-oauth-secret",
        name="Google OAuth client secret",
        severity="high",
        description="A Google OAuth client secret (GOCSPX) is hardcoded.",
        remediation="Rotate the OAuth client secret and keep it on the server that performs the token exchange.",
        pattern=re.compile(_token(r"GOCSPX-[A-Za-z0-9_-]{28}")),
    ),
    SecretRule(
        rule_id="maya.secrets.azure-storage-key",
        name="Azure storage account key",
        severity="critical",
        description="An Azure storage AccountKey is hardcoded.",
        remediation="Rotate the storage account key and keep the connection string out of source.",
        pattern=re.compile(r"(?i)AccountKey=([A-Za-z0-9+/=]{60,100})"),
        group=1,
    ),
    SecretRule(
        rule_id="maya.secrets.firebase-server-key",
        name="Firebase server key",
        severity="high",
        description="A legacy Firebase server key is hardcoded.",
        remediation="Revoke the Firebase server key and mint short-lived credentials on a trusted server.",
        pattern=re.compile(_token(r"AAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140}")),
    ),
    SecretRule(
        rule_id="maya.secrets.slack-token",
        name="Slack token",
        severity="high",
        description="A Slack token (xoxb, xoxp, xoxa, xoxr, or xoxs) is hardcoded.",
        remediation="Regenerate the Slack token and load it from the environment.",
        pattern=re.compile(_token(r"xox[baprs]-[0-9A-Za-z-]{10,80}")),
    ),
    SecretRule(
        rule_id="maya.secrets.slack-webhook",
        name="Slack webhook URL",
        severity="high",
        description="A Slack incoming-webhook URL is hardcoded. The URL is a credential.",
        remediation="Regenerate the webhook URL and load the replacement from the environment.",
        pattern=re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,20}/B[A-Z0-9]{6,20}/[A-Za-z0-9]{16,40}"),
    ),
    SecretRule(
        rule_id="maya.secrets.jwt",
        name="JSON Web Token",
        severity="high",
        description="A JSON Web Token is hardcoded.",
        remediation="Revoke the token and mint a new one at runtime. Do not commit bearer tokens.",
        pattern=re.compile(_token(r"eyJ[A-Za-z0-9_-]{10,200}\.[A-Za-z0-9_-]{10,400}\.[A-Za-z0-9_-]{10,200}")),
    ),
    SecretRule(
        rule_id="maya.secrets.stripe-live-key",
        name="Stripe live secret key",
        severity="critical",
        description="A Stripe live secret key is hardcoded.",
        remediation="Roll the Stripe live key and load the replacement from a secret manager.",
        pattern=re.compile(_token(r"sk_live_[0-9A-Za-z]{20,120}")),
    ),
    SecretRule(
        rule_id="maya.secrets.api-token",
        name="Known API token",
        severity="high",
        description="A GitHub, npm, PyPI, or SendGrid token is hardcoded.",
        remediation="Revoke the token with the issuing service and keep the replacement out of source.",
        pattern=re.compile(
            _token(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}")
            + r"|"
            + _token(r"github_pat_[A-Za-z0-9_]{22,80}")
            + r"|"
            + _token(r"npm_[A-Za-z0-9]{36}")
            + r"|"
            + _token(r"pypi-" r"AgEIcHlwaS5vcmc[A-Za-z0-9_-]{20,80}")
            + r"|"
            + _token(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}")
        ),
    ),
    SecretRule(
        rule_id="maya.secrets.oauth-client-secret",
        name="OAuth client secret or token",
        severity="high",
        description="An OAuth client secret or access, refresh, or id token is assigned in source.",
        remediation="Revoke the credential and refresh it at runtime from a secure store.",
        pattern=re.compile(
            r"(?ix)"
            + _ASSIGN_PREFIX
            + r"(?:oauth[_.-]?token|access[_.-]?token|refresh[_.-]?token|id[_.-]?token|client[_.-]?secret)"
            + r"\s*[:=]\s*['\"]?([A-Za-z0-9._~+/-]{16,120})"
        ),
        group=1,
        literal=True,
    ),
    SecretRule(
        rule_id="maya.secrets.password-config",
        name="Password in configuration",
        severity="high",
        description="A password is assigned in a source or configuration file.",
        remediation=(
            "Remove the password from configuration, rotate it, and inject it from a secret manager "
            "or the platform keystore."
        ),
        pattern=re.compile(r"(?ix)" + _ASSIGN_PREFIX + r"(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^'\"\s#]{8,80})"),
        group=1,
        literal=True,
    ),
    SecretRule(
        rule_id="maya.secrets.generic-high-entropy",
        name="Generic high-entropy secret",
        severity="medium",
        description=("A secret-like name is assigned a high-entropy value that does not match a more specific rule."),
        remediation=(
            "Move the value to a secret manager. High-entropy assignments to secret-like names are often credentials."
        ),
        pattern=re.compile(
            r"(?ix)"
            + _ASSIGN_PREFIX
            + r"(?:api[_.-]?key|apikey|access[_.-]?key|secret[_.-]?key|client[_.-]?secret|"
            + r"credential|auth[_.-]?token|access[_.-]?token|refresh[_.-]?token|secret|token)"
            + r"\s*[:=]\s*['\"]?([A-Za-z0-9+/_.=-]{20,200})"
        ),
        group=1,
        entropy=True,
        literal=True,
    ),
)

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}
SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})


def mask_secret(value: str) -> str:
    """Return a short redacted form of a matched value.

    Private-key headers are kept, because the header is not key material.
    Every other value keeps a four-character prefix when it is long enough to
    identify the credential type, and the rest is dropped.
    """
    line = value.splitlines()[0].strip() if value else ""
    line = "".join(char for char in line if char.isprintable() and char != "`")
    if line.startswith("-----BEGIN") and "PRIVATE KEY" in line:
        return line[:120]
    if len(line) < 12:
        return "********"
    return line[:4] + "********"


def shannon_entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    length = len(value)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def path_matches(pattern: str, relative: str) -> bool:
    """Match an allowlist path, a directory prefix, or a single-segment glob."""
    pattern = _norm_path(pattern)
    relative = _norm_path(relative)
    if not pattern or len(pattern) > MAX_ALLOWLIST_PATTERN_CHARS:
        return False
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        return relative == prefix or relative.startswith(prefix + "/")
    if pattern.endswith("/"):
        prefix = pattern.rstrip("/")
        return relative == prefix or relative.startswith(prefix + "/")
    if "*" in pattern or "?" in pattern:
        return _glob_match(pattern, relative)
    return relative == pattern


def parse_allowlist(text: str) -> tuple[Allowlist, list[str]]:
    """Parse ``.maya-secrets-allow`` text.

    A line is a rule id, ``path:<glob>``, ``<rule-id>:<path>``, or
    ``<rule-id>:<path>:<line>``. ``#`` starts a comment.
    """
    entries: list[AllowEntry] = []
    notes: list[str] = []
    known = set(RULES_BY_ID)
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if len(entries) >= 1_000:
            notes.append("stopped reading the allowlist after 1000 entries")
            break
        if line.startswith("path:"):
            _append_path(entries, notes, None, line[5:].strip(), None)
            continue
        rule_id, separator, rest = line.partition(":")
        if rule_id.startswith("maya.") and rule_id not in known:
            notes.append(f"ignored unknown allowlist rule {rule_id}")
            continue
        if separator and rule_id in known:
            path_part, line_sep, line_no = rest.rpartition(":")
            if line_sep and line_no.isdigit() and path_part and int(line_no) > 0:
                _append_path(entries, notes, rule_id, path_part, int(line_no))
            elif rest:
                _append_path(entries, notes, rule_id, rest, None)
            else:
                notes.append(f"ignored an empty allowlist path for {rule_id}")
            continue
        if line in known:
            entries.append(AllowEntry(line, None, None))
            continue
        _append_path(entries, notes, None, line, None)
    return Allowlist(tuple(entries)), notes


def load_allowlist(root: Path) -> tuple[Allowlist, list[str]]:
    """Load ``.maya-secrets-allow`` from the source root. Symlinks are ignored."""
    path = root / ALLOWLIST_NAME
    if not path.exists():
        return Allowlist(), []
    if path.is_symlink():
        return Allowlist(), ["ignored allowlist symlink"]
    if not path.is_file():
        return Allowlist(), ["ignored allowlist that is not a file"]
    try:
        if path.stat().st_size > MAX_ALLOWLIST_BYTES:
            return Allowlist(), [f"ignored allowlist larger than {MAX_ALLOWLIST_BYTES} bytes"]
        with path.open("rb") as handle:
            data = handle.read(MAX_ALLOWLIST_BYTES + 1)
    except OSError:
        return Allowlist(), ["could not read the allowlist"]
    if len(data) > MAX_ALLOWLIST_BYTES:
        return Allowlist(), [f"ignored allowlist larger than {MAX_ALLOWLIST_BYTES} bytes"]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return Allowlist(), ["ignored an allowlist that is not UTF-8"]
    if text.startswith("\ufeff"):
        text = text[1:]
    return parse_allowlist(text)


def scan_text(relative_path: str, text: str, allowlist: Allowlist | None = None) -> list[dict[str, object]]:
    """Scan one file. Findings contain the masked match, never the raw value."""
    relative = _norm_path(relative_path) or relative_path
    chosen = (allowlist or Allowlist()).for_file(relative)
    lines = text.splitlines()
    if _file_ignored(lines):
        return []
    specific = [rule for rule in RULES if not rule.entropy]
    generic = [rule for rule in RULES if rule.entropy]
    findings: list[dict[str, object]] = []
    for index, line in enumerate(lines, start=1):
        if len(findings) >= MAX_FINDINGS:
            break
        skipped = _ignored_rules(lines, index)
        if "*" in skipped:
            continue
        scanned = line if len(line) <= MAX_LINE_CHARS else line[:MAX_LINE_CHARS]
        spans: list[tuple[int, int]] = []
        for rule in specific:
            if rule.rule_id in skipped or chosen.suppresses(rule.rule_id, relative, index):
                continue
            for match in rule.pattern.finditer(scanned):
                value = _matched_value(rule, match)
                if not value or is_placeholder(value):
                    continue
                if rule.literal and not _looks_like_literal(value):
                    continue
                span = match.span(rule.group) if rule.group else match.span()
                findings.append(_finding(rule, relative, index, span[0] + 1, value))
                spans.append(span)
                if len(findings) >= MAX_FINDINGS:
                    break
        for rule in generic:
            if len(findings) >= MAX_FINDINGS:
                break
            if rule.rule_id in skipped or chosen.suppresses(rule.rule_id, relative, index):
                continue
            for match in rule.pattern.finditer(scanned):
                value = _matched_value(rule, match)
                span = match.span(rule.group) if rule.group else match.span()
                if not value or is_placeholder(value) or _overlaps(spans, span[0], span[1]):
                    continue
                if rule.literal and not _looks_like_literal(value):
                    continue
                if not _high_entropy(value):
                    continue
                findings.append(_finding(rule, relative, index, span[0] + 1, value))
                spans.append(span)
                if len(findings) >= MAX_FINDINGS:
                    break
    return findings


def is_placeholder(value: str) -> bool:
    """True for obvious sample values such as ``example``, ``changeme``, and ``xxxx``."""
    text = value.strip().strip("'\"")
    if not text:
        return True
    if _TEMPLATE.fullmatch(text) or _PLACEHOLDER_EXACT.fullmatch(text):
        return True
    if _PLACEHOLDER.search(text):
        return True
    folded = text.lower()
    if len(set(folded)) <= 2:
        return True
    return bool(re.search(r"x{4,}", folded) and len(set(folded)) <= 4)


def _finding(rule: SecretRule, relative: str, line: int, column: int, value: str) -> dict[str, object]:
    masked = mask_secret(value)
    safe_path = relative.replace("`", "").replace("\n", "")[:500]
    digest = hashlib.sha256(f"{rule.rule_id}|{safe_path}|{line}|{column}".encode()).hexdigest()[:16]
    evidence = f"{safe_path}:{line}: {masked}"
    return {
        "id": digest,
        "title": rule.name,
        "severity": rule.severity,
        "category": "secrets",
        "masvs": "MASVS-STORAGE-1",
        "description": rule.description,
        "poc": f"Open {safe_path}:{line}. The matched characters in this report are masked.",
        "impact": IMPACT,
        "remediation": rule.remediation,
        "evidence": evidence[:2000],
        "rule_id": rule.rule_id,
        "rule_name": rule.name,
        "file": safe_path,
        "line": line,
        "column": column,
        "match": masked,
    }


def _matched_value(rule: SecretRule, match: re.Match[str]) -> str:
    if rule.group:
        return match.group(rule.group) or ""
    return match.group(0) or ""


def _looks_like_literal(value: str) -> bool:
    return _IDENTIFIER.fullmatch(value) is None or re.search(r"\d", value) is not None


def _high_entropy(value: str) -> bool:
    if len(value) < 20 or len(set(value)) < 6 or not re.search(r"\d", value):
        return False
    return shannon_entropy(value) >= 3.5


def _file_ignored(lines: list[str]) -> bool:
    return any(_FILE_IGNORE.search(line) for line in lines[:40])


def _ignored_rules(lines: list[str], index: int) -> set[str]:
    skipped: set[str] = set()
    for line_no in (index, index - 1):
        if line_no < 1 or line_no > len(lines):
            continue
        match = _INLINE.search(lines[line_no - 1])
        if match:
            skipped.add(match.group(1) or "*")
    return skipped


def _overlaps(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    return any(start < stop and end > begin for begin, stop in spans)


def _append_path(
    entries: list[AllowEntry],
    notes: list[str],
    rule_id: str | None,
    path: str,
    line: int | None,
) -> None:
    if not path:
        notes.append("ignored an empty allowlist path")
        return
    if len(path) > MAX_ALLOWLIST_PATTERN_CHARS:
        notes.append(f"ignored an allowlist path longer than {MAX_ALLOWLIST_PATTERN_CHARS} characters")
        return
    entries.append(AllowEntry(rule_id, path, line))


def _glob_match(pattern: str, text: str) -> bool:
    """Match ``*`` and ``?`` without crossing ``/`` and without a regex engine.

    Each ``*`` or ``?`` applies inside one path segment. Matching is a
    linear scan of that segment, so a long run of stars cannot backtrack.
    """
    pattern_parts = pattern.split("/")
    text_parts = text.split("/")
    if len(pattern_parts) != len(text_parts):
        return False
    return all(_segment_match(part, segment) for part, segment in zip(pattern_parts, text_parts, strict=True))


def _segment_match(pattern: str, text: str) -> bool:
    if len(pattern) > MAX_ALLOWLIST_PATTERN_CHARS or len(text) > 512:
        return False
    matched = [False] * (len(text) + 1)
    matched[0] = True
    for symbol in pattern:
        nxt = [False] * (len(text) + 1)
        if symbol == "*":
            seen = False
            for index, earlier in enumerate(matched):
                seen = seen or earlier
                nxt[index] = seen
        elif symbol == "?":
            for index in range(1, len(text) + 1):
                nxt[index] = matched[index - 1]
        else:
            for index in range(1, len(text) + 1):
                nxt[index] = matched[index - 1] and text[index - 1] == symbol
        matched = nxt
    return matched[-1]


def _norm_path(path: str) -> str:
    text = path.strip().replace("\\", "/").lstrip("/")
    while text.startswith("./"):
        text = text[2:]
    return text
