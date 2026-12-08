"""Device-free tests for source ingestion and the hardcoded-secrets scanner.

The credential-shaped strings in this module are synthetic fixtures. They are
not live credentials.
"""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

from maya.main import cli
from maya.static.sarif import report_to_sarif
from maya.static.scan import static_scan_exit_code
from maya.whitebox.ingest import (
    CloneError,
    classify_source,
    clone_repository,
    source_label,
    validate_git_url,
    walk_source,
)
from maya.whitebox.scan import run_whitebox_scan
from maya.whitebox.secrets import RULES, SEVERITIES, mask_secret, parse_allowlist, path_matches, scan_text

# Fragments are joined in the test process. The committed file does not contain
# a contiguous credential-shaped literal.
AWS_LIVE = "AKIA" + "IOSFODNN7REAL99X"
ASIA_LIVE = "ASIA" + "IOSFODNN7REAL99X"
AWS_SAMPLE = "AKIA" + "IOSFODNN7EXAMPLE"
AWS_ASSIGNED = "wJalrXUtnFEMI/K7MDEN" + "G/bPxRfiCYrealKEY12x"
AWS_DOC_SAMPLE = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
GENERIC = "Ab3dE9fG1hJ2kL4mN6pQ8r"
CONFIG_VALUE = "s3cret-Value-99"
OAUTH = "c9F2kLm0pQ7sT4vX8yZ1"
GOOGLE = "AIza" + "abcdefghijklmnopqrstuvwxyz012345678"
OAUTH_GOOGLE = "GOCSPX-" + "Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0QrSt"
FIREBASE = "AAAA" + "bcdEF12" + ":" + ("Ab3" * 46) + "cd"
SLACK = "xoxb-" + "maya-fixture-token"
SLACK_IGNORED = "xoxb-" + "ignored-fixture-tok"
WEBHOOK = "https://hooks.slack.com/services/" + "T0A1B2C3D/" + "B0E1F2G3H/" + "AbCdEfGhIjKlMnOpQrSt"
JWT = "eyJhbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiJtYXlhLXRlc3QifQ" + "." + "abcdefghijklmnopqrstuv"
STRIPE = "sk_" + "live_" + "MayaTestKey000000000000"
GITHUB = "ghp_" + ("Ab3cD9" * 6)
NPM = "npm_" + ("Ab3cD9" * 6)
PYPI = "pypi-" + "AgEIcHlwaS5vcmc" + ("Ab3cD9" * 4)
SENDGRID = "SG" + "." + "aB3dE9fG1hJ2kL4mN6pQ8r" + "." + ("Ab3cD9eF2gH4iJ6" * 3)[:43]
AZURE = "Aa1Bb2Cc3" * 8
PEM_BODY = "MIIEfakePrivateKeyMaterial99"
JSON_BODY = "MIIEjsonPrivateKeyMaterial99"

EXPECTED_SEVERITY = {
    "maya.secrets.private-key": "critical",
    "maya.secrets.aws-access-key-id": "high",
    "maya.secrets.aws-secret-access-key": "critical",
    "maya.secrets.gcp-api-key": "high",
    "maya.secrets.google-oauth-secret": "high",
    "maya.secrets.azure-storage-key": "critical",
    "maya.secrets.firebase-server-key": "high",
    "maya.secrets.slack-token": "high",
    "maya.secrets.slack-webhook": "high",
    "maya.secrets.jwt": "high",
    "maya.secrets.stripe-live-key": "critical",
    "maya.secrets.api-token": "high",
    "maya.secrets.oauth-client-secret": "high",
    "maya.secrets.password-config": "high",
    "maya.secrets.generic-high-entropy": "medium",
}


def test_rule_catalog_matches_the_documented_set() -> None:
    assert {rule.rule_id: rule.severity for rule in RULES} == EXPECTED_SEVERITY
    assert len({rule.rule_id for rule in RULES}) == len(RULES)
    assert {rule.severity for rule in RULES} <= SEVERITIES


def test_mask_secret_keeps_a_prefix_and_drops_the_rest() -> None:
    assert mask_secret(AWS_LIVE) == "AKIA********"
    assert mask_secret(CONFIG_VALUE) == "s3cr********"
    assert mask_secret("short") == "********"
    assert mask_secret("-----BEGIN PRIVATE KEY-----\n" + PEM_BODY) == "-----BEGIN PRIVATE KEY-----"
    assert PEM_BODY not in mask_secret("-----BEGIN PRIVATE KEY-----\n" + PEM_BODY)


@pytest.mark.parametrize(
    ("rule_id", "source", "secret"),
    [
        ("maya.secrets.aws-access-key-id", f'key = "{AWS_LIVE}"', AWS_LIVE),
        ("maya.secrets.aws-access-key-id", f'key = "{ASIA_LIVE}"', ASIA_LIVE),
        ("maya.secrets.aws-secret-access-key", f'aws_secret_access_key = "{AWS_ASSIGNED}"', AWS_ASSIGNED),
        ("maya.secrets.gcp-api-key", f'api = "{GOOGLE}"', GOOGLE),
        ("maya.secrets.google-oauth-secret", f'secret = "{OAUTH_GOOGLE}"', OAUTH_GOOGLE),
        ("maya.secrets.azure-storage-key", f"AccountKey={AZURE}", AZURE),
        ("maya.secrets.firebase-server-key", f'key = "{FIREBASE}"', FIREBASE),
        ("maya.secrets.slack-token", f'token = "{SLACK}"', SLACK),
        ("maya.secrets.slack-webhook", f'url = "{WEBHOOK}"', WEBHOOK),
        ("maya.secrets.jwt", f'bearer = "{JWT}"', JWT),
        ("maya.secrets.stripe-live-key", f'key = "{STRIPE}"', STRIPE),
        ("maya.secrets.api-token", f'gh = "{GITHUB}"', GITHUB),
        ("maya.secrets.api-token", f'npm = "{NPM}"', NPM),
        ("maya.secrets.api-token", f'pypi = "{PYPI}"', PYPI),
        ("maya.secrets.api-token", f'sg = "{SENDGRID}"', SENDGRID),
        ("maya.secrets.oauth-client-secret", f'client_secret = "{OAUTH}"', OAUTH),
        ("maya.secrets.password-config", f"db.password={CONFIG_VALUE}", CONFIG_VALUE),
        ("maya.secrets.generic-high-entropy", f"api_key={GENERIC}", GENERIC),
        ("maya.secrets.private-key", "-----BEGIN PRIVATE KEY-----", ""),
        ("maya.secrets.private-key", "-----BEGIN OPENSSH PRIVATE KEY-----", ""),
        ("maya.secrets.private-key", "-----BEGIN RSA PRIVATE KEY-----", ""),
    ],
)
def test_rules_detect_planted_values(rule_id: str, source: str, secret: str) -> None:
    findings = scan_text("src/App.java", source + "\n")
    matched = [item for item in findings if item["rule_id"] == rule_id]
    assert len(matched) == 1
    finding = matched[0]
    assert finding["severity"] == EXPECTED_SEVERITY[rule_id]
    assert finding["line"] == 1
    assert finding["file"] == "src/App.java"
    blob = json.dumps(findings)
    if secret:
        assert secret not in blob
        assert secret[4:-2] not in blob
        assert finding["match"] == secret[:4] + "********"
    else:
        assert str(finding["match"]).startswith("-----BEGIN")
        assert "PRIVATE KEY" in str(finding["match"])


@pytest.mark.parametrize(
    "source",
    [
        f'key = "{AWS_SAMPLE}"',
        f'aws_secret_access_key = "{AWS_DOC_SAMPLE}"',
        "db.password=changeme",
        "db.password=xxxxxxxx",
        "api_key=xxxxxxxxxxxxxxxxxxxx",
        "api_key=examplekeyexamplekey12",
        'api_key = "your-api-key-value-here"',
        "password = getPassword",
        "-----BEGIN PUBLIC KEY-----",
        "-----BEGIN CERTIFICATE-----",
        'key = "sk_test_MayaTestKey000000000000"',
        "token=this-is-just-a-long-phrase",
    ],
)
def test_placeholders_and_non_secrets_are_ignored(source: str) -> None:
    assert scan_text("src/App.java", source + "\n") == []


def test_specific_rule_wins_over_generic_entropy_on_the_same_span() -> None:
    findings = scan_text("src/Aws.java", f'api_key = "{AWS_LIVE}"\n')
    assert [item["rule_id"] for item in findings] == ["maya.secrets.aws-access-key-id"]

    secret_line = f'aws_secret_access_key = "{AWS_ASSIGNED}"\n'
    secret_findings = scan_text("src/Aws.java", secret_line)
    assert [item["rule_id"] for item in secret_findings] == ["maya.secrets.aws-secret-access-key"]


def test_line_numbers_masking_and_inline_ignore() -> None:
    source = "\n".join(
        [
            "package demo;",
            "",
            "public final class AwsClient {",
            f'    static final String SAMPLE = "{AWS_SAMPLE}";',
            f'    static final String LIVE = "{AWS_LIVE}";',
            "    // maya-ignore-secrets",
            f'    static final String SLACK = "{SLACK_IGNORED}";',
            f'    static final String OTHER = "{SLACK}";',
            "}",
        ]
    )
    findings = scan_text("src/AwsClient.java", source + "\n")
    rules = {item["rule_id"] for item in findings}
    assert rules == {"maya.secrets.aws-access-key-id", "maya.secrets.slack-token"}
    aws = next(item for item in findings if item["rule_id"] == "maya.secrets.aws-access-key-id")
    slack = next(item for item in findings if item["rule_id"] == "maya.secrets.slack-token")
    assert aws["line"] == 5
    assert aws["column"] == source.splitlines()[4].index(AWS_LIVE) + 1
    assert aws["match"] == "AKIA********"
    assert slack["line"] == 8
    blob = json.dumps(findings)
    assert AWS_LIVE not in blob
    assert AWS_SAMPLE not in blob
    assert SLACK_IGNORED not in blob
    assert SLACK not in blob
    assert "ODNN7REAL" not in blob


def test_rule_specific_inline_ignore_leaves_other_rules() -> None:
    source = "\n".join(
        [
            "// maya-ignore-secrets: maya.secrets.password-config",
            f"db.password={CONFIG_VALUE}",
            f"api_key={GENERIC}",
        ]
    )
    findings = scan_text("config/dev.properties", source + "\n")
    assert [item["rule_id"] for item in findings] == ["maya.secrets.generic-high-entropy"]
    assert findings[0]["line"] == 3
    assert CONFIG_VALUE not in json.dumps(findings)


def test_file_marker_skips_the_whole_file() -> None:
    source = "\n".join(["// maya-ignore-secrets-file", f'key = "{AWS_LIVE}"'])
    assert scan_text("src/Skipped.java", source) == []


def test_same_line_ignore_marker() -> None:
    source = f"db.password={CONFIG_VALUE} # maya-ignore-secrets\n"
    assert scan_text("config/dev.properties", source) == []


def test_allowlist_suppresses_rules_paths_and_lines() -> None:
    text = "\n".join(
        [
            "# fixture allowlist",
            "maya.secrets.jwt",
            "path:vendor/examples/**",
            "maya.secrets.password-config:config/dev.properties",
            "maya.secrets.aws-access-key-id:src/Aws.java:4",
            "config/*.yml",
            "maya.secrets.not-a-rule",
        ]
    )
    allowlist, notes = parse_allowlist(text)
    assert any("not-a-rule" in note for note in notes)
    assert allowlist.suppresses("maya.secrets.jwt", "src/Token.java", 3)
    assert allowlist.suppresses("maya.secrets.aws-access-key-id", "vendor/examples/Key.java", 2)
    assert not allowlist.suppresses("maya.secrets.aws-access-key-id", "src/Aws.java", 5)
    assert allowlist.suppresses("maya.secrets.aws-access-key-id", "src/Aws.java", 4)
    assert allowlist.suppresses("maya.secrets.password-config", "config/dev.properties", 9)
    assert not allowlist.suppresses("maya.secrets.password-config", "config/prod.properties", 9)
    assert allowlist.suppresses("maya.secrets.generic-high-entropy", "config/app.yml", 1)
    assert not allowlist.suppresses("maya.secrets.generic-high-entropy", "config/sub/app.yml", 1)
    assert path_matches("vendor/examples/**", "vendor/examples/nested/Key.java")

    source = "\n".join([f'bearer = "{JWT}"', f"api_key={GENERIC}"])
    findings = scan_text("src/Token.java", source + "\n", allowlist)
    assert [item["rule_id"] for item in findings] == ["maya.secrets.generic-high-entropy"]
    assert JWT not in json.dumps(findings)


def test_pem_body_and_json_private_key_stay_out_of_the_finding() -> None:
    pem = f"-----BEGIN PRIVATE KEY-----\n{PEM_BODY}\n-----END PRIVATE KEY-----\n"
    pem_findings = scan_text("keys/dev.pem", pem)
    assert [item["rule_id"] for item in pem_findings] == ["maya.secrets.private-key"]
    assert pem_findings[0]["line"] == 1
    assert pem_findings[0]["severity"] == "critical"
    assert pem_findings[0]["match"] == "-----BEGIN PRIVATE KEY-----"
    assert PEM_BODY not in json.dumps(pem_findings)

    embedded = (
        '{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\\n'
        + JSON_BODY
        + '\\n-----END PRIVATE KEY-----\\n"}'
    )
    embedded_findings = scan_text("keys/service-account.json", embedded + "\n")
    assert embedded_findings[0]["rule_id"] == "maya.secrets.private-key"
    assert JSON_BODY not in json.dumps(embedded_findings)


def test_walker_includes_source_and_skips_noise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("maya.whitebox.ingest.MAX_SOURCE_FILE_BYTES", 64)
    root = tmp_path / "app"
    files = {
        "src/Main.java": "class Main {}",
        "src/App.kt": "class App",
        "ios/App.swift": "let name = 1",
        "ios/View.m": "@implementation View @end",
        "app/src/main/AndroidManifest.xml": "<manifest/>",
        "app/build.gradle": "plugins { }",
        "app/build.gradle.kts": "plugins { }",
        "gradle.properties": "android.useAndroidX=true",
        "Info.plist": "<plist/>",
        "google-services.json": "{}",
        "config/app.yml": "name: demo",
        ".env": "A=1",
        ".env.local": "B=1",
        "keys/dev.pem": "-----BEGIN PUBLIC KEY-----",
        "id_rsa": "ssh",
        "node_modules/pkg/Secret.java": f'key = "{AWS_LIVE}"',
        "build/R.java": "class R {}",
        ".git/secret.properties": f"token={JWT}",
        ".gradle/cache.properties": "x=1",
        "Pods/SDK.swift": "let x = 1",
        "src/icon.png": "not-text",
        "src/lib.so": "binary",
    }
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    (root / "src" / "Bad.java").write_bytes(b"class Bad {\x00}\n")
    (root / "big.properties").write_text("x" * 80, encoding="utf-8")
    outside = tmp_path / "outside.java"
    outside.write_text(f'class Outside {{ String k = "{AWS_LIVE}"; }}', encoding="utf-8")
    (root / "src" / "Link.java").symlink_to(outside)
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    (outside_dir / "Hidden.java").write_text(f'class Hidden {{ String k = "{AWS_LIVE}"; }}', encoding="utf-8")
    (root / "linked").symlink_to(outside_dir, target_is_directory=True)

    walked = walk_source(root)
    relatives = set(walked.relatives)
    assert "src/Main.java" in relatives
    assert "src/App.kt" in relatives
    assert "ios/App.swift" in relatives
    assert "ios/View.m" in relatives
    assert "app/src/main/AndroidManifest.xml" in relatives
    assert "app/build.gradle" in relatives
    assert "app/build.gradle.kts" in relatives
    assert "gradle.properties" in relatives
    assert "Info.plist" in relatives
    assert "google-services.json" in relatives
    assert "config/app.yml" in relatives
    assert ".env" in relatives
    assert ".env.local" in relatives
    assert "keys/dev.pem" in relatives
    assert "id_rsa" in relatives
    assert "node_modules/pkg/Secret.java" not in relatives
    assert "build/R.java" not in relatives
    assert ".git/secret.properties" not in relatives
    assert ".gradle/cache.properties" not in relatives
    assert "Pods/SDK.swift" not in relatives
    assert "src/icon.png" not in relatives
    assert "src/lib.so" not in relatives
    assert "src/Bad.java" not in relatives
    assert "src/Link.java" not in relatives
    assert "big.properties" not in relatives
    assert all("Hidden.java" not in item for item in relatives)
    assert walked.skipped_binary >= 1
    assert walked.skipped_large == 1
    assert walked.skipped_symlink >= 2


def test_scan_does_not_read_skipped_trees(tmp_path: Path) -> None:
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "node_modules" / "pkg").mkdir(parents=True)
    (root / "src" / "Main.java").write_text(f'class Main {{ String k = "{AWS_LIVE}"; }}\n', encoding="utf-8")
    (root / "node_modules" / "pkg" / "Secret.java").write_text(f'token = "{SLACK}"\n', encoding="utf-8")
    result = run_whitebox_scan(str(root))
    assert [item["rule_id"] for item in result["findings"]] == ["maya.secrets.aws-access-key-id"]
    assert SLACK not in json.dumps(result["findings"])


def test_allowlist_file_is_applied(tmp_path: Path) -> None:
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "src" / "Token.java").write_text(f'bearer = "{JWT}";\n', encoding="utf-8")
    (root / "config" / "dev.properties").write_text(f"db.password={CONFIG_VALUE}\n", encoding="utf-8")
    (root / "config" / "prod.properties").write_text(f"db.password={CONFIG_VALUE}\n", encoding="utf-8")
    (root / ".maya-secrets-allow").write_text(
        "\n".join(
            [
                "maya.secrets.jwt",
                "maya.secrets.password-config:config/dev.properties",
            ]
        ),
        encoding="utf-8",
    )
    result = run_whitebox_scan(str(root))
    assert [item["file"] for item in result["findings"]] == ["config/prod.properties"]
    assert JWT not in json.dumps(result)
    assert CONFIG_VALUE not in json.dumps(result)


def test_reports_mask_secrets_and_keep_locations(tmp_path: Path) -> None:
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "keys").mkdir()
    (root / "config").mkdir()
    java = "\n".join(
        [
            "package demo;",
            "",
            "public final class AwsClient {",
            f'    static final String SAMPLE = "{AWS_SAMPLE}";',
            f'    static final String LIVE = "{AWS_LIVE}";',
            "}",
        ]
    )
    (root / "src" / "AwsClient.java").write_text(java + "\n", encoding="utf-8")
    (root / "keys" / "dev.pem").write_text(
        f"-----BEGIN PRIVATE KEY-----\n{PEM_BODY}\n-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (root / "config" / "app.yml").write_text(f"api_key: {GENERIC}\n", encoding="utf-8")
    out = tmp_path / "run"
    result = run_whitebox_scan(str(root), output_dir=str(out), target="demo")
    assert result["status"] == "ok"
    assert result["scanner"] == "maya-whitebox"
    assert result["package"] == "demo"
    assert result["files_scanned"] >= 3
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    markdown = (out / "report.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    blob = "\n".join([json.dumps(report), markdown, html, json.dumps(sarif)])
    for planted in (AWS_LIVE, AWS_SAMPLE, PEM_BODY, GENERIC):
        assert planted not in blob
    assert "ODNN7REAL" not in blob
    assert "targetSdkVersion" not in markdown
    aws = next(item for item in report["findings"] if item["rule_id"] == "maya.secrets.aws-access-key-id")
    assert aws["line"] == 5
    assert aws["file"] == "src/AwsClient.java"
    assert aws["match"] == "AKIA********"
    assert aws["severity"] == "high"
    assert "src/AwsClient.java:5" in markdown
    assert "AKIA********" in markdown
    assert "maya.secrets.aws-access-key-id" in markdown
    assert "src/AwsClient.java:5" in html
    assert "AKIA********" in html
    assert "<script" not in html.lower()
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "maya-whitebox"
    aws_result = next(
        item for item in sarif["runs"][0]["results"] if item["ruleId"] == "maya.secrets.aws-access-key-id"
    )
    physical = aws_result["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "src/AwsClient.java"
    assert physical["region"]["startLine"] == 5
    assert aws_result["properties"]["match"] == "AKIA********"
    assert aws_result["properties"]["severity"] == "high"
    rule_ids = [item["id"] for item in sarif["runs"][0]["tool"]["driver"]["rules"]]
    assert rule_ids.count("maya.secrets.aws-access-key-id") == 1
    assert "Detection only" in "\n".join(report["notes"])
    again = report_to_sarif(report)
    assert [item["ruleId"] for item in again["runs"][0]["results"]] == [
        item["ruleId"] for item in sarif["runs"][0]["results"]
    ]


def test_fail_on_uses_the_static_gate(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "config.yml").write_text(f"api_key: {GENERIC}\n", encoding="utf-8")
    medium = run_whitebox_scan(str(root), output_dir=str(tmp_path / "medium"))
    assert medium["findings"][0]["severity"] == "medium"
    assert static_scan_exit_code(medium, "high") == 0
    assert static_scan_exit_code(medium, "medium") == 1
    assert static_scan_exit_code(medium, "none") == 0

    (root / "dev.pem").write_text("-----BEGIN PRIVATE KEY-----\n" + PEM_BODY + "\n", encoding="utf-8")
    critical = run_whitebox_scan(str(root))
    assert static_scan_exit_code(critical, "critical") == 1
    assert any(item["severity"] == "critical" for item in critical["findings"])


def test_cli_source_scan_writes_reports_and_honors_fail_on(tmp_path: Path) -> None:
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "src" / "AwsClient.java").write_text(f'class A {{ String k = "{AWS_LIVE}"; }}\n', encoding="utf-8")
    out = tmp_path / "run"
    high = CliRunner().invoke(
        cli,
        ["--static-only", "--source", str(root), "--fail-on", "high", "--output-dir", str(out), "-n"],
    )
    assert high.exit_code == 1, high.output
    assert "source:" in high.output
    assert (out / "report.json").is_file()
    assert (out / "report.md").is_file()
    assert (out / "report.html").is_file()
    assert (out / "report.sarif").is_file()
    assert AWS_LIVE not in (out / "report.json").read_text(encoding="utf-8")

    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "Main.java").write_text("class Main {}\n", encoding="utf-8")
    none = CliRunner().invoke(
        cli,
        ["--static-only", "--source", str(clean), "--fail-on", "high", "--output-dir", str(tmp_path / "empty")],
    )
    assert none.exit_code == 0, none.output


def test_cli_source_requires_static_only_and_excludes_package(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    runner = CliRunner()
    missing_flag = runner.invoke(cli, ["--source", str(root)])
    assert missing_flag.exit_code != 0
    assert "static-only" in missing_flag.output
    package = tmp_path / "app.apk"
    package.write_bytes(b"PK")
    both = runner.invoke(cli, ["--static-only", "--source", str(root), "--package", str(package)])
    assert both.exit_code != 0
    assert "--source" in both.output
    emulator = runner.invoke(cli, ["--emulator", "--source", str(root), "--package", str(package)])
    assert emulator.exit_code != 0
    help_text = runner.invoke(cli, ["--help"])
    assert "--source" in help_text.output


def test_cli_rejects_a_missing_path_and_a_file(tmp_path: Path) -> None:
    runner = CliRunner()
    missing = runner.invoke(
        cli,
        ["--static-only", "--source", str(tmp_path / "missing"), "--output-dir", str(tmp_path / "out")],
    )
    assert missing.exit_code == 2
    assert not (tmp_path / "out" / "report.json").exists()
    source_file = tmp_path / "Main.java"
    source_file.write_text("class Main {}\n", encoding="utf-8")
    rejected = runner.invoke(cli, ["--static-only", "--source", str(source_file)])
    assert rejected.exit_code == 2


def test_cli_crash_exits_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def boom(*args: object, **kwargs: object) -> dict:
        raise RuntimeError("walker blew up")

    monkeypatch.setattr("maya.main.run_whitebox_scan", boom)
    root = tmp_path / "app"
    root.mkdir()
    result = CliRunner().invoke(cli, ["--static-only", "--source", str(root), "--fail-on", "high"])
    assert result.exit_code == 2
    assert "walker blew up" in result.output


def test_local_source_scan_does_not_spawn_or_use_an_llm(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def boom(*args: object, **kwargs: object) -> subprocess.CompletedProcess[str]:
        argv = [str(part) for part in args[0]] if args and isinstance(args[0], list) else []
        if not argv or Path(argv[0]).name != "semgrep":
            raise AssertionError(f"spawned a process: {args!r}")
        assert "--metrics=off" in argv
        assert "--disable-version-check" in argv
        assert "--oss-only" in argv
        assert "--no-git-ignore" in argv
        assert "--no-rewrite-rule-ids" in argv
        assert "--no-secrets-validation" in argv
        config = argv[argv.index("--config") + 1]
        assert Path(config).is_dir()
        assert not config.startswith(("http://", "https://", "p/", "r/"))
        env = kwargs.get("env")
        assert isinstance(env, dict)
        assert env.get("SEMGREP_SEND_METRICS") == "off"
        assert "SEMGREP_APP_TOKEN" not in env
        assert "SEMGREP_RULES" not in env
        return subprocess.CompletedProcess(argv, 0, '{"results":[],"errors":[]}', "")

    class Boom:
        def __init__(self, *args: object, **kwargs: object) -> None:
            raise AssertionError("LLM client constructed")

    monkeypatch.setattr(subprocess, "run", boom)
    monkeypatch.setattr("maya.main.LLMClient", Boom)
    root = tmp_path / "app"
    root.mkdir()
    (root / "Main.java").write_text("class Main {}\n", encoding="utf-8")
    result = run_whitebox_scan(str(root), output_dir=str(tmp_path / "out"))
    assert result["status"] == "ok"
    cli_result = CliRunner().invoke(
        cli,
        ["--static-only", "--source", str(root), "--output-dir", str(tmp_path / "cli"), "-n"],
    )
    assert cli_result.exit_code == 0, cli_result.output


def test_git_url_is_shallow_cloned_and_cleaned(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    url = "https://example.com/maya-whitebox-fixture.git"
    recorded: dict[str, object] = {}

    def fake_clone(source: str, dest: Path) -> None:
        recorded["url"] = source
        recorded["dest"] = dest
        dest.mkdir(parents=True)
        (dest / "Main.java").write_text(f'class Main {{ String k = "{AWS_LIVE}"; }}\n', encoding="utf-8")

    monkeypatch.setattr("maya.whitebox.scan.clone_repository", fake_clone)
    out = tmp_path / "run"
    result = run_whitebox_scan(url, output_dir=str(out))
    assert recorded["url"] == url
    assert AWS_LIVE not in str(recorded["url"])
    dest = recorded["dest"]
    assert isinstance(dest, Path)
    assert not dest.exists()
    assert result["status"] == "ok"
    assert result["source"] == url
    assert result["findings"][0]["file"] == "Main.java"
    blob = json.dumps(result)
    assert str(dest) not in blob
    assert result["package"] == "maya-whitebox-fixture"
    assert AWS_LIVE not in blob
    assert (out / "report.sarif").is_file()


def test_clone_repository_uses_a_shallow_clone(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    seen: dict[str, object] = {}

    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        seen["args"] = list(args)
        seen["env"] = kwargs["env"]
        Path(args[-1]).mkdir(parents=True)
        return subprocess.CompletedProcess(args, 0, "", "")

    monkeypatch.setattr("maya.whitebox.ingest.subprocess.run", fake_run)
    dest = tmp_path / "repo"
    clone_repository("https://example.com/app.git", dest)
    args = seen["args"]
    assert args[:7] == ["git", "clone", "--depth", "1", "--single-branch", "--no-tags", "--"]
    assert args[7] == "https://example.com/app.git"
    assert args[8] == str(dest)
    env = seen["env"]
    assert isinstance(env, dict)
    assert env["GIT_TERMINAL_PROMPT"] == "0"
    assert env["GIT_LFS_SKIP_SMUDGE"] == "1"


def test_clone_failure_and_rejected_urls(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fake_run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 128, "", "fatal: repository not found")

    monkeypatch.setattr("maya.whitebox.ingest.subprocess.run", fake_run)
    with pytest.raises(CloneError, match="repository not found"):
        clone_repository("https://example.com/missing.git", tmp_path / "repo")

    def missing_git(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        raise FileNotFoundError("git")

    monkeypatch.setattr("maya.whitebox.ingest.subprocess.run", missing_git)
    with pytest.raises(CloneError, match="not installed"):
        clone_repository("https://example.com/missing.git", tmp_path / "other")

    for url in (
        "https://user:pass@example.com/app.git",
        "ext::sh",
        "https://example.com/app.git;rm",
        "-https://example.com/app.git",
    ):
        with pytest.raises(ValueError):
            validate_git_url(url)
    assert classify_source("https://example.com/app.git") == "git"
    assert classify_source(str(tmp_path / "missing-dir")) == "missing"
    assert source_label("https://github.com/org/app.git") == "app"
    assert source_label("git@github.com:org/app.git") == "app"


def test_oversized_allowlist_is_ignored(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    rule = "maya.secrets.aws-access-key-id\n"
    monkeypatch.setattr("maya.whitebox.secrets.MAX_ALLOWLIST_BYTES", len(rule.encode()))
    root = tmp_path / "app"
    root.mkdir()
    (root / "Main.java").write_text(f'class Main {{ String k = "{AWS_LIVE}"; }}\n', encoding="utf-8")
    (root / ".maya-secrets-allow").write_text(rule + ("# trailing\n" * 20), encoding="utf-8")
    result = run_whitebox_scan(str(root))
    assert [item["rule_id"] for item in result["findings"]] == ["maya.secrets.aws-access-key-id"]
    assert any("larger than" in note for note in result["notes"])


def test_long_allowlist_pattern_is_ignored() -> None:
    allowlist, notes = parse_allowlist("path:" + ("*" * 300))
    assert allowlist.entries == ()
    assert any("longer than" in note for note in notes)
    assert path_matches("*" * 300, "a") is False


def test_glob_and_separator_lines_finish_quickly() -> None:
    started = time.monotonic()
    assert path_matches("*" * 200 + "x", "a" * 40) is False
    assert path_matches("config/*.yml", "config/app.yml") is True
    assert path_matches("config/*.yml", "config/sub/app.yml") is False
    assert path_matches("config/?.yml", "config/a.yml") is True
    assert scan_text("App.java", ("a." * 8000) + "\n") == []
    assert time.monotonic() - started < 0.5


def test_cli_git_clone_failure_exits_2(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def boom(source: str, dest: Path) -> None:
        raise CloneError("git clone failed: repository not found")

    monkeypatch.setattr("maya.whitebox.scan.clone_repository", boom)
    result = CliRunner().invoke(
        cli,
        [
            "--static-only",
            "--source",
            "https://example.com/maya-whitebox-fixture.git",
            "--output-dir",
            str(tmp_path / "out"),
        ],
    )
    assert result.exit_code == 2
    assert "repository not found" in result.output
    assert not (tmp_path / "out" / "report.json").exists()
