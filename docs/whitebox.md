# Whitebox source scan

`maya --static-only --source` reads application source instead of an APK or IPA. It does not use an LLM, a device, or a network call that carries anything the scanner found. This slice ingests a tree and reports hardcoded secrets. It does not parse languages, run Semgrep, trace taint, scan dependencies, or add a whitebox agent role. Those stay on the [roadmap](ROADMAP.md).

## Run it

```bash
maya --static-only --source ./app --output-dir maya_runs/app
maya --static-only --source ./app --fail-on high
maya --static-only --source https://github.com/org/app.git --output-dir maya_runs/app
```

`--source` requires `--static-only`. It is separate from `--package` and from `--emulator`. `--fail-on none|low|medium|high|critical` is the same gate as the binary static scan: exit `1` when a finding is at or above the threshold, exit `2` when the scan cannot run, exit `0` otherwise. The default is `none`.

Reports are the same four files the binary scan writes: `report.json`, `report.md`, `report.html`, and `report.sarif` (SARIF 2.1.0). The scanner name is `maya-whitebox`. Each finding has a rule id, severity, file, line, a masked match, and a short remediation note. Findings use `MASVS-STORAGE-1`.

## What is read

A local path must be a directory. A git URL (`https://`, `http://`, `ssh://`, `git://`, or `git@host:path`) is shallow-cloned with `git clone --depth 1 --single-branch --no-tags` into a temporary directory that is removed when the scan finishes. Prompts are disabled. URLs with embedded credentials, a leading `-`, or a remote helper such as `ext::` are rejected. The clone is how the tree is fetched. Found secrets are not sent anywhere.

The walker keeps source and config files:

`.java` `.kt` `.kts` `.swift` `.m` `.mm` `.h` `.xml` `.gradle` `.properties` `.plist` `.json` `.yml` `.yaml` `.pem` `.key` `.env` `.cfg` `.ini` `.conf` `.xcconfig` `.entitlements` `.pbxproj`

It also keeps `.env*` and unextended private-key names `id_rsa`, `id_dsa`, `id_ecdsa`, and `id_ed25519`.

It does not descend into `.git`, `.svn`, `.hg`, `.bzr`, `.gradle`, `.idea`, `.vscode`, `.maya`, `.tox`, `.venv`, `__pycache__`, `bower_components`, `build`, `carthage`, `coverage`, `deriveddata`, `dist`, `node_modules`, `out`, `pods`, `target`, or `venv`. It skips symlinks, files larger than 1 MiB, binaries (a NUL byte or a `bplist` header), and files that are not UTF-8. It stops after 5,000 files or 32 MiB of text, and after 500 findings. The working tree is scanned. Git history is not.

## Rules

Detection is a curated regex set plus a Shannon-entropy check for generic assignments. Nothing in this list is executed, and a match is not used as a credential.

| Rule | Severity | What it matches |
| --- | --- | --- |
| `maya.secrets.private-key` | critical | PEM or OpenSSH private-key header, including a GCP service-account JSON key |
| `maya.secrets.aws-secret-access-key` | critical | `aws_secret_access_key` / `aws_secret_key` assignment |
| `maya.secrets.azure-storage-key` | critical | Azure `AccountKey=` |
| `maya.secrets.stripe-live-key` | critical | `sk_live_` secret key |
| `maya.secrets.aws-access-key-id` | high | `AKIA` / `ASIA` access key id |
| `maya.secrets.gcp-api-key` | high | Google API key (`AIza`) |
| `maya.secrets.google-oauth-secret` | high | Google OAuth client secret (`GOCSPX-`) |
| `maya.secrets.firebase-server-key` | high | Legacy Firebase server key |
| `maya.secrets.slack-token` | high | Slack `xoxb` / `xoxp` / `xoxa` / `xoxr` / `xoxs` token |
| `maya.secrets.slack-webhook` | high | Slack incoming-webhook URL |
| `maya.secrets.jwt` | high | JSON Web Token |
| `maya.secrets.api-token` | high | GitHub (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), npm, PyPI, or SendGrid token |
| `maya.secrets.oauth-client-secret` | high | `client_secret`, `access_token`, `refresh_token`, `id_token`, or `oauth_token` assignment |
| `maya.secrets.password-config` | high | `password`, `passwd`, or `pwd` assignment |
| `maya.secrets.generic-high-entropy` | medium | Secret-like assignment whose value has a digit and Shannon entropy of at least 3.5 |

A more specific rule wins when it covers the same span, so an AWS key assigned to `api_key` is not also reported as a generic secret. Public keys and certificates are not secrets. `sk_test_` is not the live Stripe rule.

Placeholder values are not reported. That includes `example` (so the documented AWS example key is ignored), `changeme`, `placeholder`, `redacted`, `your-api-key`, a value made of one or two characters, and a short run of `x` with almost no other characters. A bare identifier with no digit, such as `password = getPassword`, is not a literal.

## Masking

Reports store a redacted match. A value of 12 or more characters keeps a four-character prefix and eight asterisks (`AKIA********`). Shorter values become `********`. A private-key finding stores the header line, such as `-----BEGIN PRIVATE KEY-----`, and not the key body. The raw value is not written to JSON, Markdown, HTML, or SARIF, and it is not printed on the console.

## Allowlist

On the same line, or on the immediately previous line:

```java
// maya-ignore-secrets
String slack = "xoxb-...";

db.password=... # maya-ignore-secrets: maya.secrets.password-config
```

A marker with no rule id skips every rule on that line. A marker with a rule id skips only that rule. `maya-ignore-secrets-file` in the first 40 lines skips the file.

A file named `.maya-secrets-allow` at the source root is a line-oriented allowlist. `#` starts a comment.

```
# every hit from this rule
maya.secrets.generic-high-entropy

# every rule under this directory
path:vendor/examples/**

# one rule in one file
maya.secrets.password-config:config/dev.properties

# one rule at one line
maya.secrets.aws-access-key-id:src/Aws.java:4

# one directory level; * does not cross /
config/*.yml
```

A path ending in `/**` covers that directory and everything under it. `*` and `?` stay inside one path segment. An unknown `maya.*` rule id is ignored and mentioned in the report notes.

The allowlist is read only up to 64 KiB, and only that many bytes are loaded. A larger file is ignored, so the scan still reports the secrets. A path pattern longer than 256 characters is ignored. Each source line is scanned for its first 100,000 characters.

## Later slices

Language-aware parsing, a Semgrep pack, taint analysis, correlation with dynamic findings, dependency scanning, and a `whitebox` agent role are not in this command.
