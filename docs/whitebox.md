# Whitebox source scan

`maya --static-only --source` reads application source instead of an APK or IPA. It does not use an LLM or a device, and it does not send anything the scanner found to a network service. This slice ingests a tree, reports hardcoded secrets, and runs a bundled Semgrep pack for Android and iOS source. It does not trace taint, scan dependencies, or add a whitebox agent role. Those stay on the [roadmap](ROADMAP.md).

## Run it

```bash
maya --static-only --source ./app --output-dir maya_runs/app
maya --static-only --source ./app --fail-on high
maya --static-only --source https://github.com/org/app.git --output-dir maya_runs/app
```

`--source` requires `--static-only`. It is separate from `--package` and from `--emulator`. `--fail-on none|low|medium|high|critical` is the same gate as the binary static scan: exit `1` when a finding is at or above the threshold, exit `2` when the scan cannot run, exit `0` otherwise. The default is `none`.

Reports are the same four files the binary scan writes: `report.json`, `report.md`, `report.html`, and `report.sarif` (SARIF 2.1.0). The scanner name is `maya-whitebox`. Each finding has a rule id, severity, file, line, a masked match, and a short remediation note. Secret findings use `MASVS-STORAGE-1`. Semgrep findings use the MASVS id on that rule. Both passes feed `--fail-on`.

`pip install -e ".[dev]"` and `pip install "maya-agent[whitebox]"` pin `semgrep==1.188.0`. If that command is not on `PATH`, the report says the Semgrep pass was skipped and the secrets pass still runs.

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

## Semgrep pack

After the secrets pass, Maya runs Semgrep on the same tree with the YAML pack in `maya/whitebox/semgrep_rules/`. The config argument is that directory. The invocation is:

`semgrep scan --metrics=off --disable-version-check --oss-only --no-git-ignore --no-rewrite-rule-ids --no-secrets-validation --quiet --json`

`SEMGREP_SEND_METRICS` is `off`. `SEMGREP_APP_TOKEN` and `SEMGREP_RULES` are removed from the child environment, and Semgrep gets a temporary home directory so a logged-in settings file cannot turn metrics or a registry pack back on. There is no `p/` or `r/` registry fetch and no URL upload. The child also gets the walker directory excludes, a 1 MiB target cap, and include globs for `.java`, `.kt`, `.kts`, `.swift`, `.m`, `.mm`, `.xml`, `.plist`, and `.gradle`.

Semgrep 1.188 replaces the matched source in its JSON with a login placeholder. Maya ignores that field, reads the matched line from the local file, and masks it with the same secret mask as the secrets pass. A hardcoded-key Semgrep hit on a line the secrets pass already reported is dropped. A different issue on that line, such as a log call, stays, with the secret text masked.

`metadata.maya-severity` is the Maya severity when it is `critical`, `high`, `medium`, `low`, or `info`. Otherwise Semgrep `ERROR` is high, `WARNING` is medium, and `INFO` is low.

| Rule | Severity | What it matches |
| --- | --- | --- |
| `maya.android.world-readable-file` | high | `MODE_WORLD_READABLE` or `MODE_WORLD_WRITEABLE` |
| `maya.android.external-storage` | medium | `Environment.getExternalStorageDirectory()` |
| `maya.android.prefs-sensitive` | medium | `putString` of a password, token, or similar preference key |
| `maya.android.weak-cipher` | high | `Cipher.getInstance` with ECB, DES, or bare `AES` |
| `maya.android.weak-hash` | medium | `MessageDigest` `MD5` or `SHA-1` |
| `maya.android.static-iv` | high | `IvParameterSpec` built from a literal |
| `maya.android.hardcoded-secret-key` | high | `SecretKeySpec` built from a string literal |
| `maya.android.insecure-random` | medium | `java.util.Random` `nextBytes` in Java |
| `maya.android.kotlin-insecure-random` | medium | `java.util.Random` `nextBytes` in Kotlin |
| `maya.android.trust-all-hostname` | high | Java `HostnameVerifier` that returns true |
| `maya.android.allow-all-hostname-verifier` | high | `ALLOW_ALL_HOSTNAME_VERIFIER` |
| `maya.android.empty-trust-manager` | critical | Java `checkServerTrusted` with an empty body |
| `maya.android.kotlin-trust-all-hostname` | high | Kotlin `HostnameVerifier` lambda that returns true |
| `maya.android.kotlin-empty-trust-manager` | critical | Kotlin `checkServerTrusted` with an empty body |
| `maya.android.cleartext-url` | medium | `http://` URL, excluding loopback, the emulator host, and XML schema hosts |
| `maya.android.trust-user-cas` | high | `network_security_config.xml` trust anchor `src="user"` |
| `maya.android.webview-addjavascriptinterface` | high | `addJavascriptInterface` |
| `maya.android.webview-file-access` | high | WebView file-URL access from file URLs |
| `maya.android.webview-mixed-content` | medium | `MIXED_CONTENT_ALWAYS_ALLOW` |
| `maya.android.manifest-debuggable` | high | `android:debuggable="true"` |
| `maya.android.manifest-allow-backup` | medium | `android:allowBackup="true"` |
| `maya.android.manifest-cleartext` | high | `android:usesCleartextTraffic="true"` |
| `maya.android.exported-provider` | high | Content provider with `android:exported="true"` |
| `maya.android.exported-receiver` | medium | Broadcast receiver with `android:exported="true"` |
| `maya.android.release-debuggable` | high | `debuggable` or `isDebuggable` true inside a release build type |
| `maya.android.pending-intent-mutable` | high | `PendingIntent` created with `FLAG_MUTABLE` |
| `maya.android.implicit-broadcast` | medium | Java implicit broadcast that carries extras |
| `maya.android.kotlin-implicit-broadcast` | medium | Kotlin implicit broadcast that carries extras |
| `maya.android.intent-parse-uri` | medium | `Intent.parseUri` without `setComponent(null)` and `setSelector(null)` |
| `maya.android.log-sensitive` | medium | `Log` call whose message names a password, token, or secret |
| `maya.ios.userdefaults-sensitive` | high | Swift `UserDefaults` key for a password, token, or similar value |
| `maya.ios.objc-userdefaults-sensitive` | high | Objective-C `setObject:forKey:` for a sensitive key |
| `maya.ios.keychain-accessible-always` | high | `kSecAttrAccessibleAlways` |
| `maya.ios.keychain-after-first-unlock` | medium | `kSecAttrAccessibleAfterFirstUnlock` |
| `maya.ios.ats-arbitrary-loads` | high | `NSAllowsArbitraryLoads` true |
| `maya.ios.ats-insecure-http` | high | `NSExceptionAllowsInsecureHTTPLoads` true |
| `maya.ios.ats-weak-tls` | medium | `NSExceptionMinimumTLSVersion` of TLS 1.0 or 1.1 |
| `maya.ios.ats-web-or-media` | medium | Arbitrary loads for web content or media |
| `maya.ios.trust-all-credential` | high | Swift challenge completed with `URLCredential(trust:)` |
| `maya.ios.objc-trust-all` | high | Objective-C `credentialForTrust:` |
| `maya.ios.weak-cipher` | high | CommonCrypto DES, 3DES, or ECB |
| `maya.ios.weak-hash` | medium | `CC_MD5` |
| `maya.ios.insecure-random` | medium | `rand` or `srand` |
| `maya.ios.log-sensitive` | medium | Swift `print` or `NSLog` of a password, token, or secret |
| `maya.ios.objc-log-sensitive` | medium | Objective-C `NSLog` format that names a secret |
| `maya.ios.webview-file-access` | high | WebKit `allowFileAccessFromFileURLs` or the universal variant set to true |
| `maya.ios.uiwebview` | medium | `UIWebView` allocation |

The pack is detection only. A match is a source pattern to inspect. It is not a payload, and it is not sent anywhere.

## Later slices

Language-aware parsing, taint analysis, correlation with dynamic findings, dependency scanning, and a `whitebox` agent role are not in this command.
