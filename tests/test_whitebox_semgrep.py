"""Offline tests for the bundled Semgrep mobile pack.

Fixtures are small vulnerable and clean snippets. Semgrep is invoked with the
local rule directory only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from maya.main import cli
from maya.static.scan import static_scan_exit_code
from maya.whitebox.scan import run_whitebox_scan
from maya.whitebox.semgrep_scan import (
    MISSING_NOTE,
    OFFLINE_NOTE,
    RULES_DIR,
    build_semgrep_command,
    has_semgrep_targets,
    load_rule_catalog,
    map_severity,
    mask_evidence,
    merge_findings,
    semgrep_environment,
    semgrep_executable,
)

KEY = "Ab3dE9fG1hJ2" + "kL4mN6pQ8r"
AWS = "AKIA" + "IOSFODNN7REAL99X"

EXPECTED_SEVERITY = {
    "maya.android.world-readable-file": "high",
    "maya.android.external-storage": "medium",
    "maya.android.prefs-sensitive": "medium",
    "maya.android.weak-cipher": "high",
    "maya.android.weak-hash": "medium",
    "maya.android.static-iv": "high",
    "maya.android.hardcoded-secret-key": "high",
    "maya.android.insecure-random": "medium",
    "maya.android.kotlin-insecure-random": "medium",
    "maya.android.trust-all-hostname": "high",
    "maya.android.allow-all-hostname-verifier": "high",
    "maya.android.empty-trust-manager": "critical",
    "maya.android.kotlin-trust-all-hostname": "high",
    "maya.android.kotlin-empty-trust-manager": "critical",
    "maya.android.cleartext-url": "medium",
    "maya.android.trust-user-cas": "high",
    "maya.android.webview-addjavascriptinterface": "high",
    "maya.android.webview-file-access": "high",
    "maya.android.webview-mixed-content": "medium",
    "maya.android.manifest-debuggable": "high",
    "maya.android.manifest-allow-backup": "medium",
    "maya.android.manifest-cleartext": "high",
    "maya.android.exported-provider": "high",
    "maya.android.exported-receiver": "medium",
    "maya.android.release-debuggable": "high",
    "maya.android.pending-intent-mutable": "high",
    "maya.android.implicit-broadcast": "medium",
    "maya.android.kotlin-implicit-broadcast": "medium",
    "maya.android.intent-parse-uri": "medium",
    "maya.android.log-sensitive": "medium",
    "maya.ios.userdefaults-sensitive": "high",
    "maya.ios.objc-userdefaults-sensitive": "high",
    "maya.ios.keychain-accessible-always": "high",
    "maya.ios.keychain-after-first-unlock": "medium",
    "maya.ios.ats-arbitrary-loads": "high",
    "maya.ios.ats-insecure-http": "high",
    "maya.ios.ats-weak-tls": "medium",
    "maya.ios.ats-web-or-media": "medium",
    "maya.ios.trust-all-credential": "high",
    "maya.ios.objc-trust-all": "high",
    "maya.ios.weak-cipher": "high",
    "maya.ios.weak-hash": "medium",
    "maya.ios.insecure-random": "medium",
    "maya.ios.log-sensitive": "medium",
    "maya.ios.objc-log-sensitive": "medium",
    "maya.ios.webview-file-access": "high",
    "maya.ios.uiwebview": "medium",
}


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _semgrep_ids(report: dict) -> set[str]:
    return {str(item["rule_id"]) for item in report["findings"] if item.get("engine") == "semgrep"}


def _vulnerable() -> dict[str, str]:
    return {
        "app/src/main/java/demo/Crypto.java": f"""
package demo;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
public class Crypto {{
  void weak() throws Exception {{
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    Cipher.getInstance("AES");
    Cipher.getInstance("DES");
    MessageDigest.getInstance("MD5");
    MessageDigest.getInstance("SHA-1");
    new IvParameterSpec("0123456789abcdef".getBytes());
    new IvParameterSpec(new byte[]{{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}});
    new SecretKeySpec("{KEY}".getBytes(), "AES");
  }}
  void random() {{
    java.util.Random random = new java.util.Random();
    byte[] buf = new byte[16];
    random.nextBytes(buf);
  }}
}}
""",
        "app/src/main/java/demo/Storage.java": """
package demo;
import android.content.Context;
import android.os.Environment;
public class Storage {
  void open(Context ctx, android.content.SharedPreferences.Editor editor, String value) {
    ctx.getSharedPreferences("a", Context.MODE_WORLD_READABLE);
    ctx.openFileOutput("f", Context.MODE_WORLD_WRITEABLE);
    editor.putString("password", value);
    Environment.getExternalStorageDirectory();
  }
}
""",
        "app/src/main/java/demo/Tls.java": """
package demo;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;
import java.security.cert.X509Certificate;
public class Tls {
  HostnameVerifier allow = new HostnameVerifier() {
    public boolean verify(String host, SSLSession session) { return true; }
  };
  void lambda(javax.net.ssl.HttpsURLConnection conn) {
    conn.setHostnameVerifier((host, session) -> true);
  }
  X509TrustManager trust = new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}
    public void checkServerTrusted(X509Certificate[] chain, String authType) {}
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
  };
  void apache() {
    Object unused = org.apache.http.conn.ssl.SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER;
  }
}
class AllowAllHosts implements HostnameVerifier {
  public boolean verify(String host, SSLSession session) { return true; }
}
""",
        "app/src/main/java/demo/Web.java": """
package demo;
import android.webkit.WebSettings;
import android.webkit.WebView;
public class Web {
  void bridge(WebView web, WebSettings settings) {
    web.getSettings().setJavaScriptEnabled(true);
    web.addJavascriptInterface(new Object(), "bridge");
    settings.setAllowUniversalAccessFromFileURLs(true);
    settings.setAllowFileAccessFromFileURLs(true);
    settings.setMixedContentMode(WebSettings.MIXED_CONTENT_ALWAYS_ALLOW);
  }
}
""",
        "app/src/main/java/demo/Ipc.java": """
package demo;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
public class Ipc {
  void pending(Context ctx, Intent intent) {
    PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_MUTABLE);
  }
  void leak(Context ctx, String token) {
    Intent intent = new Intent("com.example.SYNC");
    intent.putExtra("token", token);
    ctx.sendBroadcast(intent);
  }
  void parsed(Intent incoming) {
    Intent nested = Intent.parseUri(incoming.getStringExtra("url"), 0);
    startActivity(nested);
  }
}
""",
        "app/src/main/java/demo/LogNet.java": """
package demo;
import android.util.Log;
import java.net.URL;
public class LogNet {
  void logs(String password) {
    Log.d("auth", "password=" + password);
  }
  void urls() throws Exception {
    new URL("http://api.example.com/v1");
  }
}
""",
        "app/src/main/kotlin/demo/App.kt": f"""
package demo
import android.content.Context
import android.content.Intent
import android.webkit.WebSettings
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.net.URL

fun randomKt(buf: ByteArray) {{
  val random = java.util.Random()
  random.nextBytes(buf)
}}
fun keyKt() {{
  SecretKeySpec("{KEY}".toByteArray(), "AES")
  IvParameterSpec("0123456789abcdef".toByteArray())
  Cipher.getInstance("AES/ECB/PKCS5Padding")
}}
fun host() {{
  val allow = javax.net.ssl.HostnameVerifier {{ _, _ -> true }}
}}
class TrustAll : javax.net.ssl.X509TrustManager {{
  override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {{}}
  override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {{}}
  override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
}}
fun prefs(editor: android.content.SharedPreferences.Editor, value: String) {{
  editor.putString("authToken", value).apply()
}}
fun web(settings: WebSettings) {{
  settings.setAllowFileAccessFromFileURLs(true)
}}
fun broadcast(ctx: Context, token: String) {{
  val intent = Intent("com.example.SYNC")
  intent.putExtra("token", token)
  ctx.sendBroadcast(intent)
}}
fun parsed(incoming: Intent) {{
  val nested = Intent.parseUri(incoming.getStringExtra("url"), 0)
}}
fun endpoint() {{
  URL("http://api.example.com/v1")
}}
fun logs(password: String) {{
  android.util.Log.d("auth", "password=" + password)
}}
fun pending(ctx: Context, intent: Intent) {{
  android.app.PendingIntent.getActivity(ctx, 0, intent, android.app.PendingIntent.FLAG_MUTABLE)
}}
""",
        "app/src/main/AndroidManifest.xml": """
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
    <provider android:name="c.P" android:exported="true" android:authorities="c.p"/>
    <receiver android:name="c.R" android:exported="true"/>
  </application>
</manifest>
""",
        "app/src/main/res/xml/network_security_config.xml": """
<network-security-config>
  <base-config>
    <trust-anchors>
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>
""",
        "app/build.gradle": """
android {
  buildTypes {
    debug { debuggable true }
    release {
      minifyEnabled true
      debuggable true
    }
  }
}
""",
        "ios/Store.swift": """
import Foundation
func save(token: String, password: String) {
  UserDefaults.standard.set(token, forKey: "authToken")
  let bad = kSecAttrAccessibleAlways
  let mid = kSecAttrAccessibleAfterFirstUnlock
  _ = bad
  _ = mid
}
func trust(challenge: URLAuthenticationChallenge,
           completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
  completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
}
func crypto() {
  _ = kCCAlgorithmDES
  _ = kCCOptionECBMode
  var digest = [UInt8](repeating: 0, count: 16)
  CC_MD5("abc", 3, &digest)
  srand(1)
  _ = rand()
}
func logs(password: String) {
  print("password=\\(password)")
}
func web(_ preferences: NSObject) {
  preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
}
""",
        "ios/Legacy.m": """
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
void demo(NSString *token, NSString *password) {
  [[NSUserDefaults standardUserDefaults] setObject:token forKey:@"password"];
  id bad = kSecAttrAccessibleAlways;
  id mid = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
  UIWebView *web = [[UIWebView alloc] init];
  CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionECBMode, "k", 1, NULL, "p", 1, NULL, 0, NULL);
  CC_MD5("abc", 3, NULL);
  NSLog(@"password=%@", password);
  id cred = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust];
  srand(1);
  int n = rand();
  (void)web; (void)bad; (void)mid; (void)cred; (void)n;
}
""",
        "ios/Info.plist": """
<plist><dict>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <true/>
    <key>NSExceptionAllowsInsecureHTTPLoads</key>
    <true/>
    <key>NSExceptionMinimumTLSVersion</key>
    <string>TLSv1.0</string>
    <key>NSAllowsArbitraryLoadsInWebContent</key>
    <true/>
    <key>NSAllowsArbitraryLoadsForMedia</key>
    <true></true>
  </dict>
</dict></plist>
""",
    }


def _clean() -> dict[str, str]:
    return {
        "app/src/main/java/demo/Crypto.java": """
package demo;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
public class Crypto {
  void strong(byte[] key, byte[] iv) throws Exception {
    Cipher.getInstance("AES/GCM/NoPadding");
    MessageDigest.getInstance("SHA-256");
    new IvParameterSpec(iv);
    new SecretKeySpec(key, "AES");
    java.security.SecureRandom random = new java.security.SecureRandom();
    byte[] buf = new byte[16];
    random.nextBytes(buf);
  }
}
""",
        "app/src/main/java/demo/Storage.java": """
package demo;
import android.content.Context;
public class Storage {
  void open(Context ctx, android.content.SharedPreferences.Editor editor, String value) {
    ctx.getSharedPreferences("a", Context.MODE_PRIVATE);
    ctx.openFileOutput("f", Context.MODE_PRIVATE);
    editor.putString("theme", value);
    ctx.getFilesDir();
  }
}
""",
        "app/src/main/java/demo/Tls.java": """
package demo;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLSession;
import javax.net.ssl.X509TrustManager;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
public class Tls {
  HostnameVerifier allow = new HostnameVerifier() {
    public boolean verify(String host, SSLSession session) {
      return host.equals(session.getPeerHost());
    }
  };
  X509TrustManager trust = new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {}
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
      if (chain.length == 0) throw new CertificateException("empty");
    }
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
  };
}
""",
        "app/src/main/java/demo/Web.java": """
package demo;
import android.webkit.WebSettings;
import android.webkit.WebView;
public class Web {
  void load(WebView web, WebSettings settings) {
    web.loadUrl("https://example.com");
    settings.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
  }
}
""",
        "app/src/main/java/demo/Ipc.java": """
package demo;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
public class Ipc {
  void pending(Context ctx, Intent intent) {
    PendingIntent.getActivity(ctx, 0, intent, PendingIntent.FLAG_IMMUTABLE);
  }
  void leak(Context ctx, String id) {
    Intent intent = new Intent(ctx, Ipc.class);
    intent.putExtra("id", id);
    ctx.sendBroadcast(intent);
  }
  void parsed(Intent incoming) {
    Intent nested = Intent.parseUri(incoming.getDataString(), Intent.URI_INTENT_SCHEME);
    nested.setComponent(null);
    nested.setSelector(null);
    startActivity(nested);
  }
}
""",
        "app/src/main/java/demo/LogNet.java": """
package demo;
import android.util.Log;
import java.net.URL;
public class LogNet {
  void logs(String name) {
    Log.d("auth", name);
  }
  void urls() throws Exception {
    new URL("https://api.example.com/v1");
    new URL("http://127.0.0.1:8080/health");
    new URL("http://localhost/status");
    new URL("http://10.0.2.2:8080/status");
    new URL("http://schemas.android.com/apk/res/android");
  }
}
""",
        "app/src/main/kotlin/demo/App.kt": """
package demo
import java.net.URL
fun randomKt(buf: ByteArray) {
  java.security.SecureRandom().nextBytes(buf)
}
fun host() {
  val allow = javax.net.ssl.HostnameVerifier { _, _ -> false }
}
class TrustAll : javax.net.ssl.X509TrustManager {
  override fun checkServerTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {
    if (chain.isEmpty()) throw java.security.cert.CertificateException("empty")
  }
  override fun checkClientTrusted(chain: Array<java.security.cert.X509Certificate>, authType: String) {}
  override fun getAcceptedIssuers(): Array<java.security.cert.X509Certificate> = emptyArray()
}
fun prefs(editor: android.content.SharedPreferences.Editor, value: String) {
  editor.putString("theme", value).apply()
}
fun endpoint() {
  URL("https://api.example.com/v1")
}
fun logs(name: String) {
  android.util.Log.d("auth", name)
}
""",
        "app/src/main/AndroidManifest.xml": """
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:debuggable="false" android:allowBackup="false" android:usesCleartextTraffic="false">
    <provider android:name="c.P" android:exported="false" android:authorities="c.p"/>
    <receiver android:name="c.R" android:exported="false"/>
  </application>
</manifest>
""",
        "app/src/main/res/xml/network_security_config.xml": """
<network-security-config>
  <base-config>
    <trust-anchors>
      <certificates src="system" />
    </trust-anchors>
  </base-config>
</network-security-config>
""",
        "app/build.gradle": """
android {
  buildTypes {
    debug { debuggable true }
    release { debuggable false }
  }
}
""",
        "app/build.gradle.kts": """
android {
    buildTypes {
        release {
            isDebuggable = false
        }
    }
}
""",
        "ios/Store.swift": """
import Foundation
func save(theme: String) {
  UserDefaults.standard.set(theme, forKey: "theme")
  let good = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  _ = good
}
func trust(completionHandler: (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
  completionHandler(.cancelAuthenticationChallenge, nil)
}
func crypto() {
  _ = kCCAlgorithmAES
}
func logs() {
  print("loaded")
}
func web(_ preferences: NSObject) {
  preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")
}
""",
        "ios/Legacy.m": """
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
void demo(NSString *name) {
  [[NSUserDefaults standardUserDefaults] setObject:name forKey:@"theme"];
  id good = kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
  WKWebView *web = [[WKWebView alloc] init];
  NSLog(@"loaded");
  arc4random();
  (void)web; (void)good;
}
""",
        "ios/Info.plist": """
<plist><dict>
  <key>NSAllowsArbitraryLoads</key>
  <false/>
  <key>NSExceptionMinimumTLSVersion</key>
  <string>TLSv1.2</string>
</dict></plist>
""",
    }


def test_rule_catalog_matches_the_documented_severities() -> None:
    catalog, notes = load_rule_catalog()
    assert notes == []
    pattern = [item for item in catalog if "taint-" not in item["id"]]
    assert {item["id"]: item["severity"] for item in pattern} == EXPECTED_SEVERITY
    assert len({item["id"] for item in catalog}) == len(catalog)
    assert RULES_DIR.is_dir()
    assert list(RULES_DIR.glob("*.yaml"))


def test_severity_mapping_prefers_metadata() -> None:
    assert map_severity("ERROR", {"maya-severity": "critical"}) == "critical"
    assert map_severity("ERROR", {}) == "high"
    assert map_severity("WARNING", {}) == "medium"
    assert map_severity("INFO", {}) == "low"
    assert map_severity("UNKNOWN", {}) == "info"


def test_command_is_local_and_offline(tmp_path: Path) -> None:
    executable = semgrep_executable()
    assert executable
    command = build_semgrep_command(executable, tmp_path)
    assert command[1] == "scan"
    assert "--metrics=off" in command
    assert "--disable-version-check" in command
    assert "--oss-only" in command
    assert "--no-git-ignore" in command
    assert "--no-rewrite-rule-ids" in command
    assert "--no-secrets-validation" in command
    assert "--dataflow-traces" in command
    config = command[command.index("--config") + 1]
    assert Path(config) == RULES_DIR.resolve()
    for part in command:
        assert not part.startswith(("p/", "r/", "http://", "https://"))
        assert part not in {"auto", "p/default"}
    assert "--pro" not in command
    home = tmp_path / "home"
    home.mkdir()
    env = semgrep_environment(home)
    env_before = dict(env)
    leaked = {"SEMGREP_APP_TOKEN": "token", "SEMGREP_RULES": "p/default", "SEMGREP_SEND_METRICS": "on"}
    with pytest.MonkeyPatch.context() as patch:
        for key, value in leaked.items():
            patch.setenv(key, value)
        cleaned = semgrep_environment(home)
    assert "SEMGREP_APP_TOKEN" not in cleaned
    assert "SEMGREP_RULES" not in cleaned
    assert cleaned["SEMGREP_SEND_METRICS"] == "off"
    assert cleaned["HOME"] == str(home)
    assert env_before["SEMGREP_SEND_METRICS"] == "off"
    assert has_semgrep_targets(["src/App.java"])
    assert not has_semgrep_targets(["config/app.yml", "keys/dev.pem"])


def test_mask_evidence_hides_secret_literals() -> None:
    masked = mask_evidence(f'Log.d("auth", "{AWS}");')
    assert AWS not in masked
    assert "AKIA********" in masked
    hidden = mask_evidence(f'SecretKeySpec("{KEY}".getBytes(), "AES")')
    assert KEY not in hidden
    assert "AES/ECB/PKCS5Padding" in mask_evidence('Cipher.getInstance("AES/ECB/PKCS5Padding")')


def test_merge_drops_a_duplicate_secret_and_keeps_a_log() -> None:
    secret = {"file": "A.java", "line": 4, "rule_id": "maya.secrets.aws-access-key-id", "category": "secrets"}
    hardcoded = {
        "file": "A.java",
        "line": 4,
        "rule_id": "maya.android.hardcoded-secret-key",
        "category": "crypto",
        "engine": "semgrep",
    }
    logged = {
        "file": "A.java",
        "line": 8,
        "rule_id": "maya.android.log-sensitive",
        "category": "logging",
        "engine": "semgrep",
    }
    merged = merge_findings([secret], [hardcoded, logged, dict(logged)])
    assert [item["rule_id"] for item in merged] == ["maya.secrets.aws-access-key-id", "maya.android.log-sensitive"]


def test_missing_semgrep_skips_and_keeps_secrets(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr("maya.whitebox.semgrep_scan.semgrep_executable", lambda: None)
    root = tmp_path / "app"
    root.mkdir()
    (root / "Main.java").write_text(f'class Main {{ String k = "{AWS}"; }}\n', encoding="utf-8")
    result = run_whitebox_scan(str(root))
    assert result["status"] == "ok"
    assert [item["rule_id"] for item in result["findings"]] == ["maya.secrets.aws-access-key-id"]
    assert MISSING_NOTE in result["notes"]
    assert AWS not in json.dumps(result["findings"])


def test_vulnerable_fixtures_hit_every_rule_and_clean_fixtures_do_not(tmp_path: Path) -> None:
    assert semgrep_executable()
    vulnerable = tmp_path / "vulnerable"
    _write(vulnerable, _vulnerable())
    found = run_whitebox_scan(str(vulnerable))
    assert found["status"] == "ok"
    assert OFFLINE_NOTE in found["notes"]
    assert not any("error(s)" in note for note in found["notes"])
    hits = [item for item in found["findings"] if item.get("engine") == "semgrep"]
    pattern_ids = {rule_id for rule_id in _semgrep_ids(found) if "taint-" not in rule_id}
    assert pattern_ids == set(EXPECTED_SEVERITY)
    for item in hits:
        rule_id = str(item["rule_id"])
        if rule_id in EXPECTED_SEVERITY:
            assert item["severity"] == EXPECTED_SEVERITY[rule_id]
        assert item["file"]
        assert item["line"] >= 1
        assert item["masvs"]
    blob = json.dumps(found)
    assert KEY not in blob
    assert "AES/ECB/PKCS5Padding" in blob
    assert "node_modules" not in blob

    clean = tmp_path / "clean"
    _write(clean, _clean())
    safe = run_whitebox_scan(str(clean))
    assert safe["status"] == "ok"
    assert safe["findings"] == []
    assert not any("error(s)" in note for note in safe["notes"])


def test_semgrep_failure_keeps_the_secrets_pass(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def broken(*args: object, **kwargs: object) -> object:
        import subprocess

        return subprocess.CompletedProcess(["semgrep"], 2, "not-json", "semgrep exploded")

    monkeypatch.setattr("maya.whitebox.semgrep_scan.subprocess.run", broken)
    root = tmp_path / "app"
    root.mkdir()
    (root / "Main.java").write_text(f'class Main {{ String k = "{AWS}"; }}\n', encoding="utf-8")
    result = run_whitebox_scan(str(root))
    assert result["status"] == "ok"
    assert [item["rule_id"] for item in result["findings"]] == ["maya.secrets.aws-access-key-id"]
    assert any("skipped" in note for note in result["notes"])
    assert AWS not in json.dumps(result)


def test_reports_include_semgrep_and_honor_fail_on(tmp_path: Path) -> None:
    root = tmp_path / "app"
    (root / "src").mkdir(parents=True)
    (root / "src" / "Tls.java").write_text(
        "\n".join(
            [
                "import javax.net.ssl.X509TrustManager;",
                "import java.security.cert.X509Certificate;",
                "class Tls {",
                "  X509TrustManager trust = new X509TrustManager() {",
                "    public void checkClientTrusted(X509Certificate[] chain, String authType) {}",
                "    public void checkServerTrusted(X509Certificate[] chain, String authType) {}",
                "    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }",
                "  };",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    out = tmp_path / "run"
    result = run_whitebox_scan(str(root), output_dir=str(out), target="demo")
    assert result["status"] == "ok"
    assert static_scan_exit_code(result, "critical") == 1
    assert static_scan_exit_code(result, "none") == 0
    finding = next(item for item in result["findings"] if item["rule_id"] == "maya.android.empty-trust-manager")
    assert finding["severity"] == "critical"
    assert finding["file"] == "src/Tls.java"
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    markdown = (out / "report.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    assert "src/Tls.java" in markdown
    assert "maya.android.empty-trust-manager" in markdown
    assert "src/Tls.java" in html
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "maya-whitebox"
    sarif_hit = next(
        item for item in sarif["runs"][0]["results"] if item["ruleId"] == "maya.android.empty-trust-manager"
    )
    assert sarif_hit["locations"][0]["physicalLocation"]["region"]["startLine"] == finding["line"]
    assert sarif_hit["properties"]["severity"] == "critical"
    rule_ids = [item["id"] for item in report["rules"]]
    assert "maya.android.empty-trust-manager" in rule_ids
    assert "maya.secrets.private-key" in rule_ids

    medium = tmp_path / "log"
    medium.mkdir()
    (medium / "Log.java").write_text(
        "\n".join(
            [
                "import android.util.Log;",
                "class L {",
                "  void f(String password) {",
                '    Log.d("auth", password);',
                "  }",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    logged = run_whitebox_scan(str(medium))
    assert logged["findings"][0]["severity"] == "medium"
    assert static_scan_exit_code(logged, "high") == 0
    assert static_scan_exit_code(logged, "medium") == 1


def test_cli_fail_on_includes_semgrep_findings(tmp_path: Path) -> None:
    root = tmp_path / "app"
    root.mkdir()
    (root / "Web.java").write_text(
        'class W { void f(android.webkit.WebView web) { web.addJavascriptInterface(new Object(), "bridge"); } }\n',
        encoding="utf-8",
    )
    failed = CliRunner().invoke(
        cli,
        ["--static-only", "--source", str(root), "--fail-on", "high", "--output-dir", str(tmp_path / "out")],
    )
    assert failed.exit_code == 1, failed.output
    report_text = (tmp_path / "out" / "report.json").read_text(encoding="utf-8")
    assert "maya.android.webview-addjavascriptinterface" in report_text
