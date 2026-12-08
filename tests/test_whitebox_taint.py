"""Fixture tests for bundled source-to-sink taint rules.

Vulnerable flows are small and stay inside one function. Sanitized and constant
flows, and flows that cross a method, are not findings. Semgrep stays offline.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from maya.main import cli
from maya.static.scan import static_scan_exit_code
from maya.whitebox.scan import run_whitebox_scan
from maya.whitebox.semgrep_scan import (
    RULES_DIR,
    TAINT_NOTE,
    _enable_offline_traces,
    load_rule_catalog,
    parse_dataflow_trace,
    semgrep_environment,
    semgrep_executable,
)

AWS = "AKIA" + "IOSFODNN7REAL99X"
TAINT_DIR = RULES_DIR / "taint"

EXPECTED_SEVERITY = {
    "maya.android.taint-sql": "high",
    "maya.android.taint-webview-url": "high",
    "maya.android.taint-webview-html": "high",
    "maya.android.taint-webview-js": "high",
    "maya.android.taint-command": "critical",
    "maya.android.taint-path": "high",
    "maya.android.taint-intent": "high",
    "maya.android.taint-log": "medium",
    "maya.android.taint-reflection": "high",
    "maya.android.kotlin-taint-sql": "high",
    "maya.android.kotlin-taint-webview-url": "high",
    "maya.android.kotlin-taint-webview-html": "high",
    "maya.android.kotlin-taint-webview-js": "high",
    "maya.android.kotlin-taint-command": "critical",
    "maya.android.kotlin-taint-path": "high",
    "maya.android.kotlin-taint-intent": "high",
    "maya.android.kotlin-taint-log": "medium",
    "maya.android.kotlin-taint-reflection": "high",
    "maya.ios.taint-webview": "high",
    "maya.ios.taint-sql": "high",
    "maya.ios.taint-path": "high",
    "maya.ios.taint-log": "medium",
    "maya.ios.taint-predicate": "high",
    "maya.ios.objc-taint-webview": "high",
    "maya.ios.objc-taint-sql": "high",
    "maya.ios.objc-taint-path": "high",
    "maya.ios.objc-taint-log": "medium",
    "maya.ios.objc-taint-predicate": "high",
}


def _write(root: Path, files: dict[str, str]) -> None:
    for relative, content in files.items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def _taint_ids(report: dict) -> set[str]:
    return {str(item["rule_id"]) for item in report["findings"] if "taint-" in str(item.get("rule_id"))}


def _vulnerable() -> dict[str, str]:
    return {
        "java/Flows.java": """
package demo;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;
import android.widget.EditText;
import java.io.File;
import java.io.FileInputStream;
public class Flows extends android.content.BroadcastReceiver {
  void sql(Intent intent, SQLiteDatabase db) {
    String id = intent.getStringExtra("id");
    db.rawQuery("SELECT * FROM t WHERE id='" + id + "'", null);
  }
  void deeplink(Intent intent, WebView web) {
    String q = intent.getData().getQueryParameter("q");
    web.loadUrl(q);
  }
  void js(Intent intent, WebView web) {
    web.evaluateJavascript(intent.getStringExtra("code"), null);
  }
  void html(EditText box, WebView web) {
    web.loadData(box.getText().toString(), "text/html", "UTF-8");
  }
  void cmd(Intent intent) throws Exception {
    String cmd = intent.getStringExtra("cmd");
    Runtime.getRuntime().exec(cmd);
    new ProcessBuilder(cmd).start();
  }
  void path(Intent intent, Context ctx) throws Exception {
    String name = intent.getStringExtra("name");
    new File(name);
    new File("/data", name);
    new FileInputStream(name);
    ctx.openFileOutput(name, 0);
  }
  void redirect(Intent intent) {
    Intent next = (Intent) intent.getParcelableExtra("forward");
    startActivity(next);
  }
  void redirectUri(Intent incoming) {
    Intent nested = Intent.parseUri(incoming.getDataString(), 0);
    startActivity(nested);
  }
  void redirectPartial(Intent incoming) {
    Intent nested = Intent.parseUri(incoming.getDataString(), 0);
    nested.setComponent(null);
    startActivity(nested);
  }
  void broadcast(Intent intent, Context ctx) {
    Intent next = (Intent) intent.getParcelableExtra("forward");
    ctx.sendBroadcast(next);
  }
  public void onReceive(Context ctx, Intent intent) {
    startActivity(intent);
  }
  void logs(Intent intent) {
    String password = intent.getStringExtra("password");
    Log.d("auth", password);
  }
  void reflect(Intent intent) throws Exception {
    Class.forName(intent.getStringExtra("cls"));
    new dalvik.system.DexClassLoader(intent.getStringExtra("apk"), "/tmp", null, getClass().getClassLoader());
  }
  void clip(ClipboardManager clipboard, SQLiteDatabase db) {
    CharSequence text = clipboard.getPrimaryClip().getItemAt(0).getText();
    db.execSQL("INSERT INTO t VALUES('" + text + "')");
  }
  public android.database.Cursor query(
      Uri uri, String[] projection, String selection, String[] selectionArgs, String sortOrder) {
    SQLiteDatabase db = null;
    return db.rawQuery(selection, selectionArgs);
  }
  void segment(Intent intent, SQLiteDatabase db) {
    db.rawQuery("SELECT '" + intent.getData().getLastPathSegment() + "'", null);
  }
  class Bridge {
    WebView web;
    @JavascriptInterface
    public void load(String url) { web.loadUrl(url); }
  }
}
""",
        "kt/Flows.kt": """
package demo
import android.content.Context
import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import android.util.Log
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.widget.EditText
import java.io.File
fun sql(intent: Intent, db: SQLiteDatabase) {
  val id = intent.getStringExtra("id")
  db.rawQuery("SELECT * FROM t WHERE id='" + id + "'", null)
}
fun deeplink(intent: Intent, web: WebView) {
  web.loadUrl(intent.getData()?.getQueryParameter("q"))
}
fun js(intent: Intent, web: WebView) {
  web.evaluateJavascript(intent.getStringExtra("code"), null)
}
fun html(box: EditText, web: WebView) {
  web.loadData(box.text.toString(), "text/html", "UTF-8")
}
fun cmd(intent: Intent) {
  val cmd = intent.getStringExtra("cmd")
  Runtime.getRuntime().exec(cmd)
  ProcessBuilder(cmd).start()
}
fun path(intent: Intent, ctx: Context) {
  val name = intent.getStringExtra("name")
  File(name)
  File("/data", name)
  ctx.openFileOutput(name, 0)
}
fun redirect(intent: Intent) {
  val next = intent.getParcelableExtra<Intent>("forward")
  startActivity(next)
}
fun redirectUri(incoming: Intent) {
  val nested = Intent.parseUri(incoming.getDataString(), 0)
  startActivity(nested)
}
fun logs(intent: Intent) {
  val password = intent.getStringExtra("password")
  Log.d("auth", password)
}
fun reflect(intent: Intent) {
  Class.forName(intent.getStringExtra("cls"))
  DexClassLoader(intent.getStringExtra("apk"), "/tmp", null, javaClass.classLoader)
}
fun onReceive(ctx: Context, intent: Intent) {
  startActivity(intent)
}
class Bridge(val web: WebView) {
  @JavascriptInterface
  fun load(url: String) { web.loadUrl(url) }
}
class Store : android.content.ContentProvider() {
  override fun query(
      uri: android.net.Uri, projection: Array<String>?, selection: String?,
      selectionArgs: Array<String>?, sortOrder: String?): android.database.Cursor? {
    val db: SQLiteDatabase? = null
    return db!!.rawQuery(selection, selectionArgs)
  }
}
fun clip(clipboard: android.content.ClipboardManager, db: SQLiteDatabase) {
  val text = clipboard.primaryClip?.getItemAt(0)?.text
  db.execSQL("INSERT INTO t VALUES('" + text + "')")
}
""",
        "swift/Flows.swift": """
import Foundation
import UIKit
import WebKit
func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
  let web = WKWebView()
  web.load(URLRequest(url: url))
  let query = "SELECT * FROM t WHERE name='\\(url.query ?? "")'"
  sqlite3_exec(nil, query, nil, nil, nil)
  return true
}
func page(userActivity: NSUserActivity, web: WKWebView) {
  web.load(URLRequest(url: userActivity.webpageURL!))
}
func items(url: URL, web: WKWebView) {
  let parts = URLComponents(url: url, resolvingAgainstBaseURL: false)
  web.loadHTMLString("\\(parts?.queryItems)", baseURL: nil)
}
func queryJs(url: URL, web: WKWebView) {
  let value = URLComponents(url: url, resolvingAgainstBaseURL: false)?.query
  web.evaluateJavaScript(value ?? "", completionHandler: nil)
}
func paste(web: WKWebView) {
  let text = UIPasteboard.general.string
  web.loadHTMLString(text ?? "", baseURL: nil)
}
class Handler: NSObject, WKScriptMessageHandler {
  let web: WKWebView
  init(web: WKWebView) { self.web = web }
  func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
    web.evaluateJavaScript("\\(message.body)", completionHandler: nil)
  }
}
func sqlOpen(url: URL, db: OpaquePointer) {
  let name = URLComponents(url: url, resolvingAgainstBaseURL: false)?.query
  sqlite3_prepare_v2(db, "SELECT * FROM t WHERE name='\\(name ?? "")'", -1, nil, nil)
}
func path(url: URL) -> String? {
  let name = url.query
  return FileManager.default.contents(atPath: "/tmp/" + (name ?? ""))
}
func logs(url: URL) {
  let password = url.query
  print("password=\\(password ?? "")")
  NSLog("token=\\(password ?? "")")
}
func predicate(url: URL) -> NSPredicate {
  let name = url.query ?? ""
  return NSPredicate(format: "name == \\(name)")
}
""",
        "objc/Flows.m": """
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <WebKit/WebKit.h>
#import <sqlite3.h>
@interface App : NSObject
@property WKWebView *web;
@end
@implementation App
- (void)universal:(NSUserActivity *)userActivity {
  NSURL *page = userActivity.webpageURL;
  [self.web loadRequest:[NSURLRequest requestWithURL:page]];
}
- (void)query:(NSURL *)url db:(sqlite3 *)db {
  NSURLComponents *parts = [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO];
  NSString *q = parts.query;
  sqlite3_exec(db, q.UTF8String, NULL, NULL, NULL);
  sqlite3_prepare_v2(db, [NSString stringWithFormat:@"SELECT '%@'", q].UTF8String, -1, NULL, NULL);
}
- (void)paste {
  NSString *text = [UIPasteboard generalPasteboard].string;
  [self.web loadHTMLString:text baseURL:nil];
}
- (void)script:(WKScriptMessage *)message {
  [self.web evaluateJavaScript:message.body completionHandler:nil];
}
- (void)path:(NSURL *)url {
  NSString *name = url.query;
  [[NSFileManager defaultManager] contentsAtPath:name];
}
- (void)logs:(NSURL *)url {
  NSString *password = url.query;
  NSLog(@"password=%@", password);
}
- (void)pred:(NSURL *)url {
  NSString *name = url.query;
  [NSPredicate predicateWithFormat:name];
}
@end
""",
    }


def _clean() -> dict[str, str]:
    return {
        "java/Safe.java": """
package demo;
import android.content.Context;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
import android.net.Uri;
import android.util.Log;
import android.webkit.WebView;
import android.widget.EditText;
import java.io.File;
public class Safe {
  void sqlBind(Intent intent, SQLiteDatabase db) {
    String id = intent.getStringExtra("id");
    db.rawQuery("SELECT * FROM t WHERE id=?", new String[]{id});
  }
  void sqlEsc(Intent intent, SQLiteDatabase db) {
    String id = intent.getStringExtra("id");
    db.execSQL("DELETE FROM t WHERE id=" + DatabaseUtils.sqlEscapeString(id));
  }
  void encoded(Intent intent, WebView web) {
    web.loadUrl("https://example.com/?q=" + Uri.encode(intent.getStringExtra("q")));
  }
  void constQuery(WebView web) {
    web.loadUrl(Uri.parse("https://example.com/a").getQueryParameter("q"));
  }
  void htmlSafe(EditText box, WebView web) {
    web.loadData(Html.escapeHtml(box.getText().toString()), "text/html", "UTF-8");
  }
  void cmdConst() throws Exception {
    Runtime.getRuntime().exec("echo");
  }
  void pathSafe(Intent intent) {
    String name = intent.getStringExtra("name");
    new File("/data", new File(name).getName());
  }
  void redirectSafe(Intent incoming) {
    Intent nested = Intent.parseUri(incoming.getDataString(), 0);
    nested.setComponent(null);
    nested.setSelector(null);
    startActivity(nested);
  }
  void logsPlain(Intent intent) {
    Log.d("auth", intent.getStringExtra("name"));
  }
  void reflectConst() throws Exception {
    Class.forName("java.lang.String");
  }
  void notAnnotated(WebView web, String url) { web.loadUrl(url); }
  void forward(Context ctx, Intent intent) { ctx.startActivity(intent); }
}
""",
        "kt/Safe.kt": """
package demo
import android.content.Intent
import android.database.sqlite.SQLiteDatabase
import android.net.Uri
import android.util.Log
import android.webkit.WebView
import android.widget.EditText
import java.io.File
fun sqlBind(intent: Intent, db: SQLiteDatabase) {
  val id = intent.getStringExtra("id")
  db.rawQuery("SELECT * FROM t WHERE id=?", arrayOf(id))
}
fun sqlEsc(intent: Intent, db: SQLiteDatabase) {
  val id = intent.getStringExtra("id")
  db.execSQL("DELETE FROM t WHERE id=" + DatabaseUtils.sqlEscapeString(id))
}
fun encoded(intent: Intent, web: WebView) {
  web.loadUrl("https://example.com/?q=" + Uri.encode(intent.getStringExtra("q")))
}
fun htmlSafe(box: EditText, web: WebView) {
  web.loadData(Html.escapeHtml(box.text.toString()), "text/html", "UTF-8")
}
fun pathSafe(intent: Intent) {
  val name = intent.getStringExtra("name")
  File("/data", File(name).name)
}
fun redirectSafe(incoming: Intent) {
  val nested = Intent.parseUri(incoming.getDataString(), 0)
  nested.setComponent(null)
  nested.setSelector(null)
  startActivity(nested)
}
fun logsPlain(intent: Intent) {
  Log.d("auth", intent.getStringExtra("name"))
}
fun notAnnotated(web: WebView, url: String) { web.loadUrl(url) }
""",
        "swift/Safe.swift": """
import Foundation
import WebKit
func constLink(web: WKWebView) {
  web.load(URLRequest(url: URL(string: "https://example.com")!))
}
func pasteSafe(web: WKWebView) {
  web.loadHTMLString("<p>ok</p>", baseURL: nil)
}
func sqlBind(db: OpaquePointer, name: String) {
  var stmt: OpaquePointer?
  sqlite3_prepare_v2(db, "SELECT * FROM t WHERE name=?", -1, &stmt, nil)
}
func pathSafe() -> String? {
  return FileManager.default.contents(atPath: "/tmp/fixed")
}
func logsPlain() { print("loaded") }
func predicateSafe(name: String) -> NSPredicate {
  return NSPredicate(format: "name == %@", name)
}
""",
        "objc/Safe.m": """
#import <Foundation/Foundation.h>
#import <WebKit/WebKit.h>
#import <sqlite3.h>
@interface Safe : NSObject
@property WKWebView *web;
@end
@implementation Safe
- (void)bind:(sqlite3 *)db name:(NSString *)name {
  sqlite3_prepare_v2(db, "SELECT * FROM t WHERE name=?", -1, NULL, NULL);
}
- (void)pathSafe {
  [[NSFileManager defaultManager] contentsAtPath:@"/tmp/fixed"];
}
- (void)logs { NSLog(@"loaded"); }
- (void)pred:(NSString *)name {
  [NSPredicate predicateWithFormat:@"name == %@", name];
}
- (void)constWeb {
  [self.web loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:@"https://example.com"]]];
}
@end
""",
    }


def test_taint_rules_are_local_and_match_the_documented_severities() -> None:
    assert TAINT_DIR.is_dir()
    seen: dict[str, str] = {}
    android = 0
    ios = 0
    for path in sorted(TAINT_DIR.glob("*.yaml")):
        text = path.read_text(encoding="utf-8")
        assert "http://" not in text
        assert "https://" not in text
        loaded = yaml.safe_load(text)
        for rule in loaded["rules"]:
            assert rule["mode"] == "taint"
            assert rule["metadata"]["maya-taint"] is True
            seen[rule["id"]] = str(rule["metadata"]["maya-severity"])
            if rule["id"].startswith("maya.android."):
                android += 1
            elif rule["id"].startswith("maya.ios."):
                ios += 1
    assert seen == EXPECTED_SEVERITY
    assert android == 18
    assert ios == 10
    catalog, notes = load_rule_catalog()
    assert notes == []
    catalog_taint = {item["id"]: item["severity"] for item in catalog if "taint-" in item["id"]}
    assert catalog_taint == EXPECTED_SEVERITY


def test_trace_settings_are_not_exported(tmp_path: Path) -> None:
    home = tmp_path / "home"
    _enable_offline_traces(home)
    stored = (home / ".semgrep" / "settings.yml").read_text(encoding="utf-8")
    assert "api_token: maya-offline-trace" in stored
    assert (home / ".config" / ".semgrep" / "settings.yml").is_file()
    env = semgrep_environment(home)
    assert "SEMGREP_APP_TOKEN" not in env
    assert "maya-offline-trace" not in json.dumps(env)
    assert env["SEMGREP_SEND_METRICS"] == "off"


def test_parse_dataflow_trace_orders_steps_and_masks_secrets(tmp_path: Path) -> None:
    source = tmp_path / "A.java"
    source.write_text(
        "\n".join(
            [
                "class A {",
                f'  void f(android.content.Intent intent) {{ db.execSQL(intent.getStringExtra("id") + "{AWS}"); }}',
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    trace = {
        "taint_source": [
            "CliLoc",
            [
                {"path": str(source), "start": {"line": 2, "col": 50}, "end": {"line": 2, "col": 70}},
                'intent.getStringExtra("id")',
            ],
        ],
        "intermediate_vars": [],
        "taint_sink": [
            "CliLoc",
            [
                {"path": str(source), "start": {"line": 2, "col": 20}, "end": {"line": 2, "col": 40}},
                f'intent.getStringExtra("id") + "{AWS}"',
            ],
        ],
    }
    steps = parse_dataflow_trace(tmp_path, trace)
    assert [step["kind"] for step in steps] == ["source", "sink"]
    assert steps[0]["file"] == "A.java"
    blob = json.dumps(steps)
    assert AWS not in blob
    assert "AKIA********" in blob
    assert parse_dataflow_trace(tmp_path, None) == []


def test_vulnerable_flows_hit_and_clean_flows_do_not(tmp_path: Path) -> None:
    assert semgrep_executable()
    vulnerable = tmp_path / "vulnerable"
    _write(vulnerable, _vulnerable())
    found = run_whitebox_scan(str(vulnerable))
    assert found["status"] == "ok"
    assert TAINT_NOTE in found["notes"]
    assert not any("error(s)" in note for note in found["notes"])
    assert _taint_ids(found) == set(EXPECTED_SEVERITY)
    rule_ids = {str(item["rule_id"]) for item in found["findings"]}
    assert "maya.android.log-sensitive" not in rule_ids
    assert "maya.ios.log-sensitive" not in rule_ids
    assert "maya.ios.objc-log-sensitive" not in rule_ids
    blob = json.dumps(found)
    assert "maya-offline-trace" not in blob
    for item in found["findings"]:
        if "taint-" not in str(item["rule_id"]):
            continue
        assert item["severity"] == EXPECTED_SEVERITY[str(item["rule_id"])]
        trace = item["trace"]
        kinds = [step["kind"] for step in trace]
        assert "source" in kinds
        assert "sink" in kinds
        assert kinds[0] == "source"
        assert kinds[-1] == "sink"
        for step in trace:
            assert step["file"]
            assert step["line"] >= 1
            assert step["snippet"]
            assert ".." not in str(step["file"]).split("/")

    clean = tmp_path / "clean"
    _write(clean, _clean())
    safe = run_whitebox_scan(str(clean))
    assert safe["status"] == "ok"
    assert safe["findings"] == []
    assert not any("error(s)" in note for note in safe["notes"])


def test_reports_show_the_trace_and_fail_on_uses_it(tmp_path: Path) -> None:
    root = tmp_path / "app"
    _write(
        root,
        {
            "src/Sql.java": """
package demo;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
public class Sql {
  void f(Intent intent, SQLiteDatabase db) {
    String id = intent.getStringExtra("id");
    db.rawQuery("SELECT * FROM t WHERE id='" + id + "'", null);
  }
}
"""
        },
    )
    out = tmp_path / "run"
    result = run_whitebox_scan(str(root), output_dir=str(out), target="demo")
    assert static_scan_exit_code(result, "high") == 1
    assert static_scan_exit_code(result, "critical") == 0
    finding = next(item for item in result["findings"] if item["rule_id"] == "maya.android.taint-sql")
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    stored = next(item for item in report["findings"] if item["rule_id"] == "maya.android.taint-sql")
    assert stored["trace"][0]["kind"] == "source"
    assert stored["trace"][-1]["kind"] == "sink"
    markdown = (out / "report.md").read_text(encoding="utf-8")
    html = (out / "report.html").read_text(encoding="utf-8")
    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    assert "Trace:" in markdown
    assert "source `" in markdown
    assert "sink `" in markdown
    assert "Trace:" in html
    assert "<ol>" in html
    sarif_hit = next(item for item in sarif["runs"][0]["results"] if item["ruleId"] == "maya.android.taint-sql")
    locations = sarif_hit["codeFlows"][0]["threadFlows"][0]["locations"]
    assert locations[0]["location"]["message"]["text"] == "source"
    assert locations[-1]["location"]["message"]["text"] == "sink"
    assert locations[0]["location"]["physicalLocation"]["region"]["startLine"] == finding["trace"][0]["line"]
    assert "src/Sql.java" in markdown

    command = tmp_path / "cmd"
    _write(
        command,
        {
            "Cmd.java": """
package demo;
import android.content.Intent;
public class Cmd {
  void f(Intent intent) throws Exception {
    Runtime.getRuntime().exec(intent.getStringExtra("cmd"));
  }
}
"""
        },
    )
    critical = run_whitebox_scan(str(command))
    assert critical["findings"][0]["rule_id"] == "maya.android.taint-command"
    assert critical["findings"][0]["severity"] == "critical"
    assert static_scan_exit_code(critical, "critical") == 1
    failed = CliRunner().invoke(
        cli,
        ["--static-only", "--source", str(command), "--fail-on", "critical", "--output-dir", str(tmp_path / "out")],
    )
    assert failed.exit_code == 1, failed.output


def test_secret_text_in_a_taint_trace_is_masked(tmp_path: Path) -> None:
    root = tmp_path / "app"
    _write(
        root,
        {
            "Leak.java": f"""
package demo;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
public class Leak {{
  void f(Intent intent, SQLiteDatabase db) {{
    db.execSQL(intent.getStringExtra("id") + "{AWS}");
  }}
}}
"""
        },
    )
    out = tmp_path / "run"
    result = run_whitebox_scan(str(root), output_dir=str(out))
    blob = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (out / "report.json", out / "report.md", out / "report.html", out / "report.sarif")
    )
    assert AWS not in blob
    assert AWS not in json.dumps(result)
    finding = next(item for item in result["findings"] if "taint-" in str(item["rule_id"]))
    assert any(
        "AKIA********" in str(step["snippet"]) or "AKIA********" in str(finding["match"]) for step in finding["trace"]
    )


def test_cross_method_and_cross_file_flows_are_not_reported(tmp_path: Path) -> None:
    method = tmp_path / "method"
    _write(
        method,
        {
            "Cross.java": """
package demo;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
public class Cross {
  String read(Intent intent) { return intent.getStringExtra("id"); }
  void run(Intent intent, SQLiteDatabase db) { db.rawQuery(read(intent), null); }
}
"""
        },
    )
    missed = run_whitebox_scan(str(method))
    assert "maya.android.taint-sql" not in _taint_ids(missed)

    split = tmp_path / "split"
    _write(
        split,
        {
            "src/Read.java": """
package demo;
import android.content.Intent;
public class Read {
  static String id(Intent intent) { return intent.getStringExtra("id"); }
}
""",
            "src/Run.java": """
package demo;
import android.content.Intent;
import android.database.sqlite.SQLiteDatabase;
public class Run {
  void run(Intent intent, SQLiteDatabase db) { db.rawQuery(Read.id(intent), null); }
}
""",
        },
    )
    across = run_whitebox_scan(str(split))
    assert "maya.android.taint-sql" not in _taint_ids(across)


@pytest.mark.parametrize("rule_id", sorted(EXPECTED_SEVERITY))
def test_each_taint_rule_id_is_documented(rule_id: str) -> None:
    text = (Path(__file__).resolve().parents[1] / "docs" / "whitebox.md").read_text(encoding="utf-8")
    assert f"`{rule_id}`" in text
