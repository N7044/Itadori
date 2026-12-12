"""Repo-scan mode: URL parsing, zip fetch safety, walking, secrets/deps/sinks,
report writing, and the CLI. Network is always injected/mocked."""

import io
import json
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from challenger.cli import app
from challenger.reposcan import (
    RepoScanError,
    fetch_github_zip,
    iter_source_files,
    parse_github_url,
    run_repo_scan,
    scan_dependencies,
    scan_secrets,
    scan_sinks,
    write_reports,
    SourceFile,
)
from challenger.secrets.model import parse_secret_rules

runner = CliRunner()

FAKE_GH_TOKEN = "ghp_" + "A7xK2mQ9pL4wZ8nV3bN6cR1tY5uE0oI9sD2fG4hJ"  # 36+ chars, fake

AWS_RULE = """
id: aws-access-key-id
description: AWS access key ID exposed
severity: high
regex: '\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b'
secret_group: 1
"""


# ---------------------------------------------------------------- url parse

def test_parse_github_url_variants():
    assert parse_github_url("https://github.com/owasp/juice-shop") == ("owasp", "juice-shop", None)
    assert parse_github_url("https://github.com/owasp/juice-shop.git") == ("owasp", "juice-shop", None)
    assert parse_github_url("https://github.com/owasp/juice-shop/") == ("owasp", "juice-shop", None)
    assert parse_github_url("https://github.com/owasp/juice-shop/tree/dev") == ("owasp", "juice-shop", "dev")
    assert parse_github_url("http://www.github.com/a/b") == ("a", "b", None)


@pytest.mark.parametrize("bad", ["https://gitlab.com/a/b", "https://github.com/onlyowner",
                                 "not-a-url", "https://github.com/"])
def test_parse_github_url_rejects(bad):
    with pytest.raises(RepoScanError):
        parse_github_url(bad)


# ---------------------------------------------------------------- zip fetch

class _FakeResp:
    def __init__(self, content: bytes):
        self.content = content

    def raise_for_status(self):
        pass


def _make_zip(members: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, content in members.items():
            z.writestr(name, content)
    return buf.getvalue()


def test_fetch_github_zip_extracts_and_blocks_zip_slip(tmp_path):
    payload = _make_zip({
        "owner-repo-abc123/app.py": "print('hi')\n",
        "owner-repo-abc123/../../evil.py": "evil\n",  # zip-slip attempt: escapes dest
    })
    ref = fetch_github_zip("o", "r", "main", tmp_path,
                           get=lambda *a, **k: _FakeResp(payload))
    assert ref == "main"
    assert (tmp_path / "owner-repo-abc123" / "app.py").read_text() == "print('hi')\n"
    assert not (tmp_path / "evil.py").exists()


def test_fetch_github_zip_bad_response():
    with pytest.raises(RepoScanError):
        fetch_github_zip("o", "r", None, Path("unused"),
                         get=lambda *a, **k: _FakeResp(b"not a zip"))


# ---------------------------------------------------------------- walking

def test_iter_source_files_skips_noise(tmp_path):
    (tmp_path / "app.py").write_text("print(1)")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text("x = 1")
    (tmp_path / "logo.png").write_bytes(b"\x89PNG\x00\x00binary")
    big = tmp_path / "big.txt"
    big.write_text("a" * 2048)
    files, seen = iter_source_files(tmp_path, max_file_bytes=1024)
    names = [f.relpath for f in files]
    assert names == ["app.py"]
    assert seen == 3  # big.txt counted as seen but skipped by size


# ---------------------------------------------------------------- secrets

def test_scan_secrets_custom_rule():
    rules = parse_secret_rules(AWS_RULE)
    files = [SourceFile("config.py", Path("unused"),
                        'AWS_KEY = "AKIAX7Q2M9RZ4BCD8WYP"\n')]
    findings = scan_secrets(files, rules)
    assert len(findings) == 1
    f = findings[0]
    assert f["rule"] == "aws-access-key-id" and f["line"] == 1
    assert "AKIAX7Q2M9RZ4BCD8WYP" not in f["excerpt"]  # redacted
    assert f["sha256"]


def test_run_repo_scan_local_builtin_rules(tmp_path):
    (tmp_path / "deploy.py").write_text(f'token = "{FAKE_GH_TOKEN}"\n')
    report = run_repo_scan(str(tmp_path), intel=False)
    secrets = [f for f in report["findings"] if f["kind"] == "secret"]
    assert any(f["rule"] == "github-token" for f in secrets)
    # raw token must not leak anywhere into the report
    assert FAKE_GH_TOKEN not in json.dumps(report)


# ---------------------------------------------------------------- deps

def test_scan_dependencies_with_osv_hit():
    files = [SourceFile("requirements.txt", Path("unused"), "requests==2.19.0\nflask\n")]

    def fake_post(url, payload):
        assert payload["queries"][0]["package"] == {"name": "requests", "ecosystem": "PyPI"}
        return {"results": [{"vulns": [{"id": "GHSA-xxxx", "modified": "2023-01-01"}]}, {}]}

    def fake_get(url):
        assert url.endswith("/GHSA-xxxx")
        return {
            "id": "GHSA-xxxx", "aliases": ["CVE-2018-18074"], "summary": "redirects creds",
            "affected": [{"package": {"name": "requests"},
                          "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.20.0"}]}]}],
        }

    inventory, findings = scan_dependencies(files, intel=True, osv_post=fake_post, osv_get=fake_get)
    assert len(inventory) == 2 and inventory[1]["version"] is None  # unpinned flask
    assert len(findings) == 1
    f = findings[0]
    assert f["vuln_id"] == "GHSA-xxxx" and f["aliases"] == ["CVE-2018-18074"]
    assert f["fixed_versions"] == ["2.20.0"] and f["file"] == "requirements.txt"


def test_scan_dependencies_no_intel():
    files = [SourceFile("requirements.txt", Path("unused"), "requests==2.19.0\n")]
    inventory, findings = scan_dependencies(files, intel=False)
    assert len(inventory) == 1 and findings == []


# ---------------------------------------------------------------- sinks

def test_scan_sinks_hits_expected_rules(tmp_path):
    files = [
        SourceFile("app.py", Path("u"), "import pickle\ndata = pickle.loads(raw)\n"),
        SourceFile("web.js", Path("u"), "const x = eval(input);\n"),
        SourceFile("db.php", Path("u"), "$r = mysql_query(\"SELECT \" . $id);\n"),
        SourceFile("clean.py", Path("u"), "print('fine')\n"),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.py.pickle-loads" in rules
    assert "sink.js.eval" in rules
    assert "sink.php.sql-concat" in rules
    by_rule = {f["rule"]: f for f in findings}
    assert by_rule["sink.py.pickle-loads"]["line"] == 2
    assert by_rule["sink.py.pickle-loads"]["cwe"] == "CWE-502"


def test_scan_sinks_caps_matches_per_file():
    files = [SourceFile("x.py", Path("u"), "eval(a)\n" * 50)]
    findings = [f for f in scan_sinks(files) if f["rule"] == "sink.py.eval-exec"]
    assert len(findings) == 10


# ---------------------------------------------------------------- Java sinks (recovered Android source)

def test_scan_sinks_java_hardcoded_password():
    files = [
        SourceFile("Util.java", Path("u"),
                   'private final HashMap<String, String> getUserCreds() {\n'
                   '    HashMap<String, String> map = new HashMap<>();\n'
                   '    map.put("shopuser", "!ns3csh0p");\n'
                   '    return map;\n'
                   '}\n'),
        SourceFile("Clean.java", Path("u"),
                   'String label = "hello world";\n'
                   'map.put("username", "john");\n'
                   'String PASSWORD_PATTERN = "((?=.*\\\\d).{6,20})";\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.hardcoded-password" in rules
    assert any(f["file"] == "Util.java" and f["line"] == 3
               for f in findings if f["rule"] == "sink.java.hardcoded-password")
    assert not any(f["rule"] == "sink.java.hardcoded-password" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_hardcoded_crypto_key():
    files = [
        SourceFile("CryptoClass.java", Path("u"),
                   'public class CryptoClass {\n'
                   '    String key = "This is the super secret key 123";\n'
                   '    byte[] ivBytes = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};\n'
                   '}\n'),
        SourceFile("Clean.java", Path("u"),
                   'String DEFAULT_KEY = "android:menu:actionviewstates";\n'
                   'byte[] buffer = new byte[16];\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.hardcoded-crypto-key" in rules
    assert any(f["file"] == "CryptoClass.java" and f["line"] == 2
               for f in findings if f["rule"] == "sink.java.hardcoded-crypto-key")
    assert not any(f["rule"] == "sink.java.hardcoded-crypto-key" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_weak_crypto():
    files = [
        SourceFile("WeakCrypto.java", Path("u"),
                   'Cipher c1 = Cipher.getInstance("AES/ECB/PKCS5Padding");\n'
                   'Cipher c2 = Cipher.getInstance("DES/CBC/PKCS5Padding");\n'
                   'MessageDigest md = MessageDigest.getInstance("MD5");\n'),
        SourceFile("Clean.java", Path("u"),
                   'Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");\n'
                   'MessageDigest sha = MessageDigest.getInstance("SHA-256");\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.weak-crypto" in rules
    assert any(f["file"] == "WeakCrypto.java"
               for f in findings if f["rule"] == "sink.java.weak-crypto")
    assert not any(f["rule"] == "sink.java.weak-crypto" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_sqlite_concat():
    files = [
        SourceFile("Sqli.java", Path("u"),
                   'Cursor c = db.rawQuery("SELECT * FROM users WHERE id=" + userId, null);\n'
                   'db.execSQL("DELETE FROM logs WHERE ts=" + ts);\n'),
        SourceFile("Clean.java", Path("u"),
                   'Cursor c = db.rawQuery("SELECT * FROM users WHERE id=?", new String[]{id});\n'
                   'db.execSQL("DROP TABLE IF EXISTS names");\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.sqlite-concat" in rules
    assert any(f["file"] == "Sqli.java"
               for f in findings if f["rule"] == "sink.java.sqlite-concat")
    assert not any(f["rule"] == "sink.java.sqlite-concat" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_ssl_proceed():
    files = [
        SourceFile("CustomWebViewClient.java", Path("u"),
                   'public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n'
                   '    handler.proceed();\n'
                   '}\n'),
        SourceFile("Clean.java", Path("u"),
                   'public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {\n'
                   '    handler.cancel();\n'
                   '}\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.ssl-proceed" in rules
    assert any(f["file"] == "CustomWebViewClient.java"
               for f in findings if f["rule"] == "sink.java.ssl-proceed")
    assert not any(f["rule"] == "sink.java.ssl-proceed" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_weak_root_detection():
    files = [
        SourceFile("PostLogin.java", Path("u"),
                   'boolean isrooted = doesSuperuserApkExist("/system/app/Superuser.apk") || doesSUexist();\n'
                   'process = Runtime.getRuntime().exec(new String[]{"/system/xbin/which", "su"});\n'),
        SourceFile("Clean.java", Path("u"),
                   'if (SafetyNetApi.attest(...) == success) { /* proper check */ }\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.weak-root-detection" in rules
    assert any(f["file"] == "PostLogin.java"
               for f in findings if f["rule"] == "sink.java.weak-root-detection")
    assert not any(f["rule"] == "sink.java.weak-root-detection" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_skips_bundled_framework_paths():
    # Android framework/library code bundled in recovered APKs should not be
    # reported by app-level Java sink rules.
    files = [
        SourceFile("com/google/android/gms/iid/InstanceID.java", Path("u"),
                   'MessageDigest md = MessageDigest.getInstance("SHA1");\n'),
        SourceFile("androidx/core/app/NavUtils.java", Path("u"),
                   'db.rawQuery("SELECT * FROM " + table, null);\n'),
        SourceFile("com/example/app/Store.java", Path("u"),
                   'db.rawQuery("SELECT * FROM " + table, null);\n'),
    ]
    findings = scan_sinks(files)
    sql = [f for f in findings if f["rule"] == "sink.java.sqlite-concat"]
    weak = [f for f in findings if f["rule"] == "sink.java.weak-crypto"]
    assert all(f["file"] == "com/example/app/Store.java" for f in sql)
    assert all(f["file"] == "com/example/app/Store.java" for f in weak)


def test_scan_sinks_java_sharedpreferences_sensitive_key():
    files = [
        SourceFile("Prefs.java", Path("u"),
                   'public void setPassword(String value) {\n'
                   '    sharedPreferences.edit().putString("password", value).apply();\n'
                   '}\n'),
        SourceFile("Clean.java", Path("u"),
                   'sharedPreferences.edit().putString("theme", "dark").apply();\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.sharedpreferences-sensitive" in rules
    assert any(f["file"] == "Prefs.java" for f in findings
               if f["rule"] == "sink.java.sharedpreferences-sensitive")
    assert not any(f["rule"] == "sink.java.sharedpreferences-sensitive" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_sensitive_logging():
    files = [
        SourceFile("LoginActivity.java", Path("u"),
                   'Log.d("password", password);\n'
                   'System.out.println("token=" + sessionToken);\n'),
        SourceFile("Clean.java", Path("u"),
                   'Log.d("TAG", "user clicked login");\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.sensitive-log" in rules
    assert any(f["file"] == "LoginActivity.java" for f in findings
               if f["rule"] == "sink.java.sensitive-log")
    assert not any(f["rule"] == "sink.java.sensitive-log" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_java_external_storage_write():
    files = [
        SourceFile("DoTransfer.java", Path("u"),
                   'String MYFILE = Environment.getExternalStorageDirectory() + "/Statements_" + username + ".html";\n'
                   'BufferedWriter out = new BufferedWriter(new FileWriter(MYFILE, true));\n'
                   'out.write(status);\n'),
        SourceFile("ChooserActivity.java", Path("u"),
                   'File externalStorageDirectory = Environment.getExternalStorageDirectory();\n'
                   'Uri uriFromFile = Uri.fromFile(fileTemp);\n'
                   'OutputStream outputStream = getContentResolver().openOutputStream(uriFromFile);\n'
                   'outputStream.write(bArr, 0, it);\n'),
        SourceFile("Clean.java", Path("u"),
                   'File external = Environment.getExternalStorageDirectory();\n'
                   '// just reading\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.external-storage-write" in rules
    assert any(f["file"] == "DoTransfer.java"
               for f in findings if f["rule"] == "sink.java.external-storage-write")
    assert any(f["file"] == "ChooserActivity.java"
               for f in findings if f["rule"] == "sink.java.external-storage-write")
    assert not any(f["rule"] == "sink.java.external-storage-write" for f in findings
                   if f["file"] == "Clean.java")


def test_scan_sinks_xml_fileprovider_root_path():
    files = [
        SourceFile("res/xml/provider_paths.xml", Path("u"),
                   '<?xml version="1.0" encoding="utf-8"?>\n'
                   '<paths>\n'
                   '    <root-path name="root" path="/"/>\n'
                   '</paths>\n'),
        SourceFile("res/xml/safe_paths.xml", Path("u"),
                   '<?xml version="1.0" encoding="utf-8"?>\n'
                   '<paths>\n'
                   '    <files-path name="pics" path="images/"/>\n'
                   '</paths>\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.xml.fileprovider-root-path" in rules
    assert any(f["file"] == "res/xml/provider_paths.xml"
               for f in findings if f["rule"] == "sink.xml.fileprovider-root-path")
    assert not any(f["rule"] == "sink.xml.fileprovider-root-path" for f in findings
                   if f["file"] == "res/xml/safe_paths.xml")


def test_scan_sinks_java_webview_url_no_validation():
    files = [
        SourceFile("MyWebViewClient.java", Path("u"),
                   'public boolean shouldOverrideUrlLoading(WebView view, String url) {\n'
                   '    view.loadUrl(url);\n'
                   '    return true;\n'
                   '}\n'),
        SourceFile("CleanWebView.java", Path("u"),
                   'public boolean shouldOverrideUrlLoading(WebView view, String url) {\n'
                   '    if (URLUtil.isValidUrl(url) && url.startsWith("https://example.com")) {\n'
                   '        view.loadUrl(url);\n'
                   '    }\n'
                   '    return true;\n'
                   '}\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.webview-url-no-validation" in rules
    assert any(f["file"] == "MyWebViewClient.java"
               for f in findings if f["rule"] == "sink.java.webview-url-no-validation")
    assert not any(f["rule"] == "sink.java.webview-url-no-validation" for f in findings
                   if f["file"] == "CleanWebView.java")


def test_scan_sinks_java_broadcast_receiver_sensitive_extras():
    files = [
        SourceFile("MyBroadCastReceiver.java", Path("u"),
                   'public void onReceive(Context context, Intent intent) {\n'
                   '    String newpass = intent.getStringExtra("newpass");\n'
                   '    SharedPreferences settings = context.getSharedPreferences("mySharedPreferences", 1);\n'
                   '    String password = settings.getString("superSecurePassword", null);\n'
                   '}\n'),
        SourceFile("CleanReceiver.java", Path("u"),
                   'public void onReceive(Context context, Intent intent) {\n'
                   '    String action = intent.getStringExtra("action");\n'
                   '    if ("com.example.SYNC".equals(action)) { }\n'
                   '}\n'),
    ]
    findings = scan_sinks(files)
    rules = {f["rule"] for f in findings}
    assert "sink.java.broadcast-sensitive-extras" in rules
    assert any(f["file"] == "MyBroadCastReceiver.java"
               for f in findings if f["rule"] == "sink.java.broadcast-sensitive-extras")
    assert not any(f["rule"] == "sink.java.broadcast-sensitive-extras" for f in findings
                   if f["file"] == "CleanReceiver.java")


# ---------------------------------------------------------------- end-to-end

def _populate_fixture(root: Path):
    root.mkdir(parents=True)
    (root / "app.py").write_text(
        f'token = "{FAKE_GH_TOKEN}"\n'
        "import subprocess\n"
        "subprocess.run(cmd, shell=True)\n"
    )
    (root / "requirements.txt").write_text("requests==2.19.0\n")
    (root / "static").mkdir()
    (root / "static" / "site.js").write_text("el.innerHTML = userInput;\n")


def test_run_repo_scan_local_end_to_end(tmp_path):
    _populate_fixture(tmp_path / "repo")
    report = run_repo_scan(str(tmp_path / "repo"), intel=False)
    kinds = report["counts_by_kind"]
    assert kinds.get("secret", 0) >= 1
    assert kinds.get("sink", 0) >= 2  # subprocess shell + innerHTML (+ maybe password rule)
    assert report["stats"]["dependencies"] == 1
    assert report["report_id"].startswith("repo-scan-")
    severities = report["counts_by_severity"]
    assert severities.get("critical", 0) >= 1  # github-token is critical

    paths = write_reports(report, tmp_path / "out")
    data = json.loads(Path(paths["json"]).read_text())
    assert data["report_id"] == report["report_id"]
    md = Path(paths["markdown"]).read_text()
    assert "| severity | kind | rule |" in md


def test_cli_repo_scan_local(tmp_path):
    _populate_fixture(tmp_path / "repo")
    result = runner.invoke(app, ["repo-scan", str(tmp_path / "repo"),
                                 "--no-intel", "-o", str(tmp_path / "out")])
    assert result.exit_code == 1  # high+ findings
    assert "REPOSITORY SECURITY SCAN" in result.output
    assert "github-token" in result.output
    assert list((tmp_path / "out").glob("repo-scan-*.json"))


def test_cli_repo_scan_clean_repo_exits_zero(tmp_path):
    (tmp_path / "repo").mkdir()
    (tmp_path / "repo" / "hello.py").write_text("print('hello')\n")
    result = runner.invoke(app, ["repo-scan", str(tmp_path / "repo"),
                                 "--no-intel", "-o", str(tmp_path / "out")])
    assert result.exit_code == 0
    assert "Findings:        0" in result.output


def test_cli_repo_scan_bad_target():
    result = runner.invoke(app, ["repo-scan", "https://gitlab.com/a/b", "--no-intel"])
    assert result.exit_code == 2
    assert "not a GitHub repository URL" in result.output
