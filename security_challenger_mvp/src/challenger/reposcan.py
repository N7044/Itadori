"""Repository security scanning: GitHub URL or local directory -> report.

DAST watches the running app; this watches the code. Three lenses:
  1. secrets  — the battle-tested challenger secrets engine over every file
  2. deps     — lockfile inventory + OSV vulnerability lookup
  3. sinks    — curated dangerous-pattern rules (eval, shell=True, SQL string
                interpolation, insecure TLS, ...) with CWE tags

Static findings are candidates, not confirmations — the report labels
confidence honestly and never claims exploitability it hasn't proven.
"""

from __future__ import annotations

import io
import re
import shutil
import tempfile
import time
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import httpx

from challenger.intel.manifests import Dependency, parse_manifest
from challenger.intel.osv import query_vulnerabilities
from challenger.secrets.engine import collect_rule_matches
from challenger.secrets.model import (
    SecretRule,
    builtin_secret_rules_directory,
    load_secret_rules,
    rule_applies_to_path,
)
from challenger.secrets.redact import redact_line_multi

TOOL = "challenger-repo-scan"

# ---------------------------------------------------------------- fetching

_GITHUB_RE = re.compile(
    r"^https?://(?:www\.)?github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+?)"
    r"(?:\.git)?(?:/tree/(?P<ref>[^/]+))?/?$"
)


class RepoScanError(Exception):
    """User-facing failure: bad URL, fetch failure, corrupt archive."""


def parse_github_url(url: str) -> tuple[str, str, str | None]:
    """(owner, repo, ref) from a GitHub URL. Raises RepoScanError otherwise."""
    m = _GITHUB_RE.match(url.strip())
    if not m:
        raise RepoScanError(
            f"not a GitHub repository URL: {url!r} "
            "(expected https://github.com/<owner>/<repo>[/tree/<ref>])"
        )
    return m.group("owner"), m.group("repo"), m.group("ref")


def fetch_github_zip(
    owner: str,
    repo: str,
    ref: str | None,
    dest: Path,
    *,
    get: Callable[..., Any] = httpx.get,
) -> str:
    """Download and extract the repo zipball (stdlib + httpx, no git binary).

    Returns the ref actually fetched. Zip-slip guarded: members escaping the
    destination are skipped, never written.
    """
    ref = ref or "HEAD"
    url = f"https://codeload.github.com/{owner}/{repo}/zip/{ref}"
    try:
        resp = get(url, timeout=60.0, follow_redirects=True,
                   headers={"User-Agent": "security-challenger/repo-scan"})
        resp.raise_for_status()
    except Exception as exc:  # httpx errors, network, 404s
        raise RepoScanError(f"failed to fetch {url}: {exc}") from exc
    try:
        archive = zipfile.ZipFile(io.BytesIO(resp.content))
    except zipfile.BadZipFile as exc:
        raise RepoScanError(f"response from {url} was not a zip archive") from exc

    dest_real = dest.resolve()
    for member in archive.infolist():
        target = (dest_real / member.filename).resolve()
        if dest_real != target and dest_real not in target.parents:
            continue  # zip-slip attempt — skip silently
        if member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(member) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return ref


# ---------------------------------------------------------------- walking

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "vendor", "dist", "build", "out",
    "target", "__pycache__", ".venv", "venv", ".next", ".nuxt", "coverage",
    ".idea", ".vscode", ".terraform", "bin", "obj",
}
_MANIFEST_NAMES = {"requirements.txt", "package-lock.json", "go.mod"}


@dataclass(frozen=True)
class SourceFile:
    relpath: str
    abspath: Path
    text: str


def iter_source_files(
    root: Path,
    max_file_bytes: int,
    *,
    skip_dirs: set[str] | None = None,
) -> tuple[list[SourceFile], int]:
    """Walk the tree once: decodeable text files under the size cap.
    Returns (files, total_files_seen). Binary sniffed via NUL byte."""
    ignored_dirs = _SKIP_DIRS if skip_dirs is None else skip_dirs
    files: list[SourceFile] = []
    seen = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if any(part in ignored_dirs for part in rel.parts):
            continue
        seen += 1
        try:
            if path.stat().st_size > max_file_bytes:
                continue
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:8192] and path.name not in _MANIFEST_NAMES:
            continue  # binary
        files.append(SourceFile(str(rel).replace("\\", "/"), path,
                                raw.decode("utf-8", errors="replace")))
    return files, seen


# ---------------------------------------------------------------- secrets

def load_builtin_secret_rules() -> list[SecretRule]:
    rules, errors = load_secret_rules([builtin_secret_rules_directory()])
    if errors and not rules:
        raise RepoScanError(
            "no secret rules loaded: " + "; ".join(e.error for e in errors[:3]))
    return rules


def scan_secrets(files: list[SourceFile], rules: list[SecretRule]) -> list[dict]:
    findings: list[dict] = []
    for f in files:
        text_lower = f.text.lower()
        for rule in rules:
            if not rule_applies_to_path(rule, f.relpath):
                continue
            # keyword pre-filter (same guard as githistory): a rule whose
            # anchor keywords are all absent cannot match — skip the regex.
            if rule.keywords and not any(k.lower() in text_lower for k in rule.keywords):
                continue
            for m in collect_rule_matches(rule, f.text):
                findings.append({
                    "kind": "secret",
                    "rule": rule.id,
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                    "description": rule.description,
                    "file": f.relpath,
                    "line": m["line"],
                    # never store the raw candidate — masked line only
                    "excerpt": redact_line_multi(m["line_redacted"], {m["_raw"]}).strip()[:240],
                    "sha256": m["sha256"],
                    "entropy": m["entropy"],
                })
    return findings


# ---------------------------------------------------------------- deps

def scan_dependencies(
    files: list[SourceFile],
    *,
    intel: bool = True,
    osv_post: Callable[..., Any] | None = None,
    osv_get: Callable[..., Any] | None = None,
) -> tuple[list[dict], list[dict]]:
    """Returns (inventory, vuln_findings). Inventory entries are informational;
    vuln findings carry the OSV id, CVE aliases, and fixed versions."""
    inventory: list[dict] = []
    deps: list[Dependency] = []
    dep_files: list[str] = []
    for f in files:
        if Path(f.relpath).name not in _MANIFEST_NAMES:
            continue
        for dep in parse_manifest(Path(f.relpath).name, f.text):
            inventory.append({"name": dep.name, "version": dep.version,
                              "ecosystem": dep.ecosystem, "file": f.relpath})
            deps.append(dep)
            dep_files.append(f.relpath)

    findings: list[dict] = []
    if intel and deps:
        kwargs = {}
        if osv_post is not None:
            kwargs["post"] = osv_post
        if osv_get is not None:
            kwargs["get"] = osv_get
        try:
            vulns = query_vulnerabilities(deps, **kwargs)
        except Exception as exc:
            findings.append({
                "kind": "intel_error",
                "rule": "osv.lookup_failed",
                "severity": "informational",
                "confidence": "high",
                "description": f"OSV vulnerability lookup failed: {exc}",
                "file": "", "line": 0, "excerpt": "",
            })
            return inventory, findings
        for idx, entries in vulns.items():
            dep = deps[idx]
            for v in entries:
                findings.append({
                    "kind": "dependency",
                    "rule": "osv.known_vulnerability",
                    "severity": "high",
                    "confidence": "high",
                    "description": v["summary"] or v["id"],
                    "file": dep_files[idx],
                    "line": 0,
                    "package": dep.name,
                    "version": dep.version,
                    "ecosystem": dep.ecosystem,
                    "vuln_id": v["id"],
                    "aliases": v["aliases"],
                    "fixed_versions": v["fixed_versions"],
                    "excerpt": f"{dep.name}=={dep.version}",
                })
    return inventory, findings


# ---------------------------------------------------------------- sinks

@dataclass(frozen=True)
class SinkRule:
    id: str
    severity: str
    confidence: str
    description: str
    pattern: str
    files: str  # regex matched against the relpath
    cwe: str


# Java rules target app source only; skip bundled framework libraries that
# otherwise generate noisy, non-actionable findings (GMS, androidx, support,
# kotlin runtime).
_JAVA_APP_FILES = r'^(?!(?:.*/)?(?:com/google/android/gms|androidx|android/support|kotlin|kotlinx)/).*\.java$'

SINK_RULES: list[SinkRule] = [
    # Python
    SinkRule("sink.py.eval-exec", "high", "medium",
             "eval()/exec() on dynamic content — code execution risk (CWE-95)",
             r"\b(eval|exec)\s*\(", r"\.py$", "CWE-95"),
    SinkRule("sink.py.os-system", "high", "medium",
             "os.system() shell call — command injection risk (CWE-78)",
             r"\bos\.system\s*\(", r"\.py$", "CWE-78"),
    SinkRule("sink.py.subprocess-shell", "high", "medium",
             "subprocess with shell=True — command injection risk (CWE-78)",
             r"\bsubprocess\.\w+\([^)]*shell\s*=\s*True", r"\.py$", "CWE-78"),
    SinkRule("sink.py.pickle-loads", "high", "medium",
             "pickle load of untrusted data — deserialization RCE (CWE-502)",
             r"\bpickle\.loads?\s*\(", r"\.py$", "CWE-502"),
    SinkRule("sink.py.yaml-load-unsafe", "medium", "medium",
             "yaml.load() without SafeLoader — deserialization risk (CWE-502)",
             r"\byaml\.load\s*\((?!.*Loader)", r"\.py$", "CWE-502"),
    SinkRule("sink.py.weak-hash", "low", "medium",
             "MD5/SHA-1 used — weak hash (CWE-327)",
             r"\bhashlib\.(md5|sha1)\s*\(", r"\.py$", "CWE-327"),
    SinkRule("sink.py.requests-no-verify", "medium", "high",
             "requests call with verify=False — TLS validation disabled (CWE-295)",
             r"\brequests\.\w+\([^)]*verify\s*=\s*False", r"\.py$", "CWE-295"),
    SinkRule("sink.py.sql-fstring", "high", "medium",
             "SQL execute() with f-string — SQL injection risk (CWE-89)",
             r"\bexecute\s*\(\s*f[\"']", r"\.py$", "CWE-89"),
    SinkRule("sink.py.debug-true", "medium", "high",
             "Flask/Django app run with debug=True (CWE-489)",
             r"\b\.run\s*\([^)]*debug\s*=\s*True", r"\.py$", "CWE-489"),
    # JavaScript / TypeScript
    SinkRule("sink.js.eval", "medium", "medium",
             "eval() on dynamic content — code execution risk (CWE-95)",
             r"\beval\s*\(", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-95"),
    SinkRule("sink.js.new-function", "medium", "medium",
             "new Function() — eval-equivalent code execution (CWE-95)",
             r"\bnew\s+Function\s*\(", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-95"),
    SinkRule("sink.js.child-exec-concat", "high", "medium",
             "child_process exec with string concatenation — command injection (CWE-78)",
             r"\b(exec|execSync)\s*\([^)]*\+", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-78"),
    SinkRule("sink.js.innerhtml", "medium", "low",
             "innerHTML assignment — DOM XSS sink (CWE-79)",
             r"\.innerHTML\s*=", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-79"),
    SinkRule("sink.js.document-write", "low", "low",
             "document.write() — DOM XSS sink (CWE-79)",
             r"\bdocument\.write\s*\(", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-79"),
    SinkRule("sink.js.dangerously-set", "medium", "low",
             "dangerouslySetInnerHTML — DOM XSS sink (CWE-79)",
             r"dangerouslySetInnerHTML", r"\.(jsx?|tsx?)$", "CWE-79"),
    SinkRule("sink.js.jwt-none", "high", "high",
             "JWT algorithm 'none' accepted — signature bypass (CWE-347)",
             r"alg[\"']?\s*[:=]\s*[\"']none[\"']", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-347"),
    SinkRule("sink.js.cors-wildcard", "medium", "medium",
             "CORS wildcard origin (CWE-942)",
             r"(Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|cors\s*\(\s*\{[^}]*origin\s*:\s*[\"']?\*)",
             r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-942"),
    SinkRule("sink.js.sql-template", "high", "medium",
             "SQL query with template-literal interpolation — SQL injection (CWE-89)",
             r"\b(query|execute)\s*\(\s*`[^`]*\$\{", r"\.(jsx?|tsx?|mjs|cjs)$", "CWE-89"),
    # Go
    SinkRule("sink.go.exec-sh", "high", "medium",
             "exec.Command via sh -c — command injection risk (CWE-78)",
             r"exec\.Command\s*\(\s*\"(sh|bash|cmd)\"\s*,\s*\"-c", r"\.go$", "CWE-78"),
    SinkRule("sink.go.sql-fmt", "high", "medium",
             "SQL query built with fmt.Sprintf — SQL injection risk (CWE-89)",
             r"\b(Query|Exec)\w*\s*\(\s*fmt\.Sprintf", r"\.go$", "CWE-89"),
    SinkRule("sink.go.insecure-tls", "medium", "high",
             "InsecureSkipVerify: true — TLS validation disabled (CWE-295)",
             r"InsecureSkipVerify\s*:\s*true", r"\.go$", "CWE-295"),
    # Java
    SinkRule("sink.java.runtime-exec", "medium", "medium",
             "Runtime.exec() — command injection risk (CWE-78)",
             r"Runtime\.getRuntime\(\)\.exec\s*\(", _JAVA_APP_FILES, "CWE-78"),
    SinkRule("sink.java.statement-concat", "medium", "medium",
             "SQL statement built by concatenation — SQL injection risk (CWE-89)",
             r"\bexecute(Query|Update)?\s*\([^)]*\+", _JAVA_APP_FILES, "CWE-89"),
    SinkRule("sink.java.hardcoded-password", "high", "medium",
             "Hardcoded credential in Java source (assignment or map put) (CWE-798)",
             r"(?i)(?:String\s+(?!\w*(?:PATTERN|REGEX|VALIDATOR)\b)\w*(?:password|passwd|pwd|secret|token|api[-_]?key|credential|creds?)\w*\s*=\s*\"[^\"]{8,}\"|\.put\(\s*\"[^\"]*(?:user|login|auth|creds?|credential|password|secret|token)[^\"]*\"\s*,\s*\"(?=[^\"]*\d)(?=[^\"]*[^A-Za-z0-9\"])[^\"]{8,}\"\s*\))",
             _JAVA_APP_FILES, "CWE-798"),
    SinkRule("sink.java.hardcoded-crypto-key", "high", "medium",
             "Hardcoded cryptographic key/IV in Java source (CWE-798)",
             r"String\s+(?![A-Z_]*KEY[A-Z_]*\b)(?i:\w*(?:\bkey\b|\bsecret\b|\biv\b|\bhmac\b|\bsalt\b|\bseed\b)\w*)\s*=\s*\"[^\"]{16,}\"|byte\[\]\s+(?i:\w*(?:\bkey\b|\bsecret\b|\biv\b|\bhmac\b|\bsalt\b|\bseed\b)\w*)\s*=\s*\{[^}]*\}",
             _JAVA_APP_FILES, "CWE-798"),
    SinkRule("sink.java.weak-crypto", "medium", "medium",
             "Weak/legacy cryptography in Java code (ECB, DES/3DES, RC2/RC4, MD5, SHA1) (CWE-327)",
             r'Cipher\.getInstance\("(?:AES"|AES/ECB|DES|TripleDES|3DES|RC2|RC4|Blowfish)|MessageDigest\.getInstance\("(?:MD5|SHA1)',
             _JAVA_APP_FILES, "CWE-327"),
    SinkRule("sink.java.sqlite-concat", "high", "medium",
             "SQLite rawQuery/execSQL with string concatenation — SQL injection risk (CWE-89)",
             r"\.(?:rawQuery|execSQL)\s*\([^)]*\+",
             _JAVA_APP_FILES, "CWE-89"),
    SinkRule("sink.java.ssl-proceed", "high", "high",
             "WebView SSL error handler calls proceed() unconditionally — TLS validation bypass (CWE-295)",
             r"onReceivedSslError[\s\S]{0,400}handler\.proceed\(\)",
             _JAVA_APP_FILES, "CWE-295"),
    SinkRule("sink.java.weak-root-detection", "medium", "medium",
             "Weak root-detection check (Superuser.apk / su lookup) — easily bypassed (CWE-693)",
             r'(?:new\s+File\s*\(\s*"/system/app/Superuser\.apk"\s*\)|"/system/xbin/which"\s*,\s*"su"|"/system/bin/su")',
             _JAVA_APP_FILES, "CWE-693"),
    SinkRule("sink.java.sharedpreferences-sensitive", "medium", "medium",
             "Credential/token/session value stored in SharedPreferences — verify encryption (CWE-312)",
             r'(?is)(?:SharedPreferences.*\.edit\(\)|SharedPreferences\.Editor)[\s\S]{0,300}\.putString\(\s*"[^"]*(?:password|passwd|pwd|token|secret|credential|api[-_]?key|session)[^"]*"',
             _JAVA_APP_FILES, "CWE-312"),
    SinkRule("sink.java.sensitive-log", "medium", "medium",
             "Sensitive value logged via Log.* or System.out (CWE-532)",
             r'(?is)(?:Log\.[dvieuw]|System\.out\.print(?:ln)?)\s*\([^)]*(?:password|passwd|pwd|token|secret|credential|session|auth)[^)]*\)',
             _JAVA_APP_FILES, "CWE-532"),
    SinkRule("sink.java.external-storage-write", "medium", "medium",
             "Sensitive data written to external/SD-card storage (CWE-922)",
             r'(?is)(?:Environment\.getExternalStorageDirectory\(\)|getExternalFilesDir\s*\()[\s\S]{0,1000}(?:FileWriter|FileOutputStream|BufferedWriter|OutputStreamWriter|openOutputStream|\.write\s*\()',
             _JAVA_APP_FILES, "CWE-922"),
    SinkRule("sink.xml.fileprovider-root-path", "high", "medium",
             "FileProvider grants access to root or overly broad path (CWE-276)",
             r'(?is)<(?:root-path|external-path|files-path|cache-path)[^>]*\bpath\s*=\s*"/?"[^>]*/>',
             r"\.xml$", "CWE-276"),
    SinkRule("sink.java.webview-url-no-validation", "medium", "medium",
             "WebView loads URL in shouldOverrideUrlLoading without host/validation checks (CWE-749)",
             r'(?is)shouldOverrideUrlLoading(?:(?!getHost|URLUtil|startsWith|contains|matches)[\s\S]){0,300}loadUrl\s*\(\s*url\s*\)',
             _JAVA_APP_FILES, "CWE-749"),
    SinkRule("sink.java.broadcast-sensitive-extras", "high", "medium",
             "BroadcastReceiver reads credential/token/session extras or SharedPreferences secrets (CWE-925)",
             r'(?is)onReceive[\s\S]{0,800}(?:getStringExtra\s*\(\s*"(?:password|passwd|pwd|token|secret|credential|session|newpass|phonenumber)"\)|getSharedPreferences\s*\(\s*"[^"]*"[\s\S]{0,300}getString\s*\(\s*"(?:password|superSecurePassword|EncryptedUsername|token|secret|credential)"\))',
             _JAVA_APP_FILES, "CWE-925"),
    # PHP
    SinkRule("sink.php.eval", "high", "medium",
             "eval() — code execution risk (CWE-95)",
             r"\beval\s*\(", r"\.php$", "CWE-95"),
    SinkRule("sink.php.system", "high", "medium",
             "system/shell_exec/passthru — command injection risk (CWE-78)",
             r"\b(system|shell_exec|passthru|popen)\s*\(", r"\.php$", "CWE-78"),
    SinkRule("sink.php.sql-concat", "high", "medium",
             "SQL query with concatenation/superglobal — SQL injection (CWE-89)",
             r"\b(mysql_query|mysqli_query|->query)\s*\([^)]*(\.|\$_)", r"\.php$", "CWE-89"),
    SinkRule("sink.php.unserialize-input", "high", "medium",
             "unserialize() on request input — object injection (CWE-502)",
             r"\bunserialize\s*\(\s*\$_", r"\.php$", "CWE-502"),
    # Ruby
    SinkRule("sink.ruby.system", "medium", "medium",
             "system()/exec() — command injection risk (CWE-78)",
             r"\b(Kernel\.)?(system|exec)\s*\(", r"\.rb$", "CWE-78"),
    SinkRule("sink.ruby.constantize", "high", "medium",
             "constantize on user input — arbitrary class instantiation (CWE-470)",
             r"params\[[^\]]*\]\.constantize", r"\.rb$", "CWE-470"),
    # C# (.NET recovered source / repos)
    SinkRule("sink.cs.process-start", "high", "medium",
             "Process.Start() / ProcessStartInfo — command execution risk (CWE-78)",
             r"Process\.Start\s*\(|new\s+ProcessStartInfo\b", r"\.cs$", "CWE-78"),
    SinkRule("sink.cs.sql-concat", "high", "medium",
             "SQL command built by string concatenation/interpolation — SQL injection (CWE-89)",
             r"(?:SqlCommand|OleDbCommand|OdbcCommand|MySqlCommand|NpgsqlCommand|"
             r"CommandText|ExecuteReader|ExecuteNonQuery|ExecuteScalar)\s*[=(][^;\n]*"
             r"(?:\+|\$\"|\bstring\.Format\b)",
             r"\.cs$", "CWE-89"),
    SinkRule("sink.cs.insecure-deserialization", "high", "high",
             "BinaryFormatter / TypeNameHandling insecure deserialization — RCE risk (CWE-502)",
             r"new\s+(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|"
             r"LosFormatter|ObjectStateFormatter)\s*\(|TypeNameHandling\s*=\s*"
             r"TypeNameHandling\.(?:All|Objects|Auto)",
             r"\.cs$", "CWE-502"),
    SinkRule("sink.cs.tls-validation-disabled", "high", "high",
             "Custom TLS certificate callback returns true / disables validation (CWE-295)",
             r"(?:ServerCertificateValidationCallback|"
             r"ServerCertificateCustomValidationCallback)\s*[+=]=[^;\n]*"
             r"(?:=>\s*true|DangerousAcceptAnyServerCertificate)",
             r"\.cs$", "CWE-295"),
    SinkRule("sink.cs.weak-crypto", "medium", "high",
             "Weak cryptography (DES/3DES/RC2/MD5/SHA1/ECB) in C# code (CWE-327)",
             r"\b(?:DESCryptoServiceProvider|TripleDESCryptoServiceProvider|"
             r"RC2CryptoServiceProvider|MD5CryptoServiceProvider|"
             r"SHA1CryptoServiceProvider)\b|\b(?:MD5|SHA1|DES|RC2)\.Create\s*\(|"
             r"CipherMode\.ECB",
             r"\.cs$", "CWE-327"),
    # Native C pseudocode (Ghidra / angr fallback)
    SinkRule("sink.c.unchecked-buffer-copy", "high", "medium",
             "Unchecked C buffer copy/format call (strcpy/sprintf/gets) (CWE-787)",
             r"\b(?:strcpy|strcat|wcscpy|wcscat|gets|_gets_s|sprintf|vsprintf|swprintf)\s*\(",
             r"\.(c|h|pseudo\.c)$", "CWE-787"),
    SinkRule("sink.c.unbounded-scanf", "medium", "medium",
             "Unbounded %s format specifier in scanf/fscanf/sscanf (CWE-120)",
             r"\b(?:s?scanf|fscanf)\s*\([^;\n]*%s",
             r"\.(c|h|pseudo\.c)$", "CWE-120"),
    SinkRule("sink.c.format-string-nonliteral", "high", "medium",
             "Format-string call with non-literal format argument (CWE-134)",
             r"\b(?:printf|dprintf|syslog)\s*\(\s*(?!\")"
             r"(?:\([^)]*\)\s*)?[A-Za-z_]\w*(?:\[[^\]]*\]|->\w+|\.\w+)*\s*[,)]"
             r"|\bfprintf\s*\([^,;\n]+,\s*(?!\")[A-Za-z_]\w*",
             r"\.(c|h|pseudo\.c)$", "CWE-134"),
    SinkRule("sink.c.hardcoded-key-literal", "medium", "low",
             "Possible hardcoded cryptographic key/IV literal in C output (CWE-798)",
             r"(?i)\b\w*(?:key|secret|aes_key|hmac|iv|token)\w*\b\s*"
             r"(?:\[[^\]]*\])?\s*=\s*(?:\{\s*0x[0-9a-f]{2}|\"[A-Za-z0-9+/=_-]{12,}\")",
             r"\.(c|h|pseudo\.c)$", "CWE-798"),
    SinkRule("sink.c.weak-crypto-call", "medium", "medium",
             "Weak/legacy crypto primitive in native C output (CWE-327)",
             r"\b(?:MD5_Init|MD5_Update|MD5_Final|DES_set_key|DES_ecb_encrypt|"
             r"RC4|RC4_set_key|EVP_md5|EVP_des_ecb|CryptEncrypt)\s*\(",
             r"\.(c|h|pseudo\.c)$", "CWE-327"),
    # Any file
    SinkRule("sink.generic.hardcoded-password", "low", "low",
             "Possible hardcoded password in source (CWE-798)",
             r"(?i)(password|passwd|pwd)\s*[:=]\s*[\"'][^\"'\s]{8,}[\"']",
             r"\.(py|jsx?|tsx?|go|java|php|rb|cs|env|ya?ml|json|toml|ini|cfg)$", "CWE-798"),
]

_MAX_SINK_MATCHES_PER_RULE_PER_FILE = 10


def scan_sinks(files: list[SourceFile]) -> list[dict]:
    findings: list[dict] = []
    compiled = [(r, re.compile(r.pattern), re.compile(r.files)) for r in SINK_RULES]
    for f in files:
        for rule, pattern, file_re in compiled:
            if not file_re.search(f.relpath):
                continue
            count = 0
            for match in pattern.finditer(f.text):
                line_no = f.text.count("\n", 0, match.start()) + 1
                line_start = f.text.rfind("\n", 0, match.start()) + 1
                line_end = f.text.find("\n", match.end())
                excerpt = f.text[line_start: line_end if line_end != -1 else len(f.text)]
                findings.append({
                    "kind": "sink",
                    "rule": rule.id,
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                    "description": rule.description,
                    "cwe": rule.cwe,
                    "file": f.relpath,
                    "line": line_no,
                    "excerpt": excerpt.strip()[:240],
                })
                count += 1
                if count >= _MAX_SINK_MATCHES_PER_RULE_PER_FILE:
                    break
    return findings


# ---------------------------------------------------------------- report

from challenger.shared.reports import (
    SEV_ORDER as _SEV_ORDER,
    format_severity_counts as _format_sev_counts,
    severity_summary_bullet as _sev_bullet,
    tally_findings as _tally_findings,
    write_weapon_reports as _write_weapon_reports,
)


def build_report(
    *,
    target: str,
    ref: str | None,
    files_seen: int,
    files_scanned: int,
    duration_s: float,
    secret_findings: list[dict],
    dep_inventory: list[dict],
    dep_findings: list[dict],
    sink_findings: list[dict],
) -> dict:
    findings = secret_findings + dep_findings + sink_findings
    by_sev, by_kind = _tally_findings(
        findings,
        sort_key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f.get("file", ""), f.get("line", 0)),
    )
    return {
        "tool": TOOL,
        "target": target,
        "ref": ref,
        "stats": {
            "files_seen": files_seen,
            "files_scanned": files_scanned,
            "dependencies": len(dep_inventory),
            "duration_seconds": round(duration_s, 2),
            "sink_rules": len(SINK_RULES),
        },
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "dependency_inventory": dep_inventory,
        "findings": findings,
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"# Repo Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}` · ref: `{report.get('ref') or 'default'}`",
        f"- files scanned: {report['stats']['files_scanned']} "
        f"(of {report['stats']['files_seen']} seen) · "
        f"dependencies: {report['stats']['dependencies']} · "
        f"duration: {report['stats']['duration_seconds']}s",
        _sev_bullet(report["counts_by_severity"]),
        "",
        "> Static findings are candidates for review, not confirmed exploits.",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | kind | rule | location | detail |",
                  "|---|---|---|---|---|"]
        for f in report["findings"]:
            loc = f["file"] + (f":{f['line']}" if f.get("line") else "")
            detail = f["description"]
            if f["kind"] == "dependency":
                detail = (f"{f.get('package')}=={f.get('version')} — {f.get('vuln_id')} "
                          f"{', '.join(f.get('aliases', []))} "
                          f"(fixed: {', '.join(f.get('fixed_versions', [])) or '?'})")
            lines.append(f"| {f['severity']} | {f['kind']} | {f['rule']} | {loc} | {detail} |")
    else:
        lines.append("No findings.")
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: Path) -> dict[str, str]:
    sev_txt = _format_sev_counts(report["counts_by_severity"], sep=":", sort=False) or "clean"
    return _write_weapon_reports(
        report,
        out_dir,
        render_markdown=render_markdown,
        txt_summary=(
            f"repo scan {report['report_id']} — {report['target']}\n"
            f"files {report['stats']['files_scanned']} · deps {report['stats']['dependencies']} · "
            f"findings {len(report['findings'])} ({sev_txt})\n"
        ),
    )


# ---------------------------------------------------------------- orchestrate

def run_repo_scan(
    target: str,
    *,
    ref: str | None = None,
    intel: bool = True,
    max_file_bytes: int = 512 * 1024,
    osv_post: Callable[..., Any] | None = None,
    osv_get: Callable[..., Any] | None = None,
    http_get: Callable[..., Any] | None = None,
) -> dict:
    """Scan a GitHub URL or local directory. Returns the report dict."""
    t0 = time.time()
    tmp: Path | None = None
    source = target
    fetched_ref = ref
    try:
        candidate = Path(target)
        if candidate.is_dir():
            root = candidate
        else:
            owner, repo, url_ref = parse_github_url(target)
            tmp = Path(tempfile.mkdtemp(prefix="challenger-repo-"))
            kwargs = {"get": http_get} if http_get is not None else {}
            fetched_ref = fetch_github_zip(owner, repo, ref or url_ref, tmp, **kwargs)
            # zipball extracts to a single <owner>-<repo>-<sha>/ directory
            children = [p for p in tmp.iterdir() if p.is_dir()]
            root = children[0] if len(children) == 1 else tmp
            source = f"https://github.com/{owner}/{repo}"

        files, seen = iter_source_files(root, max_file_bytes)
        secret_findings = scan_secrets(files, load_builtin_secret_rules())
        dep_inventory, dep_findings = scan_dependencies(files, intel=intel, osv_post=osv_post, osv_get=osv_get)
        sink_findings = scan_sinks(files)

        import uuid
        report = build_report(
            target=source, ref=fetched_ref,
            files_seen=seen, files_scanned=len(files),
            duration_s=time.time() - t0,
            secret_findings=secret_findings,
            dep_inventory=dep_inventory,
            dep_findings=dep_findings,
            sink_findings=sink_findings,
        )
        report["report_id"] = f"repo-scan-{uuid.uuid4().hex[:12]}"
        return report
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
