"""Runtime evidence scanning: instrument a live process/app -> report.

Seventh weapon. The static weapons answer "what could this artifact do";
runtime-scan answers "what did it actually DO" — network connections, URLs,
and cryptographic operations are observed as they happen via dynamic
instrumentation (the frida pip library drives the agent; the agent scripts
below are first-party — no third-party tooling is wrapped or named in
reports). Anything the lenses flag was OBSERVED at runtime, so findings carry
confirmed-style confidence, honestly labeled as runtime observations.

Targets (pick one):
  --spawn "cmd args"   spawn a local process suspended, instrument, resume
  --pid N              attach to a running local process
  --package com.x      instrument an Android app (needs --device usb / host:port)

Lenses (pure functions over the captured event stream):
  1. network — connections/URLs observed; cleartext HTTP is a HIGH finding
  2. crypto  — weak algorithms/modes observed in use (DES/RC4/MD5/ECB, ...)
"""

from __future__ import annotations

import hashlib
import json
import shlex
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

TOOL = "challenger-runtime-scan"


class RuntimeScanError(Exception):
    """User-facing failure: no target, attach failure, device unreachable."""


def _require_frida():
    try:
        import frida  # noqa: F401
    except ImportError as exc:
        raise RuntimeScanError(
            "Runtime instrumentation requires the optional 'runtime' extra: "
            "uv sync --extra runtime  (or: pip install frida)"
        ) from exc


# ---------------------------------------------------------------- agents (ours)

# Native (Windows/Linux/macOS local process): sockets, HTTP stacks, crypto APIs.
NATIVE_AGENT_JS = r"""
'use strict';
function findExport(modName, fnName) {
  try {
    var m = Process.findModuleByName(modName);
    if (m) { var p = m.findExportByName(fnName); if (p) return p; }
  } catch (e) {}
  try { return Module.findGlobalExportByName(fnName); } catch (e) { return null; }
}
function reportNetConnect(sa) {
  try {
    var family = sa.readU16();
    if (family === 2) {  // AF_INET
      var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
      var ip = [4, 5, 6, 7].map(function (i) { return sa.add(i).readU8(); }).join('.');
      send({ t: 'net.connect', ip: ip, port: port });
    }
  } catch (e) {}
}
['ws2_32.dll', 'ws2_32'].forEach(function (mod) {
  var p = findExport(mod, 'connect');
  if (p) Interceptor.attach(p, { onEnter: function (args) { reportNetConnect(args[1]); } });
});
var whc = findExport('winhttp.dll', 'WinHttpConnect');
if (whc) {
  Interceptor.attach(whc, { onEnter: function (args) {
    try {
      var host = args[1].readUtf16String();
      var port = args[2].toInt32();
      if (host) send({ t: 'net.host', host: host, port: port, api: 'WinHttp' });
    } catch (e) {}
  }});
}
['InternetOpenUrlA', 'InternetOpenUrlW'].forEach(function (name) {
  var p = findExport('wininet.dll', name);
  if (p) Interceptor.attach(p, { onEnter: function (args) {
    try {
      var url = name.endsWith('W') ? args[1].readUtf16String() : args[1].readCString();
      if (url) send({ t: 'net.url', url: url, api: 'WinINet' });
    } catch (e) {}
  }});
});
var HTTP_VERBS = ['GET ', 'POST ', 'PUT ', 'DELETE ', 'HEAD ', 'OPTIONS ', 'PATCH '];
var wsend = findExport('ws2_32.dll', 'send');
if (wsend) {
  Interceptor.attach(wsend, { onEnter: function (args) {
    try {
      var len = args[2].toInt32();
      if (len <= 8 || len > 65536) return;
      var buf = args[1].readUtf8String(Math.min(len, 4096));
      if (!buf) return;
      for (var i = 0; i < HTTP_VERBS.length; i++) {
        if (buf.indexOf(HTTP_VERBS[i]) === 0) {
          var line = buf.split('\r\n')[0];
          var m = buf.match(/\r\nHost:\s*([^\r\n]+)/i);
          var host = m ? m[1] : '?';
          var parts = line.split(' ');
          if (parts.length >= 2) {
            send({ t: 'net.url', url: 'http://' + host + parts[1], api: 'ws2_32.send' });
          }
          break;
        }
      }
    } catch (e) {}
  }});
}
var ALG = { 32771: 'MD5', 32772: 'SHA1', 26126: 'DES', 26115: '3DES',
            26625: 'RC4', 26114: 'RC2' };
var cch = findExport('advapi32.dll', 'CryptCreateHash');
if (cch) {
  Interceptor.attach(cch, { onEnter: function (args) {
    var id = args[1].toInt32();
    if (ALG[id]) send({ t: 'crypto.alg', alg: ALG[id], api: 'CryptCreateHash' });
  }});
}
var boap = findExport('bcrypt.dll', 'BCryptOpenAlgorithmProvider');
if (boap) {
  Interceptor.attach(boap, { onEnter: function (args) {
    try {
      var alg = args[1].readUtf16String();
      if (alg) send({ t: 'crypto.alg', alg: alg, api: 'BCrypt' });
    } catch (e) {}
  }});
}
"""

# Android app (via frida-server on a device/emulator): JVM-level network + crypto.
ANDROID_AGENT_JS = r"""
'use strict';
Java.perform(function () {
  try {
    var Cipher = Java.use('javax.crypto.Cipher');
    Cipher.getInstance.overload('java.lang.String').implementation = function (t) {
      send({ t: 'crypto.alg', alg: String(t), api: 'javax.crypto.Cipher' });
      return this.getInstance(t);
    };
  } catch (e) {}
  try {
    var URL = Java.use('java.net.URL');
    URL.openConnection.overload().implementation = function () {
      send({ t: 'net.url', url: this.toString(), api: 'HttpURLConnection' });
      return this.openConnection();
    };
  } catch (e) {}
  try {
    var Request = Java.use('okhttp3.Request');
    Request.url.implementation = function () {
      send({ t: 'net.url', url: String(this.url()), api: 'okhttp3' });
      return this.url();
    };
  } catch (e) {}
});
"""

# ---------------------------------------------------------------- events

@dataclass
class Event:
    kind: str                # net.connect | net.host | net.url | crypto.alg
    data: dict
    ts: float = field(default_factory=time.time)


# ---------------------------------------------------------------- pure lenses

_URL_SCHEME_RE = None  # lazy-free simple checks below

_WEAK_CRYPTO: dict[str, tuple[str, str]] = {
    # normalized alg name -> (severity, why)
    "DES": ("high", "DES cipher observed in use — 56-bit key, broken (CWE-327)"),
    "3DES": ("medium", "Triple-DES observed in use — deprecated, 64-bit block "
             "Sweet32 exposure (CWE-327)"),
    "DESEDE": ("medium", "Triple-DES observed in use — deprecated (CWE-327)"),
    "RC4": ("high", "RC4 stream cipher observed in use — biased keystream, "
            "broken (CWE-327)"),
    "RC2": ("medium", "RC2 observed in use — legacy weak cipher (CWE-327)"),
    "MD2": ("medium", "MD2 hash observed in use (CWE-327)"),
    "MD4": ("medium", "MD4 hash observed in use — collision-broken (CWE-327)"),
    "MD5": ("medium", "MD5 hash observed in use — collision-broken (CWE-327)"),
    "SHA1": ("low", "SHA-1 observed in use — collision attacks exist; "
             "deprecated for signatures (CWE-327)"),
}


def _norm_alg(alg: str) -> str:
    a = alg.upper().replace("-", "").replace("_", "")
    if "DESEDE" in a:
        return "DESEDE"
    if a.startswith("DES"):
        return "DES"
    for k in ("RC4", "RC2", "MD2", "MD4", "MD5", "SHA1"):
        if a.startswith(k):
            return k
    return a


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def _url_host(url: str) -> str:
    from urllib.parse import urlsplit
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def lens_network(events: list[Event]) -> tuple[list[dict], list[str]]:
    """Observed network activity -> findings + endpoint inventory."""
    findings: list[dict] = []
    endpoints: set[str] = set()
    seen_http_hosts: set[str] = set()
    for ev in events:
        if ev.kind == "net.url":
            url = str(ev.data.get("url", ""))[:200]
            if not url:
                continue
            endpoints.add(url)
            host = _url_host(url)
            if (url.lower().startswith("http://")
                    and host not in _LOOPBACK_HOSTS  # loopback never crosses a wire
                    and host not in seen_http_hosts):
                seen_http_hosts.add(host)
                findings.append({
                    "kind": "runtime_network",
                    "rule": "runtime.net.cleartext-http-observed",
                    "severity": "high", "confidence": "high",
                    "description": "Cleartext HTTP traffic OBSERVED at runtime — "
                                   "credentials/content interceptable on the wire (CWE-319)",
                    "file": "runtime", "line": 0,
                    "excerpt": f"{url} (via {ev.data.get('api', '?')})",
                })
        elif ev.kind == "net.connect":
            ip, port = ev.data.get("ip"), ev.data.get("port")
            if ip:
                endpoints.add(f"{ip}:{port}")
        elif ev.kind == "net.host":
            host, port = ev.data.get("host"), ev.data.get("port")
            if host:
                endpoints.add(f"{host}:{port}")
    return findings, sorted(endpoints)


def lens_crypto(events: list[Event]) -> list[dict]:
    findings: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for ev in events:
        if ev.kind != "crypto.alg":
            continue
        raw = str(ev.data.get("alg", ""))
        api = str(ev.data.get("api", "?"))
        norm = _norm_alg(raw)
        hit = _WEAK_CRYPTO.get(norm)
        if "/ECB/" in raw.upper():
            key = ("ECB", api)
            if key not in seen:
                seen.add(key)
                findings.append({
                    "kind": "runtime_crypto", "rule": "runtime.crypto.ecb-mode-observed",
                    "severity": "medium", "confidence": "high",
                    "description": f"ECB mode OBSERVED in use ({raw}) — identical blocks "
                                   "encrypt to identical ciphertext (CWE-327)",
                    "file": "runtime", "line": 0, "excerpt": f"{raw} (via {api})",
                })
        if hit and (norm, api) not in seen:
            seen.add((norm, api))
            sev, why = hit
            findings.append({
                "kind": "runtime_crypto", "rule": "runtime.crypto.weak-alg-observed",
                "severity": sev, "confidence": "high",
                "description": why, "file": "runtime", "line": 0,
                "excerpt": f"{raw} (via {api})",
            })
    return findings


# ---------------------------------------------------------------- session

def collect_events_native(
    *,
    spawn_cmd: str | None = None,
    pid: int | None = None,
    duration_s: float = 20.0,
) -> tuple[list[Event], dict]:
    """Instrument a local process with the native agent; collect events."""
    _require_frida()
    import frida

    spawned_pid: int | None = None
    session = None
    try:
        device = frida.get_local_device()
        if spawn_cmd:
            try:
                spawned_pid = device.spawn(shlex.split(spawn_cmd))
            except Exception as exc:
                raise RuntimeScanError(f"failed to spawn {spawn_cmd!r}: {exc}") from exc
            target_pid = spawned_pid
        elif pid is not None:
            target_pid = pid
        else:
            raise RuntimeScanError("no target: pass spawn_cmd or pid")

        try:
            session = device.attach(target_pid)
        except Exception as exc:
            raise RuntimeScanError(f"failed to attach to pid {target_pid}: {exc}") from exc

        events: list[Event] = []

        def on_message(message, _data):
            if message.get("type") == "send":
                p = message.get("payload") or {}
                if isinstance(p, dict) and p.get("t"):
                    events.append(Event(kind=str(p["t"]), data=p))

        try:
            script = session.create_script(NATIVE_AGENT_JS)
            script.on("message", on_message)
            script.load()
        except Exception as exc:
            raise RuntimeScanError(f"failed to inject agent: {exc}") from exc

        if spawned_pid is not None:
            try:
                device.resume(spawned_pid)
            except Exception:
                pass
        deadline = time.time() + max(1.0, duration_s)
        while time.time() < deadline:
            time.sleep(0.1)
        meta = {"pid": target_pid, "spawned": spawned_pid is not None,
                "duration_seconds": round(duration_s, 1)}
        return events, meta
    finally:
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass
        # frida keeps background GIO threads alive after detach — without an
        # explicit shutdown the interpreter lingers and the CLI never exits
        try:
            frida.shutdown()
        except Exception:
            pass


def collect_events_android(*, package: str, device_spec: str,
                           duration_s: float) -> tuple[list[Event], dict]:
    """Instrument an Android app through a frida server (usb or host:port)."""
    _require_frida()
    import frida

    try:
        if device_spec == "usb":
            device = frida.get_usb_device(timeout=10)
        else:
            device = frida.get_device_manager().add_remote_device(device_spec)
    except Exception as exc:
        raise RuntimeScanError(
            f"cannot reach device {device_spec!r}: {exc} "
            "(is frida-server running on the device/emulator?)") from exc

    events: list[Event] = []

    def on_message(message, _data):
        if message.get("type") == "send":
            p = message.get("payload") or {}
            if isinstance(p, dict) and p.get("t"):
                events.append(Event(kind=str(p["t"]), data=p))

    session = None
    try:
        pid = device.spawn([package])
        session = device.attach(pid)
        script = session.create_script(ANDROID_AGENT_JS)
        script.on("message", on_message)
        script.load()
        device.resume(pid)
    except Exception as exc:
        raise RuntimeScanError(f"failed to instrument {package!r}: {exc}") from exc
    try:
        deadline = time.time() + max(1.0, duration_s)
        while time.time() < deadline:
            time.sleep(0.1)
    finally:
        try:
            session.detach()
        except Exception:
            pass
        try:
            frida.shutdown()
        except Exception:
            pass
    return events, {"package": package, "device": device_spec,
                    "duration_seconds": round(duration_s, 1)}


# ---------------------------------------------------------------- report

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}


def build_report(*, target: str, session: dict, events: list[Event],
                 duration_s: float) -> dict:
    net_findings, endpoints = lens_network(events)
    crypto_findings = lens_crypto(events)
    findings = net_findings + crypto_findings
    findings.sort(key=lambda f: (_SEV_ORDER.get(f["severity"], 9), f.get("rule", "")))
    by_sev: dict[str, int] = {}
    by_kind: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
        by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
    return {
        "tool": TOOL,
        "target": target,
        "session": session,
        "stats": {
            "events": len(events),
            "duration_seconds": round(duration_s, 2),
        },
        "counts_by_severity": by_sev,
        "counts_by_kind": by_kind,
        "endpoints": endpoints,
        "findings": findings,
        # event log is kept raw-but-bounded for evidence; agents never send
        # payloads, only metadata (hosts, algs) — nothing sensitive to mask
        "event_log": [{"kind": e.kind, **{k: v for k, v in e.data.items() if k != "t"}}
                      for e in events[:500]],
    }


def render_markdown(report: dict) -> str:
    lines = [
        f"# Runtime Scan — {report['target']}",
        "",
        f"- tool: `{report['tool']}`",
        f"- session: {json.dumps(report['session'])}",
        f"- events captured: {report['stats']['events']} · "
        f"duration: {report['stats']['duration_seconds']}s",
        f"- findings by severity: "
        + ", ".join(f"{k}={v}" for k, v in sorted(report["counts_by_severity"].items(),
                                                 key=lambda kv: _SEV_ORDER.get(kv[0], 9)))
        if report["counts_by_severity"] else "- findings: none",
        "",
        "> Runtime findings were OBSERVED during execution — they happened.",
        "",
    ]
    if report["findings"]:
        lines += ["| severity | rule | detail |", "|---|---|---|"]
        for f in report["findings"]:
            detail = f"{f['description']} — `{f['excerpt']}`" if f.get("excerpt") else f["description"]
            lines.append(f"| {f['severity']} | {f['rule']} | {detail} |")
    else:
        lines.append("No findings.")
    if report.get("endpoints"):
        lines += ["", f"## Observed endpoints ({len(report['endpoints'])})", ""]
        lines += [f"- `{e}`" for e in report["endpoints"][:100]]
    lines.append("")
    return "\n".join(lines)


def write_reports(report: dict, out_dir: Path) -> dict[str, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report["report_id"]
    paths = {}
    (p := base.with_suffix(".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
    paths["json"] = str(p)
    (p := base.with_suffix(".md")).write_text(render_markdown(report), encoding="utf-8")
    paths["markdown"] = str(p)
    (p := base.with_suffix(".txt")).write_text(
        f"runtime scan {report['report_id']} — {report['target']}\n"
        f"events {report['stats']['events']} · findings {len(report['findings'])} "
        f"({', '.join(f'{k}:{v}' for k, v in report['counts_by_severity'].items()) or 'clean'})\n",
        encoding="utf-8")
    paths["txt"] = str(p)
    return paths


# ---------------------------------------------------------------- orchestrate

def run_runtime_scan(*, spawn_cmd: str | None = None, pid: int | None = None,
                     package: str | None = None, device: str = "local",
                     duration_s: float = 20.0) -> dict:
    """Instrument one target and build the report."""
    t0 = time.time()
    chosen = [x is not None for x in (spawn_cmd, pid, package)].count(True)
    if chosen != 1:
        raise RuntimeScanError("pick exactly one target: --spawn, --pid, or --package")

    if package is not None:
        if device == "local":
            raise RuntimeScanError("--package needs --device usb or --device host:port")
        events, meta = collect_events_android(package=package, device_spec=device,
                                              duration_s=duration_s)
        target = f"{package}@{device}"
    else:
        events, meta = collect_events_native(spawn_cmd=spawn_cmd, pid=pid,
                                             duration_s=duration_s)
        target = spawn_cmd if spawn_cmd else f"pid:{pid}"

    report = build_report(target=target, session=meta, events=events,
                          duration_s=time.time() - t0)
    report["report_id"] = f"runtime-scan-{uuid.uuid4().hex[:12]}"
    return report
