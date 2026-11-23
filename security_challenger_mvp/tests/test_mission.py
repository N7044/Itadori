"""Tests for challenger.mission — the correlation layer above the ten blades.

Blade runners are faked/monkeypatched: fusion, routing, probing, reporting,
and the CLI are pure orchestration, so they are tested directly without
invoking real blades.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from challenger import mission as M
from challenger.cli import app
from challenger.exitcodes import EXIT_INVALID_CONFIG


runner = CliRunner()


def _finding(kind="secret", rule="aws-key", severity="high", confidence="high",
             description="desc", file="app.py", line=3, excerpt="[REDACTED]",
             sha256="a" * 64, status="candidate"):
    return {
        "kind": kind, "rule": rule, "severity": severity,
        "confidence": confidence, "description": description,
        "file": file, "line": line, "excerpt": excerpt,
        "sha256": sha256, "status": status,
    }


def _report(findings=(), endpoints=()):
    return {
        "tool": "fake-blade", "target": "t", "report_id": "fake-1",
        "stats": {}, "findings": list(findings), "endpoints": list(endpoints),
    }


# ------------------------------------------------------------------ routing

class TestDetectTargetClass:
    def test_url(self):
        assert M.detect_target_class("https://example.com/path") == "url"

    def test_http_url(self):
        assert M.detect_target_class("http://example.com") == "url"

    def test_github(self):
        assert M.detect_target_class("https://github.com/owner/repo") == "github"

    def test_directory(self, tmp_path):
        assert M.detect_target_class(str(tmp_path)) == "directory"

    def test_apk(self, tmp_path):
        p = tmp_path / "app.apk"
        p.write_bytes(b"PK\x03\x04")
        assert M.detect_target_class(str(p)) == "apk"

    def test_ipa(self, tmp_path):
        p = tmp_path / "app.ipa"
        p.write_bytes(b"PK\x03\x04")
        assert M.detect_target_class(str(p)) == "ipa"

    def test_binary_by_extension(self, tmp_path):
        p = tmp_path / "tool.exe"
        p.write_bytes(b"MZ" + b"\x00" * 64)
        assert M.detect_target_class(str(p)) == "binary"

    def test_binary_by_magic(self, tmp_path):
        p = tmp_path / "firmware"
        p.write_bytes(b"\x7fELF" + b"\x00" * 64)
        assert M.detect_target_class(str(p)) == "binary"

    def test_unknown_raises(self, tmp_path):
        with pytest.raises(M.MissionError):
            M.detect_target_class(str(tmp_path / "missing.txt"))

    def test_extensionless_text_file_raises(self, tmp_path):
        p = tmp_path / "notes"
        p.write_text("just text", encoding="utf-8")
        with pytest.raises(M.MissionError):
            M.detect_target_class(str(p))


class TestPlanBlades:
    def test_url_requires_web_flag(self):
        with pytest.raises(M.MissionError):
            M.plan_blades("url", "https://example.com", web=False)
        assert M.plan_blades("url", "https://example.com", web=True) == ["web-scan"]

    def test_github_repo_only(self):
        assert M.plan_blades("github", "https://github.com/o/r") == ["repo-scan"]

    def test_directory_without_git(self, tmp_path):
        assert M.plan_blades("directory", str(tmp_path)) == ["repo-scan"]

    def test_directory_with_git(self, tmp_path):
        (tmp_path / ".git").mkdir()
        assert M.plan_blades("directory", str(tmp_path)) == ["repo-scan", "git-scan"]

    def test_apk_ipa(self):
        assert M.plan_blades("apk", "x.apk") == ["apk-scan"]
        assert M.plan_blades("ipa", "x.ipa") == ["ipa-scan"]

    def test_binary_default_and_emu(self):
        assert M.plan_blades("binary", "a.exe") == ["desktop-scan", "deep-scan", "rev-scan"]
        assert M.plan_blades("binary", "a.exe", emu=True) == [
            "desktop-scan", "deep-scan", "rev-scan", "emu-scan"]


# ------------------------------------------------------------------ fusion

class TestFuse:
    def test_cross_blade_secret_corroboration(self):
        shared = _finding(sha256="b" * 64)
        fused = M.fuse({
            "repo-scan": _report(findings=[shared]),
            "git-scan": _report(findings=[dict(shared)]),
        })
        assert len(fused["findings"]) == 1
        f = fused["findings"][0]
        assert sorted(f["corroborated_by"]) == ["git-scan", "repo-scan"]
        assert len(fused["corroborated_secrets"]) == 1
        s = fused["corroborated_secrets"][0]
        assert s["exposure"] == "live_and_historical"
        assert sorted(s["blades"]) == ["git-scan", "repo-scan"]

    def test_history_only_secret(self):
        fused = M.fuse({"git-scan": _report(findings=[_finding()])})
        s = fused["corroborated_secrets"][0]
        assert s["exposure"] == "history_only"
        assert "rotated" in s["note"]

    def test_live_secret(self):
        fused = M.fuse({"rev-scan": _report(findings=[_finding()])})
        assert fused["corroborated_secrets"][0]["exposure"] == "live"

    def test_worst_severity_wins_on_merge(self):
        low = _finding(severity="low")
        high = _finding(severity="high")
        fused = M.fuse({
            "apk-scan": _report(findings=[low]),
            "ipa-scan": _report(findings=[high]),
        })
        assert len(fused["findings"]) == 1
        assert fused["findings"][0]["severity"] == "high"

    def test_distinct_secrets_not_merged(self):
        fused = M.fuse({"repo-scan": _report(findings=[
            _finding(sha256="a" * 64), _finding(sha256="c" * 64)])})
        assert len(fused["findings"]) == 2

    def test_non_secret_dedupe(self):
        sink = _finding(kind="sink", rule="sink.eval", sha256=None,
                        severity="medium")
        fused = M.fuse({
            "repo-scan": _report(findings=[sink]),
            "desktop-scan": _report(findings=[dict(sink)]),
        })
        assert len(fused["findings"]) == 1
        assert sorted(fused["findings"][0]["corroborated_by"]) == [
            "desktop-scan", "repo-scan"]
        # secrets view only covers kind == secret
        assert fused["corroborated_secrets"] == []

    def test_locations_accumulate(self):
        a = _finding(file="a.py")
        b = _finding(file="b.py")
        fused = M.fuse({
            "repo-scan": _report(findings=[a]),
            "git-scan": _report(findings=[b]),
        })
        assert len(fused["findings"]) == 1
        assert sorted(fused["findings"][0]["locations"]) == ["a.py:3", "b.py:3"]

    def test_endpoint_inventory_merges_and_orders(self):
        fused = M.fuse({
            "apk-scan": _report(endpoints=["https://api.example.com/v1/", "https://a.example.com"]),
            "rev-scan": _report(endpoints=["https://api.example.com/v1"]),
            "emu-scan": _report(endpoints=["ftp://files.example.com"]),
        })
        inv = fused["endpoint_inventory"]
        assert len(inv) == 3
        # most-corroborated first; trailing slash normalized away
        assert inv[0]["url"] == "https://api.example.com/v1"
        assert sorted(inv[0]["blades"]) == ["apk-scan", "rev-scan"]

    def test_severity_sort_order(self):
        fused = M.fuse({"repo-scan": _report(findings=[
            _finding(severity="low", sha256="d" * 64),
            _finding(severity="critical", sha256="e" * 64),
            _finding(severity="medium", sha256="f" * 64),
        ])})
        sevs = [f["severity"] for f in fused["findings"]]
        assert sevs == ["critical", "medium", "low"]


# ------------------------------------------------------------------ probing

class _FakeResp:
    def __init__(self, status_code=200):
        self.status_code = status_code


class TestProbeEndpoints:
    def test_reachable(self):
        inv = [{"url": "https://api.example.com", "blades": ["rev-scan"]}]
        M.probe_endpoints(inv, http_get=lambda url: _FakeResp(200))
        assert inv[0]["probe"]["reachable"] is True
        assert inv[0]["probe"]["status_code"] == 200

    def test_unreachable_records_error_type(self):
        def boom(url):
            raise ConnectionError("refused")
        inv = [{"url": "https://down.example.com", "blades": ["rev-scan"]}]
        M.probe_endpoints(inv, http_get=boom)
        probe = inv[0]["probe"]
        assert probe["attempted"] is True
        assert probe["reachable"] is False
        assert probe["error"] == "ConnectionError"

    def test_non_http_scheme_skipped(self):
        calls = []
        inv = [{"url": "ftp://files.example.com", "blades": ["emu-scan"]}]
        M.probe_endpoints(inv, http_get=lambda url: calls.append(url))
        assert inv[0]["probe"]["attempted"] is False
        assert calls == []

    def test_max_endpoints_cap(self):
        calls = []
        inv = [{"url": f"https://e{i}.example.com", "blades": ["rev-scan"]}
               for i in range(5)]
        M.probe_endpoints(inv, max_endpoints=2,
                          http_get=lambda url: calls.append(url) or _FakeResp())
        assert len(calls) == 2
        assert "probe" not in inv[2]


# ------------------------------------------------------------------ orchestration

class TestRunMission:
    def test_directory_mission_fuses(self, tmp_path, monkeypatch):
        (tmp_path / ".git").mkdir()
        monkeypatch.setitem(M._BLADE_RUNNERS, "repo-scan",
                            lambda t, **kw: _report(findings=[_finding()]))
        monkeypatch.setitem(M._BLADE_RUNNERS, "git-scan",
                            lambda t, **kw: _report(findings=[_finding()]))
        report = M.run_mission(str(tmp_path))
        assert report["target_class"] == "directory"
        assert [b["name"] for b in report["blades"]] == ["repo-scan", "git-scan"]
        assert all(b["status"] == "ok" for b in report["blades"])
        assert len(report["findings"]) == 1
        s = report["corroborated_secrets"][0]
        assert s["exposure"] == "live_and_historical"

    def test_blade_failure_is_contained(self, tmp_path, monkeypatch):
        def boom(t, **kw):
            raise RuntimeError("blade exploded")
        monkeypatch.setitem(M._BLADE_RUNNERS, "repo-scan", boom)
        report = M.run_mission(str(tmp_path))
        blade = report["blades"][0]
        assert blade["status"] == "error"
        assert "blade exploded" in blade["error"]
        assert any("repo-scan failed" in n for n in report["notes"])
        assert report["stats"]["blades_failed"] == 1

    def test_github_target_notes_history_gap(self, monkeypatch):
        monkeypatch.setitem(M._BLADE_RUNNERS, "repo-scan",
                            lambda t, **kw: _report())
        report = M.run_mission("https://github.com/owner/repo")
        assert report["target_class"] == "github"
        assert any("local clone" in n for n in report["notes"])

    def test_probe_flag_flows_through(self, tmp_path, monkeypatch):
        calls = []
        monkeypatch.setitem(M._BLADE_RUNNERS, "repo-scan",
                            lambda t, **kw: _report(
                                endpoints=["https://api.example.com"]))
        report = M.run_mission(str(tmp_path), probe=True,
                               http_get=lambda u: calls.append(u) or _FakeResp())
        assert calls == ["https://api.example.com"]
        assert report["endpoint_inventory"][0]["probe"]["reachable"] is True

    def test_probe_without_endpoints_notes(self, tmp_path, monkeypatch):
        monkeypatch.setitem(M._BLADE_RUNNERS, "repo-scan",
                            lambda t, **kw: _report())
        report = M.run_mission(str(tmp_path), probe=True)
        assert any("no http(s) endpoints" in n for n in report["notes"])

    def test_report_id_and_embedded_blade_reports(self, tmp_path, monkeypatch):
        monkeypatch.setitem(M._BLADE_RUNNERS, "repo-scan",
                            lambda t, **kw: _report(findings=[_finding()]))
        report = M.run_mission(str(tmp_path))
        assert report["report_id"].startswith("mission-")
        assert "repo-scan" in report["blade_reports"]
        # blade entries in the summary do NOT embed their full report
        assert "report" not in report["blades"][0]


# ------------------------------------------------------------------ reporting

class TestReporting:
    def _mission_report(self):
        fused = M.fuse({
            "rev-scan": _report(findings=[_finding()],
                                endpoints=["https://api.example.com"]),
        })
        return M.build_report(
            target="/bin/x", target_class="binary",
            blade_results=[{"name": "rev-scan", "status": "ok",
                            "duration_seconds": 1.0, "findings": 1,
                            "report": _report()}],
            fused=fused, duration_s=1.0, notes=["n1"],
        )

    def test_counts(self):
        report = self._mission_report()
        assert report["counts_by_severity"] == {"high": 1}
        assert report["counts_by_kind"] == {"secret": 1}
        assert report["stats"]["blades_ok"] == 1

    def test_markdown_sections(self):
        md = M.render_markdown(self._mission_report())
        assert "# Mission — /bin/x" in md
        assert "Corroborated secrets" in md
        assert "Endpoint inventory" in md
        assert "Fused findings" in md
        assert "candidates" in md  # honesty label

    def test_write_reports(self, tmp_path):
        report = self._mission_report()
        paths = M.write_reports(report, tmp_path)
        for key in ("json", "markdown", "txt"):
            assert Path(paths[key]).is_file()
        loaded = json.loads(Path(paths["json"]).read_text(encoding="utf-8"))
        assert loaded["report_id"] == report["report_id"]
        txt = Path(paths["txt"]).read_text(encoding="utf-8")
        assert "mission" in txt and "high:1" in txt

    def test_worst_severity_rank(self):
        assert M.worst_severity_rank(self._mission_report()) == 3
        empty = self._mission_report()
        empty["findings"] = []
        assert M.worst_severity_rank(empty) == 0


# ------------------------------------------------------------------ CLI

class TestMissionCli:
    def test_exit_1_on_high(self, tmp_path, monkeypatch):
        monkeypatch.setattr(M, "run_mission", lambda *a, **kw: M.build_report(
            target="t", target_class="directory",
            blade_results=[{"name": "repo-scan", "status": "ok",
                            "duration_seconds": 0.1, "findings": 1}],
            fused=M.fuse({"repo-scan": _report(findings=[_finding()])}),
            duration_s=0.1, notes=[]))
        result = runner.invoke(app, ["mission", str(tmp_path), "-o", str(tmp_path)])
        assert result.exit_code == 1
        assert "MISSION" in result.output
        assert "Corroborated secrets: 1" in result.output

    def test_exit_0_when_clean(self, tmp_path, monkeypatch):
        monkeypatch.setattr(M, "run_mission", lambda *a, **kw: M.build_report(
            target="t", target_class="directory",
            blade_results=[{"name": "repo-scan", "status": "ok",
                            "duration_seconds": 0.1, "findings": 0}],
            fused=M.fuse({}), duration_s=0.1, notes=[]))
        result = runner.invoke(app, ["mission", str(tmp_path), "-o", str(tmp_path)])
        assert result.exit_code == 0

    def test_mission_error_exit_code(self, monkeypatch):
        def raise_mission(*a, **kw):
            raise M.MissionError("bad target")
        monkeypatch.setattr(M, "run_mission", raise_mission)
        result = runner.invoke(app, ["mission", "nonsense-target"])
        assert result.exit_code == EXIT_INVALID_CONFIG
        assert "bad target" in result.output

    def test_probe_max_validation(self, tmp_path):
        result = runner.invoke(app, ["mission", str(tmp_path), "--probe-max", "0"])
        assert result.exit_code == EXIT_INVALID_CONFIG

    def test_blade_error_shown_in_output(self, tmp_path, monkeypatch):
        monkeypatch.setattr(M, "run_mission", lambda *a, **kw: M.build_report(
            target="t", target_class="directory",
            blade_results=[{"name": "repo-scan", "status": "error",
                            "duration_seconds": 0.1, "findings": 0,
                            "error": "RuntimeError: boom"}],
            fused=M.fuse({}), duration_s=0.1,
            notes=["repo-scan failed and was excluded from fusion: RuntimeError: boom"]))
        result = runner.invoke(app, ["mission", str(tmp_path), "-o", str(tmp_path)])
        assert result.exit_code == 0
        assert "boom" in result.output
