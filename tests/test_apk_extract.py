"""APK/DEX: safe ZIP extraction, manifest/class parsing, faked-tool stages.

A synthetic APK (valid ZIP, placeholder dex/manifest) exercises triage and the
extractor without rust_ASC. Tool-driven stages use monkeypatched adapters.
"""

from __future__ import annotations

import json
import zipfile

import pytest
from conftest import FakeToolchain, pe_gnu_marker

from xenoanalyzer import apk, triage
from xenoanalyzer.errors import GateError, XaError
from xenoanalyzer.stages import STAGE_APK_DECOMPILE, STAGE_APK_EXTRACT, STAGE_APK_RECON
from xenoanalyzer.tools import rustasc
from xenoanalyzer.util import ToolRun
from xenoanalyzer.workspace import Workspace

MANIFEST_XML = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.poc" android:versionName="1.2" android:versionCode="7">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.CAMERA"/>
  <application android:label="poc">
    <activity android:name=".MainActivity" android:exported="true"/>
    <service android:name=".SyncService"/>
    <receiver android:name=".Boot" android:exported="true"/>
  </application>
</manifest>
"""


def make_apk(tmp_path, name="sample.apk", extra: dict[str, bytes] | None = None):
    path = tmp_path / name
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", MANIFEST_XML)
        archive.writestr("classes.dex", b"dex\n035\0" + b"\0" * 100)
        archive.writestr("classes2.dex", b"dex\n035\0" + b"\0" * 50)
        archive.writestr("lib/arm64-v8a/libx.so", b"\x7fELF fake")
        archive.writestr("assets/data.json", b'{"a": 1}')
        # unsafe asset paths: the category survives, the path does not
        archive.writestr("assets/../../escape", b"escaped")
        archive.writestr("assets/b:ads", b"stream")
        archive.writestr("assets//abs", b"rooted")
        archive.writestr("res/values/strings.xml", b"<resources/>")
        archive.writestr("nested/inner.apk", b"PK fake")
        # uncategorised names are never extracted, whatever their shape
        archive.writestr("../evil", b"escape")
        archive.writestr("a/b:ads", b"stream")
        archive.writestr("/abs", b"rooted")
        # ZipInfo (not a name string) keeps zipfile from warning about the duplicate
        archive.writestr(zipfile.ZipInfo("assets/data.json"), b'{"a": 2}')
        for entry, data in (extra or {}).items():
            archive.writestr(entry, data)
    return path


@pytest.fixture()
def apk_ws(tmp_path):
    ws = Workspace.create(make_apk(tmp_path), tmp_path / "ws")
    triage.run(ws)
    return ws


# -- sanitize ------------------------------------------------------------
@pytest.mark.parametrize(
    ("raw", "expected", "collapsed"),
    [
        ("assets/a.bin", "assets/a.bin", False),
        ("a\\b\\c.txt", "a/b/c.txt", False),
        ("../evil", "evil", True),
        ("/abs", "abs", True),
        ("C:\\x\\y", "C_/x/y", True),
        ("a/b:ads", "a/b_ads", True),
        ("a/b<c>.txt", "a/b_c_.txt", True),
        ("a/./b", "a/b", True),
        ("..", None, True),
        ("", None, False),
    ],
)
def test_sanitize_member(raw, expected, collapsed):
    relative, dropped = apk.sanitize_member(raw)
    assert relative == expected
    assert dropped is collapsed


# -- triage of an APK ----------------------------------------------------
def test_triage_recognises_apk(apk_ws):
    payload = apk_ws.read_artifact_json("artifacts/triage.json")
    assert payload["format"] == "APK"
    assert payload["recommended_route"] == "apk"
    assert payload["arch"] == "arm64"
    assert [dex["name"] for dex in payload["apk"]["dex"]] == ["classes.dex", "classes2.dex"]
    assert payload["apk"]["abis"] == ["arm64-v8a"]
    assert payload["apk"]["assets_size"] >= len(b'{"a": 1}')


# -- extraction ----------------------------------------------------------
def test_extract_sanitizes_paths_and_dedups(apk_ws):
    result = apk.extract(apk_ws)
    assert result["ok"] is True
    assert result["counts"]["dex"] == 2
    assert result["counts"]["so"] == 1
    assert result["counts"]["asset"] == 4
    assert result["counts"]["res"] == 1
    assert result["counts"]["embedded"] == 1
    assert result["skipped_duplicate"] == ["assets/data.json"]
    dumped = apk_ws.root / "artifacts/apk/dumped"
    assert (dumped / "assets" / "escape").read_bytes() == b"escaped"
    assert (dumped / "assets" / "abs").read_bytes() == b"rooted"
    assert (dumped / "assets" / "b_ads").read_bytes() == b"stream"
    assert (dumped / "assets" / "data.json").read_bytes() == b'{"a": 1}'
    # uncategorised entries are never written, wherever their path points
    assert not (apk_ws.root / "evil").exists()
    assert not (dumped / "evil").exists()
    assert not (dumped / "abs").exists()
    written = [path.name for path in dumped.rglob("*") if path.is_file()]
    assert all(":" not in name for name in written)
    record = apk_ws.latest(STAGE_APK_EXTRACT)
    assert record["status"] == "ok"
    assert record["verification"] == {
        "gate": "apk.extract",
        "result": "pass",
        "detail": "every selected entry landed inside the workspace",
    }


def test_extract_categories_filter(apk_ws):
    result = apk.extract(apk_ws, categories="dex")
    assert result["counts"]["dex"] == 2
    assert result["counts"]["so"] == 0
    assert result["total"] == 2


def test_extract_rejects_unknown_category(apk_ws):
    with pytest.raises(XaError) as exc:
        apk.extract(apk_ws, categories="dex,nope")
    assert exc.value.code == "bad-param"


def test_extract_respects_max_asset_size(apk_ws):
    result = apk.extract(apk_ws, categories="asset", max_asset_size=4)
    assert result["total"] == 0
    # every matching entry is skipped, including the duplicate
    assert result["skipped_large"].count("assets/data.json") == 2


def test_extract_requires_apk(tmp_path):
    ws = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(ws)
    with pytest.raises(GateError) as exc:
        apk.extract(ws)
    assert exc.value.code == "apk.format"


# -- manifest / class parsing -------------------------------------------
def test_parse_manifest(tmp_path):
    target = tmp_path / "AndroidManifest.xml"
    target.write_text(MANIFEST_XML, encoding="utf-8")
    info = apk.parse_manifest(target)
    assert info["package"] == "com.poc"
    assert info["version_name"] == "1.2"
    assert info["version_code"] == "7"
    assert info["permissions"] == ["android.permission.INTERNET", "android.permission.CAMERA"]
    assert info["exported_components"] == 2
    assert [entry["name"] for entry in info["components"]["activity"]] == [".MainActivity"]


def test_parse_manifest_reports_broken_xml(tmp_path):
    target = tmp_path / "AndroidManifest.xml"
    target.write_text("<manifest", encoding="utf-8")
    info = apk.parse_manifest(target)
    assert info["parse_ok"] is False
    assert "XML parse failed" in info["error"]


def test_parse_classes_keeps_only_descriptors():
    text = "Lcom/poc/A;\nnoise\nLcom/poc/B;\n\n"
    assert rustasc.parse_classes(text) == ["Lcom/poc/A;", "Lcom/poc/B;"]


def test_parse_findrefs():
    text = "classes.dex | Lcom/poc/A;->f(Ljava/lang/String;)V | matched=(token)\n"
    rows = rustasc.parse_findrefs(text)
    assert rows == [
        {
            "dex": "classes.dex",
            "method": "Lcom/poc/A;->f(Ljava/lang/String;)V",
            "matched": ["token"],
        }
    ]


def test_descriptor_helpers():
    assert rustasc.descriptor_to_dotted("Lcom/poc/A;") == "com.poc.A"
    assert rustasc.dotted_to_descriptor("com.poc.A") == "Lcom/poc/A;"
    assert rustasc.dotted_to_relpath("Lcom/poc/A$Inner;") == "com/poc/A$Inner.java"
    assert rustasc.unsafe_reason("com/poc/A.java") is None
    assert rustasc.unsafe_reason("/abs.java") == "absolute path"
    assert rustasc.unsafe_reason("a/../b.java") == "empty or dot segment"
    assert rustasc.unsafe_reason("a/b:ads.java") == "ads/colon"


# -- tool-driven stages with a faked rust_ASC ---------------------------
def fake_toolchain():
    return FakeToolchain(features={"android": True})


def test_recon_with_fake_tool(apk_ws, monkeypatch):
    classes = "Lcom/poc/Main;\nLcom/poc/util/B;\nLcom/other/C;\n"

    def fake_listclass(exe, apk_path, *, out=None, **kwargs):
        from pathlib import Path

        Path(out).parent.mkdir(parents=True, exist_ok=True)
        Path(out).write_text(classes, encoding="utf-8")
        return ToolRun(argv=["rust_ASC", "listclass"], cwd=".", exit_code=0)

    def fake_manifest(exe, apk_path, *, out=None, **kwargs):
        from pathlib import Path

        Path(out).write_text(MANIFEST_XML, encoding="utf-8")
        return ToolRun(argv=["rust_ASC", "getmanifest"], cwd=".", exit_code=0)

    monkeypatch.setattr(rustasc, "listclass", fake_listclass)
    monkeypatch.setattr(rustasc, "getmanifest", fake_manifest)
    result = apk.recon(apk_ws, toolchain=fake_toolchain())
    assert result["ok"] is True
    recon = result["recon"]
    assert recon["classes"]["count"] == 3
    assert recon["manifest"]["package"] == "com.poc"
    assert recon["classes"]["top_packages"][0]["package"] == "com.poc"
    assert recon["classes"]["top_packages"][0]["classes"] == 2
    record = apk_ws.latest(STAGE_APK_RECON)
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"


def test_recon_tool_failure_records_failed_without_missing_artifact(apk_ws, monkeypatch):
    monkeypatch.setattr(
        rustasc,
        "listclass",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["rust_ASC", "listclass"], cwd=".", exit_code=1, stderr="boom"
        ),
    )
    monkeypatch.setattr(
        rustasc,
        "getmanifest",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["rust_ASC", "getmanifest"], cwd=".", exit_code=1, stderr="boom"
        ),
    )
    result = apk.recon(apk_ws, toolchain=fake_toolchain())
    assert result["ok"] is False
    record = apk_ws.latest(STAGE_APK_RECON)
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"
    assert [artifact["path"] for artifact in record["artifacts"]] == ["artifacts/apk/recon.json"]


def test_decompile_counts_and_skips_unsafe(apk_ws, monkeypatch):
    classes = "Lcom/poc/Main;\nLcom/poc/util/B;\nL//evil;\n"

    def fake_listclass(exe, apk_path, *, prefix=None, **kwargs):
        return ToolRun(argv=["rust_ASC", "listclass"], cwd=".", exit_code=0, stdout=classes)

    def fake_getclass(exe, apk_path, descriptor, *, out=None, **kwargs):
        from pathlib import Path

        target = Path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(f"// {descriptor}\n", encoding="utf-8")
        return ToolRun(argv=["rust_ASC", "getclass"], cwd=".", exit_code=0)

    monkeypatch.setattr(rustasc, "listclass", fake_listclass)
    monkeypatch.setattr(rustasc, "getclass", fake_getclass)
    result = apk.decompile(apk_ws, toolchain=fake_toolchain())
    counts = result["counts"]
    assert counts["ok"] == 2
    assert counts["skipped_unsafe"] == 1
    assert counts["total"] == 3
    assert result["ok"] is False  # 2/3 < 90%
    record = apk_ws.latest(STAGE_APK_DECOMPILE)
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "not_run"
    assert (apk_ws.root / "artifacts/apk/decompiled/com/poc/Main.java").is_file()
    assert any("unsafe output path" in problem["reason"] for problem in result["problems"])


def test_decompile_all_ok_passes_gate(apk_ws, monkeypatch):
    classes = "Lcom/poc/Main;\n"

    monkeypatch.setattr(
        rustasc,
        "listclass",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["listclass"], cwd=".", exit_code=0, stdout=classes
        ),
    )

    def fake_getclass(exe, apk_path, descriptor, *, out=None, **kwargs):
        from pathlib import Path

        target = Path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("// ok\n", encoding="utf-8")
        return ToolRun(argv=["getclass"], cwd=".", exit_code=0)

    monkeypatch.setattr(rustasc, "getclass", fake_getclass)
    result = apk.decompile(apk_ws, toolchain=fake_toolchain())
    assert result["ok"] is True
    assert apk_ws.latest(STAGE_APK_DECOMPILE)["verification"]["result"] == "pass"


def test_decompile_limit_truncates(apk_ws, monkeypatch):
    classes = "\n".join(f"Lcom/poc/C{i};" for i in range(5))

    monkeypatch.setattr(
        rustasc,
        "listclass",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["listclass"], cwd=".", exit_code=0, stdout=classes
        ),
    )
    monkeypatch.setattr(
        rustasc,
        "getclass",
        lambda exe, apk_path, descriptor, *, out=None, **kwargs: ToolRun(
            argv=["getclass"], cwd=".", exit_code=1, stderr="not found"
        ),
    )
    result = apk.decompile(apk_ws, limit=2, toolchain=fake_toolchain())
    assert result["truncated"] is True
    assert result["counts"]["total"] == 2
    assert result["counts"]["fail"] == 2


def test_decompile_reports_listclass_failure(apk_ws, monkeypatch):
    monkeypatch.setattr(
        rustasc,
        "listclass",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["listclass"], cwd=".", exit_code=1, stderr="cannot read apk"
        ),
    )
    with pytest.raises(XaError) as exc:
        apk.decompile(apk_ws, toolchain=fake_toolchain())
    assert exc.value.code == "apk.listclass"


def test_findrefs_parses_and_writes_artifact(apk_ws, monkeypatch):
    line = "classes.dex | Lcom/poc/A;->f()V | matched=(token)\n"

    monkeypatch.setattr(
        rustasc,
        "findrefs",
        lambda exe, apk_path, kind, value, **kwargs: ToolRun(
            argv=["findrefs"], cwd=".", exit_code=0, stdout=line
        ),
    )
    result = apk.findrefs(apk_ws, "string", "token", toolchain=fake_toolchain())
    assert result["count"] == 1
    assert result["refs"][0]["matched"] == ["token"]
    assert (apk_ws.root / result["artifact"]).is_file()


def test_findrefs_rejects_class_scope_for_string(apk_ws):
    with pytest.raises(ValueError):
        rustasc.findrefs("exe", "a.apk", "string", "x", class_name="C")


def test_export_uses_getclass_loop_when_filtered(apk_ws, monkeypatch):
    monkeypatch.setattr(
        rustasc,
        "listclass",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["listclass"], cwd=".", exit_code=0, stdout="Lcom/poc/Main;\n"
        ),
    )

    def fake_getclass(exe, apk_path, descriptor, *, out=None, **kwargs):
        from pathlib import Path

        target = Path(out)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("// exported\n", encoding="utf-8")
        return ToolRun(argv=["getclass"], cwd=".", exit_code=0)

    monkeypatch.setattr(rustasc, "getclass", fake_getclass)
    result = apk.export(apk_ws, prefix="com.poc", toolchain=fake_toolchain())
    assert result["filtered"] is True
    assert result["counts"]["ok"] == 1
    assert (apk_ws.root / "artifacts/apk/exported/com/poc/Main.java").is_file()


def test_export_rejects_outside_workspace(apk_ws):
    with pytest.raises(XaError) as exc:
        apk.export(apk_ws, out="../escape", toolchain=fake_toolchain())
    assert exc.value.code == "path.escape"


def test_listclass_returns_parsed_rows(apk_ws, monkeypatch):
    monkeypatch.setattr(
        rustasc,
        "listclass",
        lambda exe, apk_path, **kwargs: ToolRun(
            argv=["listclass"], cwd=".", exit_code=0, stdout="Lcom/poc/A;\nnoise\n"
        ),
    )
    result = apk.listclass(apk_ws, toolchain=fake_toolchain())
    assert result["classes"] == ["Lcom/poc/A;"]


def test_require_tool_gates_on_feature(apk_ws):
    with pytest.raises(GateError) as exc:
        apk.require_tool(FakeToolchain(features={"android": False}))
    assert exc.value.code == "apk.unavailable"
    assert exc.value.result == "not_run"


def test_getclass_rejects_unsafe_names(apk_ws):
    with pytest.raises(XaError) as exc:
        apk.getclass(apk_ws, "../../etc/passwd", toolchain=fake_toolchain())
    assert exc.value.code == "apk.unsafe_class"
