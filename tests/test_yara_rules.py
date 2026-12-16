"""YARA candidates, draft rendering and the compile/scan/validate gates."""

from __future__ import annotations

import json
import zipfile

import pytest
from conftest import pe_gnu_marker, thunks_exe

from xenoanalyzer import apk, strings, triage, yara_rules
from xenoanalyzer.errors import XaError
from xenoanalyzer.stages import STAGE_YARA_COMPILE, STAGE_YARA_SUGGEST, STAGE_YARA_VALIDATE
from xenoanalyzer.tools import yara_tool
from xenoanalyzer.workspace import Workspace

THUNKS = thunks_exe()


@pytest.mark.skipif(not THUNKS.is_file(), reason="upstream thunks.exe fixture missing")
def test_validate_needs_missing_baseline_to_fail(ws, tmp_path):
    rules = tmp_path / "mz.yara"
    rules.write_text('rule XA_MZ { strings: $m = "MZ" condition: $m }\n', encoding="utf-8")
    result = yara_rules.validate(ws, rules, ws.sample_path(), baseline=[tmp_path / "nope"])
    assert result["ok"] is False
    assert "does not exist" in str(result["false_positives"])


@pytest.fixture()
def ws(tmp_path):
    workspace = Workspace.create(pe_gnu_marker(), tmp_path / "ws")
    triage.run(workspace)
    strings.run(workspace)
    return workspace


def test_draft_rules_are_ascii_and_compile(ws):
    result = yara_rules.suggest(
        ws, kinds="strings", include="XA_UNIQUE_MARKER", max_rules=1
    )
    assert result["ok"] is True
    draft = (ws.root / yara_rules.DRAFT_ARTIFACT).read_text(encoding="utf-8")
    assert draft.isascii()
    assert "rule XA_pe_gnu_marker_str_1" in draft
    assert 'uint16(0) == 0x5A4D' in draft
    assert "XA_UNIQUE_MARKER_7f3c9a1e" in draft
    compiled = yara_tool.compile_text(draft)
    assert compiled["ok"], compiled["errors"]
    record = ws.latest(STAGE_YARA_SUGGEST)
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"


def test_suggest_rejects_generic_strings(ws):
    payload = ws.read_artifact_json(yara_rules.FEATURES_ARTIFACT) if False else None  # noqa: F841
    result = yara_rules.suggest(ws, kinds="strings", include="XA_UNIQUE_MARKER", max_rules=1)
    features = ws.read_artifact_json(yara_rules.FEATURES_ARTIFACT)
    reasons = {item["reason"] for item in features["rejected"]}
    assert "generic string" in reasons or "length outside 8..120" in reasons
    assert result["rejected"] > 0
    assert features["guard"] == "uint16(0) == 0x5A4D"
    assert features["candidates"][0]["unique_count"] == 1


def test_suggest_without_unique_features_is_partial(tmp_path):
    blob = tmp_path / "plain.bin"
    blob.write_bytes(b"aaaaaaaa" * 8)
    ws = Workspace.create(blob, tmp_path / "ws")
    triage.run(ws)
    result = yara_rules.suggest(ws, kinds="strings")
    assert result["ok"] is False
    assert (ws.root / yara_rules.DRAFT_ARTIFACT).read_text(encoding="utf-8") == ""
    record = ws.latest(STAGE_YARA_SUGGEST)
    assert record["status"] == "partial"
    assert record["verification"]["result"] == "not_run"
    features = ws.read_artifact_json(yara_rules.FEATURES_ARTIFACT)
    assert any(item["kind"] == "guard" for item in features["rejected"])


def test_scan_metadata_stays_json_serializable():
    rules = yara_tool.compile_text('rule meta_t { meta: description = "x" condition: true }')
    assert rules["ok"], rules["errors"]
    scan = yara_tool.scan_bytes(rules["rules"], b"MZ")
    assert scan["ok"]
    assert scan["matches"][0]["metadata"] == {"description": "x"}


def test_suggest_rejects_bad_kinds(ws):
    with pytest.raises(XaError):
        yara_rules.suggest(ws, kinds="everything")


def test_suggest_with_no_selected_rules_is_partial(ws):
    result = yara_rules.suggest(ws, kinds="strings", include="XA_ABSENT_MARKER", max_rules=5)

    assert result["ok"] is False
    assert result["candidates"] == 0
    assert (ws.root / yara_rules.DRAFT_ARTIFACT).read_text(encoding="utf-8") == ""
    record = ws.latest(STAGE_YARA_SUGGEST)
    assert record["status"] == "partial"
    assert record["verification"]["result"] == "not_run"
    features = ws.read_artifact_json(yara_rules.FEATURES_ARTIFACT)
    assert features["candidates"] == []
    assert any(item["kind"] == "rules" for item in features["rejected"])


def test_apk_suggest_uses_the_dex_guard(tmp_path):
    apk_path = tmp_path / "sample.apk"
    with zipfile.ZipFile(apk_path, "w") as archive:
        archive.writestr("AndroidManifest.xml", "<manifest package='com.poc'/>")
        archive.writestr(
            "classes.dex", b"dex\n035\0" + b"Lcom/example/Secret;\0" + b"\0" * 64
        )
    ws = Workspace.create(apk_path, tmp_path / "ws")
    triage.run(ws)
    assert triage.facts_for(ws)["format"] == "APK"
    apk.extract(ws)
    ws.artifact_path("artifacts/strings.json").write_text(
        json.dumps(
            {"entries": [{"offset": 8, "text": "Lcom/example/Secret;", "occurrences": 1}]}
        ),
        encoding="utf-8",
    )

    result = yara_rules.suggest(ws, kinds="all")

    assert result["ok"] is True, result
    draft = (ws.root / yara_rules.DRAFT_ARTIFACT).read_text(encoding="utf-8")
    assert "uint32(0) == 0x0A786564" in draft
    features = ws.read_artifact_json(yara_rules.FEATURES_ARTIFACT)
    assert features["guard"] == "uint32(0) == 0x0A786564"
    assert features["scan_target"].endswith(".dex")

    target = yara_rules.default_target(ws)
    assert target is not None and target.suffix == ".dex"
    hit = yara_rules.validate(ws, ws.root / yara_rules.DRAFT_ARTIFACT, target)
    assert hit["ok"] is True, hit
    container = yara_rules.validate(ws, ws.root / yara_rules.DRAFT_ARTIFACT, ws.active_sample_path())
    assert container["ok"] is False
    assert "no rule matched" in container["detail"]


def test_validate_passes_on_target_and_clean_baseline(ws):
    yara_rules.suggest(ws, kinds="strings", include="XA_UNIQUE_MARKER", max_rules=1)
    draft = ws.root / yara_rules.DRAFT_ARTIFACT
    result = yara_rules.validate(
        ws, draft, ws.sample_path(), baseline=[THUNKS]
    )
    assert result["ok"] is True
    assert result["hits"][0]["identifier"] == "XA_pe_gnu_marker_str_1"
    record = ws.latest(STAGE_YARA_VALIDATE)
    assert record["status"] == "ok"
    assert record["verification"]["result"] == "pass"


def test_validate_fails_without_target_hit(ws, tmp_path):
    rules = tmp_path / "nomatch.yara"
    rules.write_text(
        'rule XA_None { strings: $s = "XA_NOT_PRESENT_1234567890" condition: $s }\n',
        encoding="utf-8",
    )
    result = yara_rules.validate(ws, rules, ws.sample_path())
    assert result["ok"] is False
    assert "no rule matched" in result["detail"]
    record = ws.latest(STAGE_YARA_VALIDATE)
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"


def test_validate_fails_on_baseline_hit(ws, tmp_path):
    rules = tmp_path / "mz.yara"
    rules.write_text('rule XA_MZ { strings: $m = "MZ" condition: $m }\n', encoding="utf-8")
    result = yara_rules.validate(ws, rules, ws.sample_path(), baseline=[THUNKS])
    assert result["ok"] is False
    assert result["false_positives"]
    assert result["false_positives"][0]["rule"] == "XA_MZ"
    assert ws.latest(STAGE_YARA_VALIDATE)["verification"]["result"] == "fail"


def test_validate_fails_on_compile_error(ws, tmp_path):
    rules = tmp_path / "broken.yara"
    rules.write_text("rule broken { condition: $missing }\n", encoding="utf-8")
    result = yara_rules.validate(ws, rules, ws.sample_path())
    assert result["ok"] is False
    assert "compile failed" in result["detail"]
    assert result["compile_errors"]


def test_compile_rules_records_stage_and_errors(ws, tmp_path):
    good = tmp_path / "good.yara"
    good.write_text('rule XA_Ok { strings: $a = "MZ" condition: $a }\n', encoding="utf-8")
    result = yara_rules.compile_rules(ws, good)
    assert result["ok"] is True
    assert ws.latest(STAGE_YARA_COMPILE)["verification"]["result"] == "pass"

    bad = tmp_path / "bad.yara"
    bad.write_text("rule bad { condition: nope }\n", encoding="utf-8")
    result = yara_rules.compile_rules(ws, bad)
    assert result["ok"] is False
    assert result["errors"]
    record = ws.latest(STAGE_YARA_COMPILE)
    assert record["status"] == "failed"
    assert record["verification"]["result"] == "fail"


def test_scan_reports_hits_per_file(ws, tmp_path):
    rules = tmp_path / "mz.yara"
    rules.write_text('rule XA_MZ { strings: $m = "MZ" condition: $m }\n', encoding="utf-8")
    result = yara_rules.scan(rules, sample=ws.sample_path())
    assert result["ok"] is True
    assert result["hits"][0]["path"].endswith("pe-gnu-marker.exe")

    directory = tmp_path / "corpus"
    directory.mkdir()
    (directory / "copy.exe").write_bytes(ws.sample_path().read_bytes())
    result = yara_rules.scan(rules, directory=directory)
    assert len(result["hits"]) == 1
    assert result["scanned"]


def test_scan_with_broken_rules_is_not_ok(tmp_path):
    rules = tmp_path / "broken.yara"
    rules.write_text("rule broken { condition: $missing }\n", encoding="utf-8")
    result = yara_rules.scan(rules, sample=tmp_path / "anything")
    assert result["ok"] is False
    assert result["errors"]


def test_render_escapes_quotes_and_non_ascii():
    candidate = {
        "kind": "string",
        "name": "XA_x_str_1",
        "text": 'say "hi" \\ 中',
        "unique_count": 1,
        "occurrences": 1,
    }
    text = yara_rules.render([candidate], "uint16(0) == 0x5A4D", pe_gnu_marker(), {"sha256": "0" * 64})
    assert text.isascii()
    assert '\\"hi\\"' in text
    compiled = yara_tool.compile_text(text)
    assert compiled["ok"], compiled["errors"]


def test_render_utf16_candidate_uses_hex():
    candidate = {
        "kind": "string",
        "name": "XA_x_str_2",
        "text": "wide string",
        "hex": "77 00 69 00",
        "encoding": "utf16le",
        "unique_count": 1,
        "occurrences": 1,
    }
    text = yara_rules.render([candidate], "uint16(0) == 0x5A4D", pe_gnu_marker(), {})
    assert "$s1 = { 77 00 69 00 }" in text
    assert yara_tool.compile_text(text)["ok"] is True


def test_score_prefers_urls():
    url = yara_rules._score("https://evil.example.com/c2", 1)
    plain = yara_rules._score("abcdefghijklmnopqrst", 1)
    assert url > plain


def test_offset_helpers_roundtrip():
    sections = [{"va": "0x1000", "raw_offset": 512, "raw_size": 1024, "vsize": 1024}]
    assert yara_rules._va_to_offset(0x1240, sections) == 512 + 0x240
    assert yara_rules._offset_to_va(512 + 0x240, sections) == 0x1240
    assert yara_rules._va_to_offset(0x9999, sections) is None


def test_code_segments_split_on_branch():
    segments = yara_rules._code_segments(bytes.fromhex("4889d0" + "4889c8" + "c3"))
    assert len(segments) == 1  # ret ends the run
    assert segments[0][0] == 0
    assert len(segments[0][1]) == 6


def test_opcode_candidates_skip_reason_without_fast_decomp(ws, monkeypatch):
    from xenoanalyzer.toolchain import Settings, Toolchain

    class Broken:
        settings = Settings.load()
        features = {"native_decompile": False, "android": False, "yara": True}

        def probe(self, force=False):
            return {}

        def path(self, name):
            raise AssertionError("must not be called")

    from xenoanalyzer import decompile

    def boom(*args, **kwargs):
        raise XaError("no tool", code="tool.missing")

    monkeypatch.setattr(decompile, "open", boom)
    result = yara_rules.suggest(ws, kinds="all", include="XA_UNIQUE_MARKER", max_rules=1)
    assert result["ok"] is True
    assert result["opcode_skipped_reason"]
    assert "no tool" in result["opcode_skipped_reason"]
