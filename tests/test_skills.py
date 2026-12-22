"""Skill frontmatter, structure, and install-script surface."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills" / "xenoanalyzer"
REFERENCES = sorted((SKILL / "references").glob("*.md"))
EXPECTED_REFERENCES = {
    "analysis",
    "apk",
    "capabilities",
    "devirt-tvm",
    "emulation",
    "native-decompile",
    "report",
    "triage",
    "unpack-themida",
    "unpack-vmp",
    "yara",
}


def _frontmatter(path: Path) -> dict[str, str]:
    text = path.read_text(encoding="utf-8")
    assert text.startswith("---\n"), f"{path} has no frontmatter"
    body, _, _rest = text[4:].partition("\n---\n")
    fields: dict[str, str] = {}
    for line in body.splitlines():
        if ":" in line:
            key, _, value = line.partition(":")
            fields[key.strip()] = value.strip()
    return fields


def test_single_entry_skill():
    present = sorted(path.name for path in (ROOT / "skills").glob("xenoanalyzer*"))
    assert present == ["xenoanalyzer"]


def test_frontmatter_and_structure():
    fields = _frontmatter(SKILL / "SKILL.md")
    assert fields.get("name") == "xenoanalyzer"
    description = fields.get("description", "")
    assert len(description) >= 20, "description must say when to use the skill"
    assert "使用" in description or "when" in description.lower()

    text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    headings = re.findall(r"^## (.+)$", text, re.MULTILINE)
    assert len(headings) >= 3, headings
    assert any("门禁" in heading for heading in headings), headings
    assert "NOT_RUN" in text
    assert "xa " in text


def test_references_are_listed_and_complete():
    assert {path.stem for path in REFERENCES} == EXPECTED_REFERENCES
    entry = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    for name in EXPECTED_REFERENCES:
        assert f"references/{name}.md" in entry
    for path in REFERENCES:
        text = path.read_text(encoding="utf-8")
        assert not text.startswith("---\n"), f"{path} must not carry skill frontmatter"
        assert "门禁" in text
        assert "NOT_RUN" in text
        assert "xa " in text


def test_readme_lists_every_entry():
    text = (ROOT / "skills" / "README.md").read_text(encoding="utf-8")
    assert "`xenoanalyzer`" in text
    for name in EXPECTED_REFERENCES:
        assert f"`{name}.md`" in text
