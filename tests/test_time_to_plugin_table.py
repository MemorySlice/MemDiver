"""scripts/time_to_plugin.py: table rendering and proof-class helpers (fake records, no vol, no corpus)."""
import importlib.util
import sys
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "time_to_plugin", Path(__file__).resolve().parents[1] / "scripts" / "time_to_plugin.py")
T = importlib.util.module_from_spec(_SPEC)
sys.modules["time_to_plugin"] = T
_SPEC.loader.exec_module(T)


def _measured(**over):
    rec = {
        "id": "x", "label": "dropbear multi-key", "status": "measured", "note": "n",
        "inputs": {"source_kind": "mdview", "n_sources": 3, "key_source": "GT",
                   "locator": "pointer_path", "oracles": ["derived-state", "packet-residue"]},
        "synth_seconds": {"stock": 85.4, "alt": 90.0},
        "proven": {"proved": 4, "total": 4, "text": "4/4 labels"},
        "proof_class": "derived-state x2, packet-residue x2", "regime": "VA",
        "vol": {"stock": {"version": "2.27.0", "proven": True},
                "alt": {"version": "2.28.2", "proven": True}},
    }
    rec.update(over)
    return rec


def test_proof_class_artefact_derived_and_mixed():
    assert T.proof_class(["oracle:gocryptfs-gcm"] * 2) == "artefact"
    assert T.proof_class(["oracle:derived-state"]) == "derived-state x1"
    assert T.proof_class(["oracle:derived-state", "oracle:packet-residue", "oracle:derived-state"]) \
        == "derived-state x2, packet-residue x1"
    assert T.proof_class([]) == "none"


def test_measured_row_has_every_column():
    lines = T.render_markdown([_measured()]).splitlines()
    assert len(lines) == 3 and lines[1].count("---") == 11
    row = [c.strip() for c in lines[2].strip("|").split("|")]
    assert len(row) == 11
    assert row[0] == "dropbear multi-key" and row[1] == "mdview, 3" and row[3] == "pointer_path"
    assert row[4] == "derived-state, packet-residue"
    assert row[5] == "85.4 s / 90.0 s" and row[6] == "4/4 labels"
    assert row[9] == "2.27.0 proven" and row[10] == "2.28.2 proven"


def test_missing_alt_tree_and_unproven_are_shown_honestly():
    rec = _measured(synth_seconds={"stock": 1.5, "alt": None},
                    vol={"stock": {"version": "2.27.0", "proven": False}})
    row = T.render_markdown([rec]).splitlines()[2]
    assert "1.5 s / n/a" in row and "2.27.0 NOT proven" in row and "not run" in row


def test_non_measured_rows_keep_the_column_count_and_the_note():
    rows = T.render_markdown(T.hand_written_records() + [
        T._skipped("a", "a", "corpus missing")]).splitlines()[2:]
    assert len(rows) == 4
    for row in rows:
        assert row.count("|") == 12  # 11 cells
    assert "hand-written plugin, n/a" in rows[0]
    assert "corpus missing" in rows[3]


def test_section_carries_the_table_and_the_no_symbols_evidence():
    text = T.render_section([_measured()])
    assert text.startswith("\n## Time to plugin")
    assert "| dropbear multi-key |" in text
    assert "never reads source code or symbols" in text and "stripped" in text
    assert "synthesize_vol3_plugin" in text
