"""End to end: a Scudo pipeline run emits a ``scudo_block`` plugin that proves only real keys.

Each synthetic Android run holds, in its ``[anon:scudo:primary]`` page:

* the real AES-256 key in a class-3 block of 40 user bytes (``scudo:c3:o0:s40``),
  its expanded key schedule in a second mapping (the derived state a TLS or
  OpenVPN cipher context keeps beside the key);
* a DECOY block of the same signature with random bytes and no schedule;
* a FREED block of the same class and size (header state 0), and fillers of
  other sizes.

A second mapping also holds a header of the same signature at an address that
is not 16-byte aligned (an off-grid decoy). The plugin must find exactly the two
allocated ``c3:o0:s40`` blocks per dump, prove the real key from memory alone,
and leave the decoy ``unverified``; the run's oracle agrees on every dump, the
held-out peers included.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import List

import pytest

from tests.fixtures.generate_scudo_msl_fixtures import (
    BLOCK_C3,
    PRIMARY_NAME,
    place_chunk_at,
    scudo_header,
    vas_entry,
    write_scudo_msl,
)

pytest.importorskip("volatility3")

N_RUNS = 3
PAGE = 0x1000
SLOTS = PAGE // BLOCK_C3
HEAP_0 = 0x7B0000000000
STATE_0 = 0x7A0000000000
STRIDE = 0x10000000
SIG = "scudo:c3:o0:s40"


def real_key(run: int) -> bytes:
    return hashlib.sha256(b"scudo-e2e-key-%d" % run).digest()


def decoy(run: int) -> bytes:
    return hashlib.sha256(b"scudo-e2e-decoy-%d" % run).digest() + bytes(8)


def _slots(run: int):
    key_slot = (run * 11 + 5) % SLOTS
    decoy_slot = (key_slot + 17 + run) % SLOTS
    freed_slot = (key_slot + 31) % SLOTS
    return key_slot, decoy_slot, freed_slot


def _heap_page(run: int) -> bytes:
    page = bytearray(PAGE)
    key_slot, decoy_slot, freed_slot = _slots(run)
    for slot in range(SLOTS):
        offset = slot * BLOCK_C3
        if slot == key_slot:
            place_chunk_at(page, offset, 3, 40, real_key(run) + b"\x01" * 8)
        elif slot == decoy_slot:
            place_chunk_at(page, offset, 3, 40, decoy(run))
        elif slot == freed_slot:
            page[offset:offset + 8] = scudo_header(3, 40, state=0)
            page[offset + 16:offset + 48] = hashlib.sha256(b"freed-%d" % run).digest()
        else:
            size = 17 + slot % 23  # never 40: every filler has another signature
            place_chunk_at(page, offset, 3, size, bytes([size]) * size)
    return bytes(page)


def _state_page(run: int) -> bytes:
    from memdiver.algorithms.keyfinders.aes_tables import expand_key

    page = bytearray(PAGE)
    schedule = expand_key(real_key(run))
    page[0x100:0x100 + len(schedule)] = schedule
    # Off-grid: a c3:o0:s40 header 8 bytes off the 16-byte grid, a key-like payload.
    page[0x608:0x610] = scudo_header(3, 40)
    page[0x618:0x638] = hashlib.sha256(b"offgrid-%d" % run).digest()
    return bytes(page)


def write_runs(root: Path) -> List[str]:
    from memdiver.msl.enums import ArchType, OSType

    paths = []
    for run in range(N_RUNS):
        heap, state = HEAP_0 + run * STRIDE, STATE_0 + run * STRIDE
        path = write_scudo_msl(
            root / f"e2e-{run + 1}.msl",
            [(heap, _heap_page(run), {}), (state, _state_page(run), {})],
            pid=9000 + run, os_type=OSType.ANDROID, arch_type=ArchType.ARM64,
            vas_entries=[vas_entry(heap, PAGE, PRIMARY_NAME),
                         vas_entry(state, PAGE, "[anon:cipher_state]")])
        paths.append(str(path))
    return paths


def write_large_app_run(path: Path) -> Path:
    """Run 0 laid out like a large app: a file mapping below the heap, the state on the heap.

    In address order the two apk pages come first, so a proof read capped at two pages
    reads only them. The AES schedule lives on a second ``[anon:scudo:primary]`` page,
    as BoringSSL's record state does in a real app."""
    from memdiver.msl.enums import ArchType, OSType, RegionType

    apk = STATE_0 - 0x100000
    return write_scudo_msl(
        path,
        [(apk, b"\x5a" * (2 * PAGE), {"region_type": RegionType.MAPPED_FILE}),
         (STATE_0, _state_page(0), {}), (HEAP_0, _heap_page(0), {})],
        os_type=OSType.ANDROID, arch_type=ArchType.ARM64,
        vas_entries=[vas_entry(apk, 2 * PAGE, "/data/app/base.apk",
                               region_type=RegionType.MAPPED_FILE),
                     vas_entry(STATE_0, PAGE, PRIMARY_NAME),
                     vas_entry(HEAP_0, PAGE, PRIMARY_NAME)])


@pytest.fixture(scope="module")
def runs(tmp_path_factory) -> List[str]:
    return write_runs(tmp_path_factory.mktemp("scudo_e2e"))


@pytest.fixture
def oracle(tmp_path) -> str:
    keys = [real_key(run).hex() for run in range(N_RUNS)]
    path = tmp_path / "oracle.py"
    path.write_text(f"KEYS = {{bytes.fromhex(k) for k in {keys!r}}}\n"
                    "def verify(candidate):\n"
                    "    return bytes(candidate[:32]) in KEYS\n")
    os.chmod(path, 0o600)
    os.chmod(tmp_path, 0o700)
    return str(path)


@pytest.fixture
def emitted(runs, oracle, tmp_path):
    from memdiver.app.tools_pipeline_run import pipeline_run

    out = tmp_path / "out"
    result = pipeline_run(dump_paths=runs, output_dir=str(out), oracle_path=oracle,
                          method="scudo", emit=True, plugin_name="scudo_e2e")
    return result, out


def test_a_plugin_name_that_is_no_identifier_is_made_one(runs, oracle, tmp_path):
    """``chatgpt_Load-Cpu`` used to fail the emit stage after the whole memory proof."""
    from memdiver.app.tools_pipeline_run import pipeline_run

    result = pipeline_run(dump_paths=runs, output_dir=str(tmp_path / "out"), oracle_path=oracle,
                          method="scudo", emit=True, plugin_name="scudo-e2e")
    plugin = Path(result["emit"]["plugin_path"])
    assert plugin.name == "scudo_e2e.py" and plugin.is_file()


def test_the_run_learns_one_site_with_the_aes_proof(emitted):
    result, _out = emitted
    emit = result["emit"]
    assert emit["template"] == "scudo_block"
    assert [s["signature"] for s in emit["sites"]] == [SIG]
    (key,) = emit["sites"][0]["keys"]
    assert (key["offset"], key["length"], key["chains"]) == (0, 32, ["aes"])
    assert emit["sites"][0]["proof_mappings"] == ["[anon:cipher_state]"]


def test_the_plugin_proves_exactly_the_real_key_on_every_dump(emitted):
    result, _out = emitted
    test = result["emit"]["test"]
    assert test == {**test, "dumps": N_RUNS, "tested": N_RUNS, "both": N_RUNS,
                    "pcap_only": 0, "memory_only": 0, "unverified": N_RUNS,
                    "memory_recall": 1.0, "held_out_recall": 1.0}
    assert not [w for w in result["emit"]["warnings"]
                if w["code"].startswith("scudo.plugin.peer")]


def test_the_test_report_counts_two_blocks_per_dump_and_ranks_the_key_first(emitted):
    result, _out = emitted
    plugin = Path(result["plugin_path"])
    doc = json.loads(plugin.with_name("scudo_e2e_test.json").read_text())
    assert doc["masked"] is True
    for dump in doc["dumps"]:
        (label,) = dump["labels"]
        assert dump["labels"][label]["candidates"] == 2  # real + decoy; freed, off-grid: no
        assert dump["mask_ranks"] == {label: 1}


def test_stock_rows_name_the_real_key_proven_and_the_decoy_unverified(emitted, runs):
    from memdiver.app.pipeline.emit_scudo import run_plugin_on_msl

    result, _out = emitted
    source = Path(result["plugin_path"]).read_text()
    for run, dump in enumerate(runs):
        rows = run_plugin_on_msl(source, Path(dump))
        verdicts = {row.key: row.proven for row in rows}
        assert verdicts[real_key(run)] == "oracle:derived-state"
        assert verdicts[decoy(run)[:32]] == "unverified"
        assert len(verdicts) == 2
        key_slot = _slots(run)[0]
        (row,) = [r for r in rows if r.key == real_key(run)]
        assert row.block == HEAP_0 + run * STRIDE + key_slot * BLOCK_C3 + 16


def test_no_key_byte_is_written_into_the_plugin_or_the_summary(emitted):
    result, out = emitted
    plugin_dir = Path(result["plugin_path"]).parent
    texts = [p.read_text() for p in plugin_dir.iterdir() if p.suffix in (".py", ".json")]
    for run in range(N_RUNS):
        for text in texts + [json.dumps(result["emit"])]:
            assert real_key(run).hex() not in text


def test_without_the_derived_state_the_real_key_stays_unverified(emitted, tmp_path):
    """The memory proof is the schedule, not the block: drop it and the key is unproven."""
    from memdiver.app.pipeline.emit_scudo import run_plugin_on_msl
    from memdiver.msl.enums import ArchType, OSType

    result, _out = emitted
    heap = HEAP_0 + 7 * STRIDE
    dump = write_scudo_msl(tmp_path / "no_state.msl", [(heap, _heap_page(1), {})],
                           os_type=OSType.ANDROID, arch_type=ArchType.ARM64,
                           vas_entries=[vas_entry(heap, PAGE, PRIMARY_NAME)])
    rows = run_plugin_on_msl(Path(result["plugin_path"]).read_text(), dump)
    assert {row.key: row.proven for row in rows} == {
        real_key(1): "unverified", decoy(1)[:32]: "unverified"}


def test_the_run_summary_keeps_counts_sites_and_dump_rows_only(emitted):
    from memdiver.app.pipeline.run_summary import record_summary

    result, _out = emitted
    emit = result["emit"]
    assert [row["role"] for row in emit["test_dumps"]] == ["reference"] + ["held_out"] * (N_RUNS - 1)
    assert all((row["both"], row["unverified"]) == (1, 1) for row in emit["test_dumps"])
    persisted = record_summary({"emit": emit})["emit"]
    assert persisted["test"] == emit["test"]
    assert persisted["test_dumps"] == emit["test_dumps"]
    assert [s["signature"] for s in persisted["sites"]] == [SIG]
