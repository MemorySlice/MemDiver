"""parse_address, the file_sha256 memo, the translation-target cache and coalesced paging."""

from __future__ import annotations

import json
import threading
from pathlib import Path

import pytest

from memdiver.core.address import parse_address
from memdiver.core.image import context as ctx_mod
from memdiver.core.image import translate as tr
from memdiver.core.service_errors import CapabilityError


# -- parse_address -------------------------------------------------------------

@pytest.mark.parametrize("value,expected", [
    (4096, 4096), ("0x1000", 4096), (" 4096 ", 4096), ("0X7f00a000", 0x7F00A000), (0, 0)])
def test_parse_address_accepts_int_hex_and_decimal(value, expected):
    assert parse_address(value, "bad_addr") == expected


@pytest.mark.parametrize("bad", [True, False, "zz", "", None, "0x", [1], 1.5])
def test_parse_address_refuses_with_the_callers_code(bad):
    with pytest.raises(CapabilityError) as caught:
        parse_address(bad, "my_code", "va")
    assert caught.value.code == "my_code"
    assert "va must be an address" in str(caught.value)


def test_translate_and_isf_keep_their_own_codes():
    from memdiver.app import tools_image, tools_isf
    with pytest.raises(CapabilityError) as isf:
        tools_isf._address("nope")
    assert isf.value.code == "isf_address_invalid"
    with pytest.raises(CapabilityError) as tr_err:
        tools_image.image_translate_result("/nonexistent.mdview", "nope", 1)
    assert tr_err.value.code == "invalid_translate_address"
    assert tools_isf._address("0x10") == 16 and tools_isf._address(7) == 7


# -- file_sha256 memo ----------------------------------------------------------

def test_sha256_memo_skips_the_index_and_invalidates_on_change(tmp_path, monkeypatch):
    image = tmp_path / "a.bin"
    image.write_bytes(b"one")
    index_dir = tmp_path / "idx"
    index_dir.mkdir()
    first = ctx_mod.file_sha256(image, index_dir)
    reads = []
    real = ctx_mod._load_json
    monkeypatch.setattr(ctx_mod, "_load_json", lambda p: reads.append(p) or real(p))
    assert ctx_mod.file_sha256(image, index_dir) == first
    assert reads == []                                   # memo hit: no index read
    image.write_bytes(b"three")                          # size changes -> new key
    second = ctx_mod.file_sha256(image, index_dir)
    assert second != first and len(reads) == 2  # lookup, then re-read before the merge


def test_sha256_index_is_compact_json(tmp_path):
    image = tmp_path / "b.bin"
    image.write_bytes(b"x")
    ctx_mod.file_sha256(image, tmp_path)
    text = (tmp_path / "sha256_index.json").read_text()
    assert "\n" not in text and ": " not in text
    assert list(json.loads(text).values()) == [ctx_mod.file_sha256(image, tmp_path)]


def test_sha256_memo_is_bounded(tmp_path, monkeypatch):
    monkeypatch.setattr(ctx_mod, "_SHA_MEMO_MAX", 3)
    for i in range(6):
        f = tmp_path / f"f{i}"
        f.write_bytes(bytes([i]))
        ctx_mod.file_sha256(f, tmp_path)
    assert len(ctx_mod._sha_memo) <= 3


def test_sha256_is_thread_safe(tmp_path):
    files = []
    for i in range(8):
        f = tmp_path / f"t{i}"
        f.write_bytes(b"z" * (i + 1))
        files.append(f)
    errors = []

    def work():
        try:
            for f in files:
                ctx_mod.file_sha256(f, tmp_path)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
    threads = [threading.Thread(target=work) for _ in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert len(json.loads((tmp_path / "sha256_index.json").read_text())) == 8


# -- translation target cache --------------------------------------------------

class _FakeAdapter:
    def __init__(self):
        self.run_calls = 0

    def runs(self):
        self.run_calls += 1
        return []


def test_target_cache_hit_miss_and_invalidation(tmp_path, monkeypatch):
    tr.clear_translation_targets()
    built = []
    import memdiver.core.image.adapters as adapters
    monkeypatch.setattr(adapters, "adapter_for_view",
                        lambda c, d: built.append(1) or _FakeAdapter())
    view = tmp_path / "v.mdview"
    view.write_text("{}")
    ctx_a, ctx_b = object(), object()
    first = tr.translation_target(view, ctx_a, None)
    assert tr.translation_target(view, ctx_a, None) is first and len(built) == 1   # hit
    assert tr.translation_target(view, ctx_b, None) is not first                   # ctx changed
    view.write_text('{"changed": true}')                                           # file changed
    assert tr.translation_target(view, ctx_b, None) is not first and len(built) == 3


def test_target_index_is_built_once_and_cache_is_bounded(tmp_path, monkeypatch):
    tr.clear_translation_targets()
    import memdiver.core.image.adapters as adapters
    adapter = _FakeAdapter()
    monkeypatch.setattr(adapters, "adapter_for_view", lambda c, d: adapter)
    view = tmp_path / "v.mdview"
    view.write_text("{}")
    target = tr.translation_target(view, object(), None)
    assert target.index is target.index and adapter.run_calls == 1
    monkeypatch.setattr(tr, "TARGET_CACHE_SIZE", 2)
    for i in range(5):
        other = tmp_path / f"o{i}.mdview"
        other.write_text("{}")
        tr.translation_target(other, object(), None)
    assert len(tr._targets) <= 2


# -- coalesced paged walk == per-page walk -------------------------------------

def _per_page(image_ctx, layer, va, length):
    """The pre-coalescing reference: one physical_to_file call per page."""
    from volatility3.framework import exceptions
    from memdiver.core.image.adapters import _absent_entry
    out, cursor, end = [], va, va + length
    while cursor < end:
        try:
            pa, page_size, _ = layer._translate(cursor)
        except exceptions.InvalidAddressException:
            state, block_end = _absent_entry(layer, cursor)
            stop = min(block_end, end)
            out.append(tr.Fragment(cursor, stop - cursor, False, reason=tr._ABSENT_REASON[state]))
            cursor = stop
            continue
        stop = min((cursor // page_size + 1) * page_size, end)
        out.extend(tr._present_fragments(image_ctx, cursor, pa, stop - cursor, page_size))
        cursor = stop
    return out


def test_coalesced_walk_equals_the_per_page_walk():
    from tests import test_image_translate as t
    import tempfile
    tmp = Path(tempfile.mkdtemp())
    mem = t.PhysMemory()
    tables = t.PageTables(mem)
    base = 0x400000
    for i in range(6):                         # 6 contiguous pages, then a jump, then a hole
        tables.map4k(base + i * 0x1000, 0x200000 + i * 0x1000)
    tables.map4k(base + 6 * 0x1000, 0x900000)
    tables.map4k(base + 8 * 0x1000, 0x20000000)    # beyond the capture
    image = tmp / "p.lime"
    image.write_bytes(t._lime(mem.buf))
    ctx = t.ImageContext.build(image)
    from volatility3.framework.layers import intel
    name = "proc_coalesce"
    ctx.context.config[f"{name}.memory_layer"] = ctx.physical_layer
    ctx.context.config[f"{name}.page_map_offset"] = tables.root
    ctx.context.add_layer(intel.LinuxIntel32e(ctx.context, name, name))
    layer = ctx.context.layers[name]
    for va, length in [(base, 9 * 0x1000), (base + 0x800, 5 * 0x1000 + 17), (base + 5 * 0x1000 + 3, 0x2000),
                       (base, 1), (base + 7 * 0x1000, 0x1000)]:
        assert list(tr._paged_fragments(ctx, layer, va, length)) == _per_page(ctx, layer, va, length)
    calls = []
    real = tr.physical_to_file
    tr.physical_to_file = lambda *a: calls.append(a) or real(*a)
    try:
        list(tr._paged_fragments(ctx, layer, base, 6 * 0x1000))
    finally:
        tr.physical_to_file = real
    assert len([c for c in calls if c[1] == ctx.physical_layer]) == 1   # six pages, one stack walk
