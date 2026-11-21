"""The frame walk shared by the thread-root learner and synthesized plugins (synthetic stacks).

``engine.thread_frames`` holds the ONLY copy of the walk: the learner imports it and
``architect.vol3_recipe.thread_runtime_source`` inlines the block between its markers into
the plugin. These tests pin the walk (x86_64 ``rbp`` and arm64 ``x29`` chains, a broken
chain, recursion, an out-of-stack frame pointer), the owner rule per architecture, the
dead-stack refusal, the register decoding, and that the inlined block is self-contained,
Python 3.8 clean and identical to the module's functions.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from memdiver.engine import thread_frames as tf

STACK, END = 0x7FFF_0000_0000, 0x7FFF_0000_4000
SP = STACK + 0x1000


def _bytes_reader(words):
    """``read_bytes(address, length)`` over ``{address: qword}`` (``None``: any qword missing)."""
    def read_bytes(address, length):
        values = [words.get(address + offset) for offset in range(0, length, 8)]
        if any(value is None for value in values):
            return None
        return b"".join(value.to_bytes(8, "little") for value in values)
    return read_bytes


def _reader(words):
    """``read_record`` over ``{address: value}`` (anything else unreadable)."""
    return tf.record_reader(_bytes_reader(words))


def _chain(*records):
    """``{address: value}`` of a frame-record chain ``[(record, saved, ret), ...]``."""
    words = {}
    for record, saved, ret in records:
        words[record], words[record + 8] = saved, ret
    return words


def test_the_walk_follows_the_chain_innermost_first_and_stops_at_its_end():
    words = _chain((SP + 0x40, SP + 0x100, 0x1111), (SP + 0x100, SP + 0x300, 0x2222),
                   (SP + 0x300, 0, 0x3333))
    assert tf.walk_frame_records(_reader(words), SP + 0x40, SP, END) == [
        (SP + 0x40, 0x1111), (SP + 0x100, 0x2222), (SP + 0x300, 0x3333)]


@pytest.mark.parametrize("saved", [SP + 0x40, SP + 0x20], ids=["recursion-loop", "shrinking"])
def test_a_saved_frame_pointer_that_does_not_grow_ends_the_walk(saved):
    words = _chain((SP + 0x40, saved, 0x1111))
    assert tf.walk_frame_records(_reader(words), SP + 0x40, SP, END) == [(SP + 0x40, 0x1111)]


def test_a_frame_pointer_outside_the_live_stack_or_unreadable_ends_the_walk():
    words = _chain((SP + 0x40, END + 0x10, 0x1111))
    assert tf.walk_frame_records(_reader(words), SP + 0x40, SP, END) == [(SP + 0x40, 0x1111)]
    assert tf.walk_frame_records(_reader(words), SP - 0x10, SP, END) == []   # below SP
    assert tf.walk_frame_records(_reader({}), SP + 0x40, SP, END) == []      # unreadable
    assert tf.walk_frame_records(_reader(words), 0, SP, END) == []


def test_the_walk_is_bounded():
    words = _chain(*[(SP + 0x10 * i, SP + 0x10 * (i + 1), 0x1000 + i) for i in range(64)])
    assert len(tf.walk_frame_records(_reader(words), SP, SP, END, max_frames=5)) == 5


def test_recursive_frames_with_one_return_address_each_give_a_slot():
    """A recursive function: every frame has the same return address -> one slot per frame."""
    words = _chain((SP + 0x40, SP + 0x80, 0xAAAA), (SP + 0x80, SP + 0xC0, 0xAAAA),
                   (SP + 0xC0, 0, 0xBBBB))
    records = tf.walk_frame_records(_reader(words), SP + 0x40, SP, END)
    slots = tf.thread_anchor_slots(records, SP, END, "arm64", "frame", 0x18, {0xAAAA})
    assert slots == [SP + 0x58, SP + 0x98]


def test_owner_is_the_nearest_record_below_on_arm64_and_above_on_x86_64():
    records = [(SP + 0x40, 0x1111), (SP + 0x100, 0x2222)]
    assert tf.frame_owner(records, SP + 0x60, "arm64") == (SP + 0x40, 0x1111)
    assert tf.frame_owner(records, SP + 0x60, "x86_64") == (SP + 0x100, 0x2222)
    assert tf.frame_owner(records, SP + 0x20, "arm64") is None
    assert tf.frame_owner(records, SP + 0x200, "x86_64") is None


def test_a_frame_slot_must_belong_to_its_record_and_be_live():
    records = [(SP + 0x40, 0x1111), (SP + 0x60, 0x2222)]
    # +0x30 from the first record lies in the second record's frame (arm64): not the anchor's.
    assert tf.thread_anchor_slots(records, SP, END, "arm64", "frame", 0x30, {0x1111}) == []
    assert tf.thread_anchor_slots(records, SP, END, "arm64", "frame", 0x10, {0x1111}) == [
        SP + 0x50]
    # x86_64: locals below rbp belong to that record.
    assert tf.thread_anchor_slots(records, SP, END, "x86_64", "frame", -0x18, {0x2222}) == [
        SP + 0x48]
    # a slot below SP is dead stack, never a root.
    assert tf.thread_anchor_slots(records, SP + 0x50, END, "x86_64", "frame", -0x18,
                                  {0x2222}) == []
    assert tf.thread_anchor_slots([], SP, END, "x86_64", "sp", 0x28, set()) == [SP + 0x28]
    assert tf.thread_anchor_slots([], SP, END, "x86_64", "sp", -0x8, set()) == []
    assert tf.thread_anchor_slots([], SP, END, "x86_64", "sp", END - SP, set()) == []


def _reg(name, value, flags=0):
    return SimpleNamespace(name=name, flags=flags, value=value.to_bytes(8, "little"))


def test_registers_are_picked_by_role_then_by_name():
    by_role = [_reg("x29", 0x20, tf.THREAD_ROLE_FP), _reg("sp", 0x10, tf.THREAD_ROLE_SP)]
    assert tf.thread_registers(by_role) == (0x10, 0x20, "arm64")
    by_name = [_reg("rsp", 0x30), _reg("rbp", 0x40), _reg("rip", 0x50)]
    assert tf.thread_registers(by_name) == (0x30, 0x40, "x86_64")
    assert tf.thread_registers([_reg("esp", 1), _reg("ebp", 2)]) is None   # unsupported
    assert tf.thread_registers([_reg("rsp", 1)]) is None


def test_a_record_is_one_read_and_unreadable_when_either_half_is():
    calls = []

    def read_bytes(address, length):
        calls.append((address, length))
        return _bytes_reader(_chain((SP, SP + 0x40, 0x1111)))(address, length)
    read_record = tf.record_reader(read_bytes)
    assert read_record(SP) == (SP + 0x40, 0x1111) and calls == [(SP, tf.THREAD_RECORD_SIZE)]
    assert read_record(SP + 8) is None                      # the return half is missing
    assert tf.record_reader(lambda a, n: b"\x00" * 8)(SP) is None   # a short read


def test_threads_from_registers_keeps_every_arch_and_each_index():
    words = _chain((SP + 0x40, 0, 0x1111))
    entries = [((SP, SP + 0x40, "x86_64"), False), (None, True), ((0x5000, 0, "x86_64"), False),
               ((SP, 0, "arm64"), False)]
    threads = tf.threads_from_registers(entries, [(STACK, END)], _reader(words))
    assert threads == [(0, SP, STACK, END, "x86_64", [(SP + 0x40, 0x1111)], False),
                       (3, SP, STACK, END, "arm64", [], False)]


def _context(flags, sp=SP):
    return SimpleNamespace(flags=flags, registers=[
        SimpleNamespace(name="rsp", flags=tf.THREAD_ROLE_SP, value=sp.to_bytes(8, "little")),
        SimpleNamespace(name="rbp", flags=tf.THREAD_ROLE_FP, value=(0).to_bytes(8, "little"))])


def test_context_entries_keep_malformed_blocks_in_place_and_main_is_the_current_flag():
    malformed = SimpleNamespace(payload=b"")                    # an MslGenericBlock
    entries = tf.thread_context_entries([malformed, _context(0), _context(0x5)])
    assert entries == [(None, False), ((SP, 0, "x86_64"), False), ((SP, 0, "x86_64"), True)]
    threads = tf.threads_from_registers(entries, [(STACK, END)], _reader({}))
    assert [(t[0], t[6]) for t in threads] == [(1, False), (2, True)]


def test_a_thread_list_without_a_current_flag_has_no_main_thread():
    entries = tf.thread_context_entries([_context(0), SimpleNamespace(registers=[])])
    assert [main for _registers, main in entries] == [False, False]


def test_thread_stack_is_the_mapping_holding_sp():
    spans = [(0x1000, 0x2000), (STACK, END)]
    assert tf.thread_stack(spans, SP) == (STACK, END)
    assert tf.thread_stack(spans, 0x3000) is None


def test_the_inlined_block_is_self_contained_py38_clean_and_the_same_code():
    from tests.test_vol3plugins_import_rules import py38_violations

    block = tf.runtime_source()
    assert "import" not in block and py38_violations(block) == []
    namespace: dict = {}
    exec(compile(block, "<thread runtime>", "exec"), namespace)
    for name in ("thread_registers", "thread_context_entries", "thread_stack", "record_reader",
                 "walk_frame_records", "threads_from_registers", "frame_owner",
                 "thread_anchor_slots"):
        assert namespace[name].__code__.co_code == getattr(tf, name).__code__.co_code
    words = _chain((SP + 0x40, 0, 0x1111))
    assert namespace["walk_frame_records"](_reader(words), SP + 0x40, SP, END) == [
        (SP + 0x40, 0x1111)]


def test_a_rendered_thread_plugin_carries_the_block_verbatim():
    from memdiver.architect import vol3_recipe as vr

    path = {"label": "k", "root": "thread", "anchor": "sp", "slot_offset": 8, "root_offset": 0,
            "hops": [], "final_offset": 0, "arch": "x86_64", "path": "thread[sp]+0x8"}
    recipe = vr.PluginRecipe(name="memdiver_thread_block", class_name="MemDiverThreadBlock",
                             description="t", locators=(vr.Locator("pointer_path",
                                                                   {"paths": [path]}),),
                             decoder=vr.Decoder(0, 16))
    from memdiver.core.image import thread_regs

    rendered = vr.render(recipe)
    pt_regs_block = tf.marked_block(thread_regs.__file__, thread_regs.PT_REGS_RUNTIME_BEGIN,
                                    thread_regs.PT_REGS_RUNTIME_END)
    assert tf.runtime_source() in rendered and pt_regs_block.rstrip() in rendered


def test_the_pt_regs_block_is_self_contained_py38_clean_and_the_extractors_code():
    """``core.image.thread_regs``' block is the ONLY copy of the pt_regs layout, THREAD_SIZE
    probe, user-mode test, stack masking and thread-group walk; plugins inline it."""
    from memdiver.core.image import thread_regs
    from tests.test_vol3plugins_import_rules import py38_violations

    block = tf.marked_block(thread_regs.__file__, thread_regs.PT_REGS_RUNTIME_BEGIN,
                            thread_regs.PT_REGS_RUNTIME_END)
    assert "import" not in block and py38_violations(block) == []
    namespace: dict = {}
    exec(compile(block, "<pt_regs runtime>", "exec"), namespace)
    names = ("linux_is_x86_64", "linux_pt_reg", "linux_is_user_mode", "linux_pt_regs_at",
             "linux_user_pt_regs", "linux_stack_base", "linux_thread_group",
             "linux_thread_pt_regs")
    for name in names:
        assert namespace[name].__code__.co_code == getattr(thread_regs, name).__code__.co_code
    assert namespace["LINUX_PT_REGS_SIZE"] == 168 and namespace["LINUX_THREAD_SIZES"] == (
        16384, 32768)

