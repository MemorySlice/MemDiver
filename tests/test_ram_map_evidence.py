"""RAM map evidence uses captured bytes and positive allocator evidence."""
from memdiver.core.image.ram_map_evidence import entropy


def test_entropy_counts_only_captured_segments():
    assert entropy([]) == {"sample_bytes": 0, "bits_per_byte": None}
    assert entropy([{"bytes": "0000"}, {"bytes": "ffff"}]) == {
        "sample_bytes": 4, "bits_per_byte": 1.0,
    }


def test_buddy_head_requires_backlink_and_covers_its_whole_block(monkeypatch):
    from types import SimpleNamespace as Obj

    from memdiver.core.image.ram_map_evidence import _free_blocks
    from memdiver.vol3plugins.linux import kernel_common

    monkeypatch.setattr(kernel_common, "isf_offset", lambda *_: 16)
    empty_area = Obj(free_list=[])
    area = Obj(free_list=[Obj(vol=Obj(offset=0x1000))])
    node = Obj(vol=Obj(offset=0x3000), node_zones=[Obj(free_area=[empty_area, area])])
    kernel = Obj(has_symbol=lambda name: name == "contig_page_data", object_from_symbol=lambda _: node)
    pointers = {0x1000: 0x2010, 0x2010: 0x1000, 0x2018: 0x1000}
    reader = Obj(ptr=pointers.get, pointer_size=8)
    to_phys = {0x2000: 0x8000}.get
    assert _free_blocks(kernel, reader, to_phys, 0x9000) == {
        "start": "0x8000", "length": 8192, "order": 1, "source": "Linux zone buddy free list",
    }
    pointers[0x2018] = 0x3000
    assert _free_blocks(kernel, reader, to_phys, 0x9000) is None
