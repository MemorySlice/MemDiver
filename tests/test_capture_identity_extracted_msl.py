"""R4: an image-extracted ``.msl`` and the ``.mdview`` of the same (image, pid) are ONE capture.

``engine.artifact_validation.capture_identity`` reads ``image_sha256`` + ``pid``
back from the IMPORT_PROVENANCE note ``msl.image_extract`` writes; a native
``.msl`` (and an encrypted or foreign one) keeps its ``("path", ...)`` identity.
The recipe provenance of a native capture stays byte-identical; an
image-derived capture gains a ``capture`` field.
"""

from __future__ import annotations

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.engine import artifact_validation as av
from memdiver.msl.writer import MslWriter

SHA = "ab" * 32
NOTE = f"physical-image extraction; image_sha256={SHA}; pid=4242; comm=victim; dtb=0x1234000"


def _msl(path, note=None, tool="memdiver", imported=True):
    writer = MslWriter(path, imported=imported)
    writer.add_memory_region(0x1000, b"\xAA" * 4096)
    if note is not None:
        writer.add_import_provenance(source_format=0xFFFF, tool_name=tool,
                                     orig_file_size=4096, note=note)
    writer.add_end_of_capture()
    writer.write()
    return path


def _view(path, pid=4242, sha=SHA):
    desc = ViewDescriptor("image.lime", sha, ViewKind.PROCESS, pid=pid,
                          profile=ProfileRef("image.isf.json"))
    return desc.write(path)


# ----------------------------------------------------------------- note parsing

def test_parse_extract_note_reads_sha_and_pid():
    assert av.parse_extract_note(NOTE) == (SHA, 4242)


@pytest.mark.parametrize("note", [
    "physical-image extraction; pid=1",                       # no image sha
    f"physical-image extraction; image_sha256={SHA}",         # no pid
    f"physical-image extraction; image_sha256={SHA}; pid=x",  # pid not a number
    "",
])
def test_parse_extract_note_without_both_fields_is_none(note):
    assert av.parse_extract_note(note) is None


def test_parse_extract_note_first_value_wins_and_sha_is_lowercased():
    note = f"physical-image extraction; image_sha256={'AB' * 32}; pid=7; pid=8"
    assert av.parse_extract_note(note) == (SHA, 7)


# ----------------------------------------------------------------- identity union

def test_extracted_msl_equals_the_mdview_of_the_same_image_and_pid(tmp_path):
    msl = _msl(tmp_path / "p.msl", NOTE)
    view = _view(tmp_path / "p.mdview")
    assert av.capture_identity(str(msl)) == ("view", SHA, "process", 4242)
    assert av.capture_identity(str(msl)) == av.capture_identity(str(view))


def test_extracted_msl_of_another_pid_is_another_capture(tmp_path):
    msl = _msl(tmp_path / "p.msl", NOTE)
    assert av.capture_identity(str(msl)) != av.capture_identity(str(_view(tmp_path / "o.mdview",
                                                                          pid=11)))


@pytest.mark.parametrize("note, tool, imported", [
    (None, "memdiver", False),                 # native capture: no provenance at all
    ("Imported from x.core", "memdiver", True),  # an ELF-core import, not an image extraction
    (NOTE, "othertool", True),                 # the marker from a foreign writer
])
def test_other_msl_keeps_its_path_identity(tmp_path, note, tool, imported):
    msl = _msl(tmp_path / "n.msl", note, tool, imported)
    assert av.capture_identity(str(msl)) == ("path", str(msl.resolve()))


def test_unreadable_or_truncated_msl_keeps_its_path_identity(tmp_path):
    bad = tmp_path / "bad.msl"
    bad.write_bytes(b"MEMSLICE" + b"\x01" * 4)
    assert av.capture_identity(str(bad)) == ("path", str(bad.resolve()))
    assert av.extracted_msl_origin(tmp_path / "missing.msl") is None


def test_native_msl_is_never_opened(tmp_path, monkeypatch):
    from memdiver.msl import reader

    msl = _msl(tmp_path / "n.msl", None, imported=False)
    monkeypatch.setattr(reader.MslReader, "open", lambda self: pytest.fail("opened"))
    assert av.capture_identity(str(msl))[0] == "path"


def test_validation_record_catches_an_extracted_msl_of_a_learned_view(tmp_path):
    msl = _msl(tmp_path / "p.msl", NOTE)
    view = _view(tmp_path / "p.mdview")
    result = av.HeldOutResult(capture=str(msl), expected=1, true_positives=1,
                              false_positives=0, false_negatives=0)
    with pytest.raises(ValueError, match="used for learning"):
        av.validation_record([str(view)], [result], {str(msl): 1})


def test_is_held_out_needs_a_known_identity():
    learned = {av.process_capture_identity(SHA, 1)}
    assert av.is_held_out(av.process_capture_identity(SHA, 2), learned) is True
    assert av.is_held_out(av.process_capture_identity(SHA, 1), learned) is False
    assert av.is_held_out(None, learned) is False


# ----------------------------------------------------------------- recipe provenance

def test_native_provenance_entry_is_byte_identical(tmp_path):
    raw = tmp_path / "dump.bin"
    raw.write_bytes(b"\0" * 64)
    assert vr._provenance_dump(str(raw), "d" * 64, [1, 2]) == {
        "name": "dump.bin", "sha256": "d" * 64, "offsets": [1, 2]}
    msl = _msl(tmp_path / "n.msl", None, imported=False)
    assert list(vr._provenance_dump(str(msl), "e", [])) == ["name", "sha256", "offsets"]


def test_view_provenance_records_the_capture_identity(tmp_path):
    view = _view(tmp_path / "v.mdview")
    entry = vr._provenance_dump(str(view), "f" * 64, [8])
    assert entry["sha256"] == "f" * 64  # the descriptor digest is kept
    assert entry["capture"] == {"kind": "view", "image_sha256": SHA, "view": "process",
                                "pid": 4242}


def test_extracted_msl_provenance_records_the_same_capture(tmp_path):
    entry = vr._provenance_dump(str(_msl(tmp_path / "p.msl", NOTE)), "0" * 64, [])
    assert entry["capture"] == {"kind": "view", "image_sha256": SHA, "view": "process",
                                "pid": 4242}


def test_view_without_image_sha_never_records_a_path(tmp_path):
    view = _view(tmp_path / "v.mdview", sha="")
    capture = vr._provenance_dump(str(view), "0" * 64, [])["capture"]
    assert capture["image_sha256"] is None
    assert str(tmp_path) not in repr(capture)


def test_big_endian_header_is_no_extracted_capture(tmp_path):
    """The header peek reads the flags little-endian; that is safe because MslReader REJECTS
    any endianness byte other than 0x01 (spec v1.1 section 3.1), so a big-endian file is
    never an extracted capture whatever its flags (pinned for the review finding)."""
    import struct

    from memdiver.msl.reader import MslParseError, MslReader
    path = _msl(tmp_path / "be.msl", NOTE)
    data = bytearray(path.read_bytes())
    flags = struct.unpack_from("<I", data, 0x0C)[0]
    data[8] = 0x02
    struct.pack_into(">I", data, 0x0C, flags)
    path.write_bytes(bytes(data))
    assert av.extracted_msl_origin(path) is None
    assert av.capture_identity(str(path))[0] == "path"
    with pytest.raises(MslParseError):
        with MslReader(path) as reader:
            assert reader.file_header is None  # never reached: open() raises
