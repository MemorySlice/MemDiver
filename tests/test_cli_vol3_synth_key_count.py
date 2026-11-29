"""``memdiver vol3 synthesize`` key / dump counting (W6).

Several dumps passed as ONE argument (a quoted list, or an unquoted ``$VAR`` in zsh, which
does not word-split) reached the producer as one path, so a per-dump key file was refused
with "3 keys for 1 dumps" -- true for the arguments, but it hid the missing path. The CLI
now names the missing dump first, and a genuine count mismatch says what is expected.
No key is ever echoed. Synthetic only: the producer is stubbed.
"""

from __future__ import annotations

import pytest

from memdiver.core.service_errors import CapabilityError, ErrorCategory

KEYS = ["11" * 32, "22" * 32, "33" * 32]


def _run(argv):
    from memdiver.cli import _build_parser, _cmd_vol3
    return _cmd_vol3(_build_parser().parse_args(["vol3", "synthesize", *argv]))


@pytest.fixture
def producer(monkeypatch):
    """The stubbed producer: records the kwargs it was called with."""
    from memdiver.app import tools_pipeline
    seen = []

    def fake(**kwargs):
        seen.append(kwargs)
        return {"proven": False, "proven_hits": 0, "verdicts": [], "diagnostics": []}
    monkeypatch.setattr(tools_pipeline, "synthesize_vol3_plugin", fake)
    return seen


def _dumps(tmp_path, count):
    paths = []
    for i in range(count):
        path = tmp_path / f"dump {i}.msl"           # a space, as in real corpus paths
        path.write_bytes(b"\0")
        paths.append(str(path))
    return paths


def _key_file(tmp_path, keys):
    path = tmp_path / "keys.txt"
    path.write_text("\n".join(keys) + "\n", encoding="utf-8")
    return str(path)


def _argv(dumps, key_file, *extra):
    return [*dumps, "--name", "n", "--oracle-kind", "k", "--key-hex-file", key_file,
            "--locator", "pointer_path", *extra]


def _no_key(text):
    assert not any(k in text for k in KEYS)


def test_several_dumps_in_one_argument_name_the_missing_path(tmp_path, producer, capsys):
    joined = " ".join(_dumps(tmp_path, 3))             # what `memdiver ... $L` passes in zsh
    with pytest.raises(CapabilityError) as exc:
        _run(_argv([joined], _key_file(tmp_path, KEYS)))
    message = str(exc.value)
    assert exc.value.category == ErrorCategory.NOT_FOUND
    assert exc.value.code == "synth.vol3_plugin.cli_dump_not_found"
    assert message.startswith("File not found: ") and "one argument per dump" in message
    assert "3 keys" not in message and producer == []
    _no_key(message + capsys.readouterr().err)


def test_a_real_count_mismatch_says_what_is_expected(tmp_path, producer, capsys):
    with pytest.raises(CapabilityError) as exc:
        _run(_argv(_dumps(tmp_path, 1), _key_file(tmp_path, KEYS)))
    assert exc.value.category == ErrorCategory.INVALID_INPUT
    assert str(exc.value) == ("--key-hex-file holds 3 keys for 1 dump(s): give one key for "
                              "all dumps, or one per dump in dump order (one per line)")
    assert producer == []
    _no_key(str(exc.value) + capsys.readouterr().err)


def test_repeated_key_hex_mismatch_names_the_flag(tmp_path, producer):
    dumps = _dumps(tmp_path, 1)
    with pytest.raises(CapabilityError) as exc:
        _run([*dumps, "--name", "n", "--oracle-kind", "k", "--key-hex", KEYS[0],
              "--key-hex", KEYS[1]])
    assert str(exc.value).startswith("--key-hex is given 2 keys for 1 dump(s)")


def test_a_missing_dump_without_whitespace_has_no_quoting_hint(tmp_path, producer):
    with pytest.raises(CapabilityError) as exc:
        _run(_argv([str(tmp_path / "gone.msl")], _key_file(tmp_path, KEYS[:2])))
    assert str(exc.value) == f"File not found: {tmp_path / 'gone.msl'}"


def test_one_key_for_one_dump_is_forwarded_as_one_key(tmp_path, producer):
    dumps = _dumps(tmp_path, 1)
    assert _run(_argv(dumps, _key_file(tmp_path, KEYS[:1]), "--no-verify")) == 0
    assert producer[0]["key_hex"] == KEYS[0] and producer[0]["dump_paths"] == dumps
    assert producer[0]["locator"] == "pointer_path"


@pytest.mark.parametrize("count", [1, 3])
def test_one_key_per_dump_and_one_key_for_all_are_forwarded(tmp_path, producer, count):
    dumps = _dumps(tmp_path, 3)
    assert _run(_argv(dumps, _key_file(tmp_path, KEYS[:count]), "--no-verify")) == 0
    assert producer[0]["key_hex"] == (KEYS[0] if count == 1 else KEYS)
