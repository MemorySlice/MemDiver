"""``suggest_format_oracle`` on an ``.mdview`` of a gocryptfs daemon uses the image's page cache."""

from __future__ import annotations

from memdiver.app import image_vault_sample, oracle_autoconfig
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind


def _view(tmp_path, kind=ViewKind.PROCESS):
    (tmp_path / "img.lime").write_bytes(b"\0" * 16)
    (tmp_path / "k.isf.json").write_text("{}")
    pid = 42 if kind is ViewKind.PROCESS else None
    profile = ProfileRef(str(tmp_path / "k.isf.json")) if kind is ViewKind.PROCESS else None
    return ViewDescriptor(str(tmp_path / "img.lime"), "0" * 64, kind, pid=pid,
                          profile=profile).write(tmp_path / "v.mdview")


def _fake_helper(monkeypatch, sample, meta):
    calls = []

    def fake(image, isf, pid, kind, **kw):
        calls.append((image.name, isf.name, pid, kind, kw["out_dir"], kw["cache_path"]))
        return sample, meta

    monkeypatch.setattr(image_vault_sample, "vault_sample_from_image", fake)
    return calls


def test_gocryptfs_process_view_gets_the_page_cache_sample(tmp_path, monkeypatch):
    vault = tmp_path / "vault"
    meta = {"ok": True, "path": "/c/f", "inode": "0x1", "resident_pages": 1, "vol": "V",
            "commands": ["vol x"], "metadata_files": ["gocryptfs.conf"], "cipher_dir_source": "mountinfo"}
    calls = _fake_helper(monkeypatch, vault, meta)
    suggestion, reason = oracle_autoconfig.suggest_format_oracle(_view(tmp_path), work_dir=tmp_path / "w")
    assert (suggestion.kind, suggestion.signal, suggestion.sample_path) == (
        "gocryptfs-gcm", "image_page_cache", str(vault))
    assert "pid 42" in reason and "/c/f" in reason and suggestion.params["image_vault"]["inode"] == "0x1"
    assert calls == [("img.lime", "k.isf.json", 42, "gocryptfs", tmp_path / "w" / "image_vault",
                      tmp_path / "w" / "volcache")]


def test_no_resident_vault_falls_through_with_the_coded_reason(tmp_path, monkeypatch):
    _fake_helper(monkeypatch, None, {"reason": "vault.not_a_daemon", "detail": "pid 42 is sshd"})
    suggestion, reason = oracle_autoconfig.suggest_format_oracle(_view(tmp_path))
    assert suggestion is None and "vault.not_a_daemon" in reason


def test_image_sample_false_never_runs_vol(tmp_path, monkeypatch):
    calls = _fake_helper(monkeypatch, None, {})
    suggestion, _ = oracle_autoconfig.suggest_format_oracle(_view(tmp_path), image_sample=False)
    assert suggestion is None and calls == []


def test_non_process_view_and_plain_files_are_not_asked(tmp_path, monkeypatch):
    calls = _fake_helper(monkeypatch, None, {})
    oracle_autoconfig.suggest_format_oracle(_view(tmp_path, ViewKind.PHYSICAL))
    plain = tmp_path / "x.bin"
    plain.write_bytes(b"x")
    oracle_autoconfig.suggest_format_oracle(plain)
    assert calls == []
