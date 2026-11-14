"""Unit tests for ``app.image_vault_sample`` with a fake vol runner (no vol, no image)."""

from __future__ import annotations

from pathlib import Path

import pytest

from memdiver.app import image_vault_sample as ivs
from memdiver.app.image_vault_sample import vault_sample_from_image

CIPHER = "/var/lib/vault/cipher_1"
MOUNT = "/mnt/m1"
ARGV = f"/usr/bin/gocryptfs -fg -notifypid=1 -passfile /p {CIPHER} {MOUNT}"


def _file(name, inode, size=79, cached=1, pages=1, kind="REG"):
    return {"FilePath": f"{CIPHER}/{name}", "FileType": kind, "InodeAddr": inode,
            "InodePages": pages, "CachedPages": cached, "InodeSize": size}


class FakeVol:
    """Answers psaux / mountinfo / Files / InodePages; records every call."""

    def __init__(self, *, ps=None, mounts=None, files=None, page_index=0):
        self.ps = [{"PID": 7, "COMM": "gocryptfs", "ARGS": ARGV}] if ps is None else ps
        self.mounts = ([{"FSTYPE": "fuse.gocryptfs", "MOUNT_POINT": MOUNT, "MOUNT_SRC": CIPHER}]
                       if mounts is None else mounts)
        self.files = ([_file("gocryptfs.conf", 0x10, 385), _file("gocryptfs.diriv", 0x11, 16),
                       _file("big", 0x12, 9000), _file("small", 0x13)] if files is None else files)
        self.page_index = page_index
        self.calls = []
        self.framework = "Volatility 3 Framework FAKE"

    def __call__(self, plugin, args, out):
        self.calls.append((plugin, tuple(args)))
        if plugin == "linux.psaux":
            return self.ps, "vol psaux"
        if plugin == "linux.mountinfo":
            return self.mounts, "vol mountinfo"
        if plugin == "linux.pagecache.Files":
            return self.files, "vol files"
        inode = int(args[1], 16)
        (out / f"inode_{inode:#x}.dmp").write_bytes(b"data-%x" % inode)
        return [{"Index": self.page_index}], f"vol inodepages {args[1]}"


def _sample(tmp_path, fake, pid=7, **kw):
    return vault_sample_from_image("img.lime", "x.isf.json", pid, out_dir=tmp_path / "o",
                                   cache_path=tmp_path / "c", runner=fake, **kw)


def test_resident_file_is_dumped_beside_the_conf(tmp_path):
    sample, meta = _sample(tmp_path, FakeVol())
    assert meta["ok"] and meta["cipher_dir_source"] == "mountinfo" and meta["cipher_dir"] == CIPHER
    assert (meta["file"], meta["inode"], meta["resident_pages"]) == ("small", "0x13", 1)
    assert meta["path"] == f"{CIPHER}/small" and meta["metadata_files"] == ["gocryptfs.conf"]
    assert meta["vol"] == "Volatility 3 Framework FAKE" and len(meta["commands"]) == 5
    assert sorted(p.name for p in sample.iterdir()) == ["gocryptfs.conf", "small"]
    assert (sample / "small").read_bytes() == b"data-13"


def test_metadata_files_are_never_the_ciphertext_sample(tmp_path):
    fake = FakeVol(files=[_file("gocryptfs.conf", 1), _file("gocryptfs.diriv", 2)])
    sample, meta = _sample(tmp_path, fake)
    assert sample is None and meta["reason"] == "vault.nothing_resident"


def test_partially_cached_or_directory_rows_are_not_resident(tmp_path):
    fake = FakeVol(files=[_file("a", 1, cached=0), _file("b", 2, cached=1, pages=17),
                          _file("d", 3, kind="DIR"), _file("outside", 4)])
    fake.files[-1]["FilePath"] = "/elsewhere/outside"
    sample, meta = _sample(tmp_path, fake)
    assert sample is None and meta["reason"] == "vault.nothing_resident"
    assert not [c for c in fake.calls if c[0] == "linux.pagecache.InodePages"]


def test_missing_page_zero_is_not_resident(tmp_path):
    sample, meta = _sample(tmp_path, FakeVol(page_index=1))
    assert sample is None and meta["reason"] == "vault.nothing_resident"


def test_argv_is_the_fallback_when_no_mount_matches(tmp_path):
    sample, meta = _sample(tmp_path, FakeVol(mounts=[]))
    assert meta["ok"] and meta["cipher_dir_source"] == "argv" and meta["cipher_dir"] == CIPHER


def test_sole_fuse_mount_is_used_when_the_pid_is_not_in_psaux(tmp_path):
    sample, meta = _sample(tmp_path, FakeVol(ps=[]), pid=99)
    assert meta["ok"] and meta["cipher_dir_source"] == "mountinfo"


def test_no_pid_and_no_single_mount_is_not_found(tmp_path):
    mounts = [{"FSTYPE": "fuse.gocryptfs", "MOUNT_POINT": f"/m{i}", "MOUNT_SRC": f"/c{i}"} for i in (1, 2)]
    sample, meta = _sample(tmp_path, FakeVol(ps=[], mounts=mounts), pid=99)
    assert sample is None and meta["reason"] == "vault.not_found"


def test_a_non_gocryptfs_pid_is_not_a_daemon(tmp_path):
    ps = [{"PID": 7, "COMM": "sshd", "ARGS": "/usr/sbin/sshd -D"}]
    sample, meta = _sample(tmp_path, FakeVol(ps=ps))
    assert sample is None and meta["reason"] == "vault.not_a_daemon"


def test_unsupported_kind_is_coded_not_raised(tmp_path):
    sample, meta = _sample(tmp_path, FakeVol(), kind="luks")
    assert sample is None and meta["reason"] == "vault.unsupported_kind"


def test_a_vol_failure_never_raises(tmp_path):
    def boom(plugin, args, out):
        raise RuntimeError("vol exited 1")

    sample, meta = _sample(tmp_path, boom)
    assert sample is None and meta["reason"] == "vault.vol_failed" and "exited 1" in meta["detail"]


def test_inode_addresses_may_be_text_or_numbers(tmp_path):
    fake = FakeVol(files=[_file("c", "0x13431ac7781e628")])
    sample, meta = _sample(tmp_path, fake)
    assert meta["ok"] and meta["inode"] == "0x13431ac7781e628"


def test_real_runner_passes_the_repo_plugin_dir_and_a_private_cache(tmp_path, monkeypatch):
    """LA57: stock vol lists 0 pagecache rows, so ``-p vol3plugins`` must be on every run."""
    from memdiver.engine import vol3_subproc

    seen = []
    launcher = vol3_subproc.Vol3Launcher(argv=("vol",), cwd=tmp_path, python=None, source="test")

    def fake_run_vol(launcher, spec, *, timeout, stdout_cap=None, **_):
        seen.append(spec)
        return vol3_subproc.VolRun(argv=tuple(spec.argv(launcher)), returncode=0, rows=[],
                                   stderr_tail="", framework="Volatility 3 Framework X")

    monkeypatch.setattr(vol3_subproc, "run_vol", fake_run_vol)
    monkeypatch.setattr(vol3_subproc, "resolve_launcher",
                        lambda **_: launcher)
    isf = tmp_path / "k.isf.json"
    isf.write_text("{}")
    sample, meta = vault_sample_from_image(tmp_path / "i.lime", isf, 7, out_dir=tmp_path / "o",
                                           cache_path=tmp_path / "cache")
    assert sample is None and meta["reason"] == "vault.not_found"
    assert {s.plugin for s in seen} == {"linux.psaux", "linux.mountinfo"}
    for spec in seen:
        assert [Path(d).name for d in spec.plugin_dirs] == ["vol3plugins"]
        assert spec.cache_path == str(tmp_path / "cache") and (tmp_path / "cache").is_dir()
        assert [Path(d).name for d in spec.symbol_dirs] == ["sym"]
        assert "-p" in spec.argv(launcher)


def test_kind_table_is_the_extension_point():
    spec = ivs.VAULT_KINDS["gocryptfs"]
    assert (spec.fstype, spec.daemon) == ("fuse.gocryptfs", "gocryptfs")
    assert "gocryptfs.diriv" in spec.skip_names and spec.keep_names == ("gocryptfs.conf",)
