from types import SimpleNamespace

from vol3plugins.linux import dmcrypt_text


def test_empty_report():
    report = dmcrypt_text.render([])
    assert "  Mappings:          0" in report
    assert "  Recovered keys:    0" in report
    assert "  Status:            none" in report
    assert not any(line.startswith("Exported:") for line in report)


def test_failed_and_unavailable_checks():
    device = SimpleNamespace(dm_name="dm-0", name="example", uuid="")
    verdict = SimpleNamespace(
        status="rejected", oracle="O2:fail", key=None,
        o2=("fail", "digest mismatch", 0x1000),
        o3=("n/a", "cipher page unavailable", ""),
    )
    record = dict(device=device, verdict=verdict, cfg=None, recovery=None,
                  begin=0, length=64, private=0x2000)
    report = dmcrypt_text.render([record])
    assert "  Status:            1 rejected" in report
    assert "  LUKS digest:       1 failed" in report
    assert "  Decryption checks: 1 unavailable" in report
    assert "  Key:            unavailable" in report
    assert "      Reason:     digest mismatch" in report
    assert "      Detail:     cipher page unavailable" in report


def test_footer_uses_committed_filename(monkeypatch):
    monkeypatch.setattr("sys.argv", ["vol", "--output-dir=out", "linux.dmcrypt"])
    report = dmcrypt_text.render([], "dmcrypt_dmsetup-1.txt")
    assert report[-1] == "Exported: dmsetup (out/dmcrypt_dmsetup-1.txt)"
