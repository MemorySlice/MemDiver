"""I1b: ``--dump-packets DIR`` / ``--dump-pcap FILE`` on ``linux.wireguard``,
``memdiver.wireguard_go`` and ``memdiver.ssh`` (``vol3plugins/linux/packet_dump.py``,
``memdiver/ssh_packets.py``, ``memdiver/wireguard_go_packets.py``).

Pinned: both options exist on all three plugins, optional and default off; without them no
row is added and nothing is written; only packets whose tag verified under a PROVEN key are
exported; refusals (an existing export, an existing pcap) are rows, never tracebacks; no key
byte (raw or hex) reaches an export file; the real key / session times are read from the
anchored fields with their clock, source and conversion.
"""
import json
import struct
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")
pytest.importorskip("cryptography")

from memdiver.vol3plugins.linux import packet_dump, packet_records  # noqa: E402
from memdiver.vol3plugins.linux import wireguard as wg  # noqa: E402
from memdiver.vol3plugins.linux.secrets import packet_export  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh as ssh_plugin  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh_engine as E  # noqa: E402
from memdiver.vol3plugins.memdiver import ssh_packets  # noqa: E402
from memdiver.vol3plugins.memdiver import wireguard_go as wggo_plugin  # noqa: E402
from memdiver.vol3plugins.memdiver import wireguard_go_engine as GE  # noqa: E402
from memdiver.vol3plugins.memdiver import wireguard_go_packets  # noqa: E402
from tests import _ssh_chacha_fixtures as F  # noqa: E402
from tests import test_vol3plugins_linux_wireguard as K  # noqa: E402
from tests import test_vol3plugins_memdiver_ssh_chacha as S  # noqa: E402
from tests import test_vol3plugins_memdiver_wireguard_go as G  # noqa: E402
from tests.test_vol3plugins_import_rules import py38_violations  # noqa: E402

PLUGINS = (wg.WireGuard, wggo_plugin.WireGuardGo, ssh_plugin.SSHKeys)
OFFS_REAL = 1794484738776000000          # v2b tk_core.timekeeper.offs_real (ns)


def _files_blob(*paths):
    blobs = []
    for path in paths:
        path = Path(path)
        for item in ([path] if path.is_file() else sorted(path.iterdir())):
            blobs.append(item.read_bytes())
    return blobs


def _assert_no_key_bytes(keys, *paths):
    F.assert_no_key_bytes(_files_blob(*paths), keys)


# --------------------------------------------------------------------------- options


@pytest.mark.parametrize("plugin", PLUGINS, ids=lambda p: p.__name__)
def test_both_options_are_optional_string_paths_on_every_plugin(plugin):
    found = {r.name: r for r in plugin.get_requirements()
             if r.name in (packet_dump.DUMP_PACKETS, packet_dump.DUMP_PCAP)}
    assert set(found) == {"dump_packets", "dump_pcap"}
    for requirement in found.values():
        assert type(requirement).__name__ == "StringRequirement"
        assert requirement.optional and requirement.default is None


def test_default_off_requests_nothing():
    assert not packet_dump.requested({})
    assert not packet_dump.requested({"dump_packets": None, "dump_pcap": ""})
    assert packet_dump.requested({"dump_pcap": "x.pcapng"})
    assert packet_dump.write({}, [], {}) == []


def test_refusals_are_rows_not_tracebacks(tmp_path):
    out, pcap = tmp_path / "out", tmp_path / "p.pcapng"
    config = {"dump_packets": str(out), "dump_pcap": str(pcap)}
    first = packet_dump.write(config, [], {})
    assert [(s["option"], s["status"], s["packets"]) for s in first] == [
        ("--dump-packets", "written", 0), ("--dump-pcap", "written", 0)]
    again = packet_dump.write(config, [], {})
    assert [s["status"] for s in again] == ["refused", "refused"]
    assert "refusing to overwrite" in again[0]["reason"] and "exists" in again[1]["reason"]
    assert packet_dump.detail(again[1]).startswith("--dump-pcap refused: 0 tag-verified")
    assert "never a verification input" in packet_dump.detail(first[0])


def test_both_options_share_one_entry_computation(tmp_path, monkeypatch):
    calls = []
    real = packet_export.export_entries
    monkeypatch.setattr(packet_export, "export_entries",
                        lambda records, meta=None: calls.append(1) or real(records, meta))
    config = {"dump_packets": str(tmp_path / "out"), "dump_pcap": str(tmp_path / "p.pcapng")}
    summaries = packet_dump.write(config, [], {})
    assert [s["status"] for s in summaries] == ["written", "written"] and len(calls) == 1
    assert "0 pcapng block(s) incl. 0 synthetic SSH banner(s), 0 skipped" in summaries[1]["reason"]


def test_entry_failure_is_still_one_refusal_row_per_option(tmp_path):
    config = {"dump_packets": str(tmp_path / "out"), "dump_pcap": str(tmp_path / "p.pcapng")}
    summaries = packet_dump.write(config, [{"protocol": "ssh"}], {})  # no tag: KeyError
    assert [(s["status"], s["packets"]) for s in summaries] == [("refused", 0), ("refused", 0)]
    assert all(s["reason"].startswith("export failed: ") for s in summaries)


@pytest.mark.parametrize("plugin", PLUGINS, ids=lambda p: p.__name__)
def test_mixin_defaults_mean_no_rows_and_one_clock_read(plugin):
    bare = object.__new__(plugin)
    assert list(bare._dump_rows()) == []
    reads = []
    bare._clock_module = lambda: reads.append(1) or SimpleNamespace()
    assert bare._kernel_clock() is None and bare._kernel_clock() is None and reads == [1]


def test_boot_clock_conversion_and_the_slice_case():
    clock = {"offs_real_ns": OFFS_REAL, "offs_boot_ns": 0}
    block = packet_dump.boot_time_block(1920973000000, "ns", "x@0x1", clock)
    assert packet_dump.utc(block["wall_epoch"]) == "2026-11-12T12:30:59.749000Z"
    assert block["conversion"] == packet_dump.BOOT_CONVERSION
    monotonic = packet_dump.boot_time_block(1739, "s", "y", clock, "monotonic", True)
    assert monotonic["conversion"] == packet_dump.MONOTONIC_CONVERSION
    sliced = packet_dump.boot_time_block(1736, "s", "z", None)
    assert sliced["wall_epoch"] is None and "boot-relative only" in sliced["conversion"]


def test_kernel_clock_reads_offs_real_and_never_uses_now_as_a_packet_time():
    tk = SimpleNamespace(offs_real=OFFS_REAL, offs_boot=0, tkr_mono=SimpleNamespace(base=10 ** 12),
                         vol=SimpleNamespace(offset=0xFFFF0000))
    vmlinux = SimpleNamespace(object_from_symbol=lambda name: SimpleNamespace(timekeeper=tk))
    clock = packet_dump.kernel_clock(vmlinux)
    assert clock["boot_epoch_utc"].startswith("2026-11-12T11:58:58")
    assert "stale LOWER bound" in clock["note"]
    assert packet_dump.kernel_clock(SimpleNamespace()) is None


# --------------------------------------------------------------------------- memdiver.ssh


def _openssh(packets, rekey=1736):
    heap = S.openssh_heap(server_side=0, contexts=False, packets=packets)
    heap.put(S.SLOT - E.SESSION_NEWKEYS_OFFSET + ssh_packets.OPENSSH_REKEY_TIME,
             struct.pack("<Q", rekey))
    return heap.memory()


def test_ssh_exports_only_packets_of_proven_keys():
    memory = _openssh([(0xA000, S.wire_packet(S.KEY_OUT, seq=7))])
    analysis = E.analyze(memory, None)
    rows = {r.key: r for r in analysis.rows if r.kind == "key"}
    assert E.is_proven(rows[S.KEY_OUT].proven) and not E.is_proven(rows[S.KEY_IN].proven)
    records = ssh_packets.packet_records(memory, analysis, 77, "ssh", "layer_77")
    assert [(r["form"], r["seq"], r["va"], r["direction"]) for r in records] == [
        ("wire", 7, S.BASE + 0xA000, "c2s")]
    record = records[0]
    assert record["key_fingerprint"] == packet_records.key_fingerprint(S.KEY_OUT)
    assert record["session"] == "ssh c2s:%s" % record["key_fingerprint"]
    assert (record["pid"], record["process"], record["layer"]) == (77, "ssh", "layer_77")


def test_ssh_unproven_key_exports_nothing():
    memory = _openssh([(0xA000, S.wire_packet(F.flip(S.KEY_OUT), seq=7))])
    analysis = E.analyze(memory, None)
    assert ssh_packets.packet_records(memory, analysis) == []


def test_openssh_rekey_time_and_dropbear_session_time():
    memory = _openssh([(0xA000, S.wire_packet(S.KEY_OUT, seq=7))])
    value, source, clock, monotonic = ssh_packets.session_time(memory, E.analyze(memory, None))
    assert value == 1736 and source.startswith("session_state.rekey_time@0x%x" % (
        S.BASE + S.SLOT - E.SESSION_NEWKEYS_OFFSET + 440)) and not monotonic
    heap = S._dropbear_heap()
    for offset in ssh_packets.DROPBEAR_TIME_SLOTS:
        heap.put(0x8008 + offset, struct.pack("<Q", 1739))
    memory = heap.memory()
    value, source, clock, monotonic = ssh_packets.session_time(memory, E.analyze(memory, "dropbear"))
    assert (value, monotonic) == (1739, True) and source.startswith("ses@0x%x" % (S.BASE + 0x8008 - 0x30))
    heap.put(0x8008 + 0x90, struct.pack("<Q", 1740))         # the three fields disagree
    assert ssh_packets.dropbear_session_time(heap.memory()) is None


class _BareSsh(ssh_plugin.SSHKeys):
    config = None


def _ssh_plugin(config):
    plugin = object.__new__(_BareSsh)
    plugin.config = config
    plugin._kernel_clock_cache = None                       # a .msl slice: no kernel clock
    plugin._packet_records, plugin._session_times = [], []  # as run() starts them
    return plugin


def test_ssh_plugin_rows_files_and_no_key_bytes(tmp_path):
    memory = _openssh([(0xA000, S.wire_packet(S.KEY_OUT, seq=7))])
    analysis = E.analyze(memory, None)
    target = SimpleNamespace(pid=4242, name="ssh", layer_name="msl", scope="msl:4242")
    plain = _ssh_plugin({})
    baseline = list(plain._generator([(target, analysis)]))
    config = {"dump_packets": str(tmp_path / "pk"), "dump_pcap": str(tmp_path / "p.pcapng")}
    plugin = _ssh_plugin(config)
    plugin._collect_packets(target, memory, analysis)
    plugin._write_packet_exports([(target, analysis)])
    rows = list(plugin._generator([(target, analysis)]))
    assert rows[:len(baseline)] == baseline                  # existing rows untouched
    extra = [values for _level, values in rows[len(baseline):]]
    assert [(v[5], v[8], v[11], v[12]) for v in extra] == [
        ("packet-export", 1, "written", config["dump_packets"]),
        ("pcap-export", 1, "written", config["dump_pcap"])]
    assert len(extra[0]) == 14
    index = json.loads((tmp_path / "pk" / "packets.json").read_text())
    (entry,) = index["packets"]
    birth = entry["time"]["key_birth"]
    assert birth["value"] == 1736 and birth["wall_utc"] is None
    assert "boot-relative only" in birth["conversion"]
    assert entry["time"]["timestamp_source"] == "synthetic"
    _assert_no_key_bytes([S.KEY_OUT, S.KEY_IN, S.KEY_OUT[:32], S.KEY_OUT[32:]],
                         tmp_path / "pk", tmp_path / "p.pcapng")


# --------------------------------------------------------------------------- memdiver.wireguard_go


def test_go_time_decoding_wall_mono_and_absolute():
    unix = 1794484151
    wall = (1 << 63) | ((unix - wireguard_go_packets._WALL_TO_UNIX) << 30) | 250
    epoch, nsec, mono = wireguard_go_packets.go_time(wall, 123456061224)
    assert (int(epoch), nsec, mono) == (unix, 250, 123456061224)
    epoch, _nsec, mono = wireguard_go_packets.go_time(250, unix - wireguard_go_packets._ABSOLUTE_TO_UNIX)
    assert (int(epoch), mono) == (unix, None)
    assert wireguard_go_packets.go_time(0, 0) is None


def test_wireguard_go_records_and_times_on_synthetic_memory():
    proc = G.Process()
    unix = 1794484151
    proc.put(G.KEYPAIR + 1080, struct.pack(
        "<Qq", (1 << 63) | ((unix - wireguard_go_packets._WALL_TO_UNIX) << 30) | 5, 99))
    proc.put(G.PEER + 424, struct.pack("<Q", (unix + 1) * 10 ** 9))
    memory = proc.memory([G.pool(G.sealed(proc.recv, G.LOCAL_INDEX, 3, "ciphertext"),
                                 G.sealed(proc.recv, G.LOCAL_INDEX, 3, "ciphertext"),
                                 G.sealed(proc.send, G.LOCAL_INDEX, 4, "ciphertext"))])
    analysis = GE.analyze(memory)
    records = wireguard_go_packets.packet_records(memory, analysis, 9, "wireguard-go", "L")
    assert [(r["direction"], r["seq"], r["va"]) for r in records] == [
        ("recv", 3, G.POOL), ("recv", 3, G.POOL + 0x1000)]   # every verifying copy; send unproven
    birth = records[0]["key_birth"]
    assert birth["source"].startswith("Keypair.created@0x%x" % (G.KEYPAIR + 1080))
    assert int(birth["wall_epoch"]) == unix and "monotonic ext 99 ns" in birth["source"]
    (handshake,) = wireguard_go_packets.handshake_times(memory, analysis, 9)
    assert handshake["field"] == "Peer.lastHandshakeNano@0x%x" % (G.PEER + 424)
    assert handshake["wall_utc"].startswith("2026-11-12T11:49:12")
    entries = packet_export.export_entries(records)
    assert len(entries) == 1 and len(entries[0]["copies"]) == 1


def test_wireguard_go_plugin_rows_and_default_off_identity(tmp_path):
    proc = G.Process()
    msl = G._residue_msl(proc, tmp_path, G.sealed(proc.recv, G.LOCAL_INDEX, 2, "ciphertext"))
    plain, _ = G._run_vol(msl, tmp_path)
    assert not [r for r in plain if r["Kind"].endswith("-export")]
    pk, pcap = tmp_path / "pk", tmp_path / "wg.pcapng"
    table, _ = G._run_vol(msl, tmp_path, "--dump-packets", str(pk), "--dump-pcap", str(pcap))
    assert table[:len(plain)] == plain
    extra = {r["Kind"]: r for r in table[len(plain):]}
    assert (extra["packet-export"]["Proven"], extra["packet-export"]["Copies"]) == ("written", 1)
    assert extra["pcap-export"]["Scope"] == str(pcap)
    (entry,) = json.loads((pk / "packets.json").read_text())["packets"]
    assert entry["key"]["direction"] == "recv" and entry["pid"] == 4242
    assert entry["location"]["va"] == "0x%x" % (G.ARENA + 0xA000)
    _assert_no_key_bytes([proc.recv, proc.send, proc.static], pk, pcap)
    again, _ = G._run_vol(msl, tmp_path, "--dump-packets", str(pk), "--dump-pcap", str(pcap))
    assert {r["Proven"] for r in again[len(plain):]} == {"refused"}


# --------------------------------------------------------------------------- linux.wireguard


def _kernel_plugin(config, walltime=(1794486659, 751000000)):
    context, layer = K.physical_image(K.residue_blobs())
    mem = K.Mem()
    dev_a = K.make_device(mem, K.PRIV_A, name="wgA")
    peer = K.make_peer(mem, dev_a, K.PUB_B, K.PRIV_A)
    kp = K.put_keypair(mem, peer, "current", K.LOCAL, K.REMOTE, K.SEND, K.RECV)
    mem.put(peer + K.OFF["wg_peer.walltime_last_handshake"], struct.pack("<QQ", *walltime))
    K.link_peers(mem, dev_a, [peer])
    iface = K.walk(mem, dev_a)
    plugin = K._bare(**config)
    plugin._context, plugin.layer, plugin.boot_now = context, layer, None
    plugin.reader, plugin.kl, plugin.arch, plugin.kver = mem.reader(), K.KL, "aarch64", "6.8.0-136-generic"
    plugin._kernel_clock_cache = {"offs_real_ns": OFFS_REAL, "offs_boot_ns": 0}
    plugin._prove_by_packets([iface])
    return plugin, iface, kp


def test_kernel_records_carry_phys_direction_birth_and_dedupe():
    plugin, iface, kp = _kernel_plugin({})
    records = plugin._export_records([iface])
    assert sorted((r["direction"], r["phys"], r["seq"]) for r in records) == [
        ("recv", 0x3000, 7), ("recv", 0x9000, 7), ("send", 0x18000, 2), ("send", 0x20000, 11)]
    assert {r["layer"] for r in records} == {"phys"} and all(r["va"] is None for r in records)
    birth = records[0]["key_birth"]
    assert birth["value"] == 5 * 10 ** 9 and birth["conversion"] == packet_dump.BOOT_CONVERSION
    assert birth["source"].startswith("noise_keypair.")
    entries = packet_export.export_entries(records)
    assert len(entries) == 3                                # the two recv copies are one packet
    (times,) = plugin._handshake_times([iface])
    assert times["wall_utc"] == "2026-11-12T12:30:59.751000Z"


def test_kernel_both_peers_keep_both_labels():
    plugin, iface, _kp = _kernel_plugin({})
    records = plugin._export_records([iface])
    mirror = [dict(r, key_label="peer B mirror", direction="send" if r["direction"] == "recv" else "recv")
              for r in records]
    entries = packet_export.export_entries(records + mirror)
    assert len(entries) == 3 and all(len(e["keys"]) == 2 for e in entries)


def _plain(rows):
    return [tuple("n/a" if type(v).__name__ == "NotApplicableValue" else v for v in values)
            for _level, values in rows]


def test_kernel_rows_only_with_the_options(tmp_path):
    plugin, iface, _kp = _kernel_plugin({})
    baseline = _plain(plugin._generator([iface]))
    config = {"dump_packets": str(tmp_path / "k"), "dump_pcap": str(tmp_path / "k.pcapng")}
    plugin, iface, _kp = _kernel_plugin(dict(config))
    plugin._write_packet_exports([iface])
    rows = _plain(plugin._generator([iface]))
    assert rows[:len(baseline)] == baseline
    extra = [dict(zip([c for c, _ in wg.WireGuard.COLUMNS], values)) for values in rows[len(baseline):]]
    assert [(e["Slot"], e["Status"]) for e in extra] == [("packet-export", "written"),
                                                          ("pcap-export", "written")]
    assert "3 tag-verified packet(s)" in extra[0]["Verified"]
    _assert_no_key_bytes([K.SEND, K.RECV, K.PRIV_A, K.PSK], tmp_path / "k", tmp_path / "k.pcapng")


def test_kernel_unproven_direction_exports_nothing():
    plugin, iface, _kp = _kernel_plugin({})
    iface.peers[0].keypairs[0].checks["backptr"] = wg.FAIL  # a failed check: nothing proven
    assert plugin._export_records([iface]) == []


@pytest.mark.parametrize("path", ["linux/packet_dump.py", "linux/wireguard.py",
                                  "memdiver/ssh_packets.py", "memdiver/wireguard_go_packets.py",
                                  "memdiver/ssh.py", "memdiver/wireguard_go.py"])
def test_new_and_changed_modules_stay_python38_clean(path):
    root = Path(wg.__file__).resolve().parent.parent
    assert py38_violations((root / path).read_text(encoding="utf-8")) == []


def _boom(*_args):
    raise RuntimeError("collector exploded")


def test_collector_failure_is_one_refusal_row_per_option(tmp_path):
    memory = _openssh([(0xA000, S.wire_packet(S.KEY_OUT, seq=7))])
    analysis = E.analyze(memory, None)
    target = SimpleNamespace(pid=4242, name="ssh", layer_name="msl", scope="msl:4242")
    config = {"dump_packets": str(tmp_path / "pk"), "dump_pcap": str(tmp_path / "p.pcapng")}
    baseline = list(_ssh_plugin({})._generator([(target, analysis)]))
    plugin = _ssh_plugin(config)
    plugin._collect_packets = _boom          # the collector raises while the run collects
    try:
        plugin._collect_packets(target, memory, analysis)
    except Exception as error:               # what _analyse does
        plugin._collection_error = error
    plugin._write_packet_exports([(target, analysis)])
    rows = list(plugin._generator([(target, analysis)]))
    assert rows[:len(baseline)] == baseline
    extra = [r for r in rows[len(baseline):]]
    assert len(extra) == 2
    assert [s["status"] for s in plugin._dump_summaries] == ["refused", "refused"]
    assert all("RuntimeError" in s["reason"] and "collector exploded" in s["reason"]
               and s["packets"] == 0 for s in plugin._dump_summaries)
    assert not (tmp_path / "p.pcapng").exists()


def test_export_records_failure_is_refusal_rows(tmp_path):
    plugin = _ssh_plugin({"dump_pcap": str(tmp_path / "p.pcapng")})
    plugin._export_records = _boom
    plugin._write_packet_exports([])
    assert [(s["option"], s["status"], s["packets"]) for s in plugin._dump_summaries] == [
        ("--dump-pcap", "refused", 0)]
    assert "RuntimeError: collector exploded" in plugin._dump_summaries[0]["reason"]
