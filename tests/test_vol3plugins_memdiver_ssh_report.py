"""Tests for the plain-text SSHKeys report (vol3plugins/memdiver/ssh_report.py)."""
import re

from memdiver.vol3plugins.memdiver import ssh_engine as E
from memdiver.vol3plugins.memdiver import ssh_memproof as M
from memdiver.vol3plugins.memdiver import ssh_report as R
from memdiver.vol3plugins.memdiver import ssh_view as V

AES = "aes256-ctr"
CHACHA = "chacha20-poly1305@openssh.com"
HMAC = "hmac-sha2-256"
KDF_DETAIL = ("tier A: keys ABCDEF re-derived (RFC 4253, sha256) from K (256 bytes) and H at "
              "0x7816eeebc7d0; session_id equals H; every derived key found resident in "
              "this process's writable memory")
FOOTER = ["exports: ssh_keys.json, ssh_keys.newkeys.log (4 proven keys); "
          "ssh_keys.wireshark.log: 1 K line(s)",
          "pid 10000 ssh: 2 key row(s) proven by oracle:derived-state"]
HEX_RUN = re.compile(r"[0-9a-f]{32}")
ENDPOINT_LINE = re.compile(r"^  \S+  pid \d+  tier ")


def _bytes(seed, length=32):
    return bytes((seed * 7 + i) % 256 for i in range(length))


def _row(impl, tier, direction, kind, cipher, key, proven, detail, letter="", locator="",
         addresses=(0x1000, 0x1100), context=""):
    return E.KeyRow(impl, tier, direction, kind, cipher, key, list(addresses), proven, detail,
                    letter, locator, context=context)


def _paramiko(keys):
    rows = []
    for letter, kind, direction in (("A", "iv", "c2s"), ("B", "iv", "s2c"), ("C", "key", "c2s"),
                                    ("D", "key", "s2c"), ("E", "mac", "c2s"),
                                    ("F", "mac", "s2c")):
        rows.append(_row("paramiko", "A", direction, kind, HMAC if kind == "mac" else AES,
                         keys[letter], E.PROVEN, KDF_DETAIL, letter, "paramiko:H",
                         addresses=(0x7816e8009424, 0x7816e8019424, 0x7816e8029424),
                         context="H 0x7816eeebc7d0"))
    return rows


def _scenario():
    keys = {l: _bytes(i, 16 if l in "AB" else 32) for i, l in enumerate("ABCDEF", 1)}
    entries = [(11641, "python3", r) for r in _paramiko(keys)]
    entries += [(11648, "dropbear", _row("dropbear", "C", d, k, c, keys[l],
                                         E.PEER_BOUND + "11641", "bound to pid 11641 " + l, l,
                                         "dropbear:key_context",
                                         addresses=[0x5832e4a29ba0 + 0x40 * i for i in range(5)],
                                         context="key_context 0x5832e4a29ba0"))
                for i, (d, k, c, l) in enumerate((("c2s", "key", AES, "C"),
                                                  ("s2c", "key", AES, "D"),
                                                  ("c2s", "mac", HMAC, "E")))]
    chacha_c, chacha_s = _bytes(70, 64), _bytes(71, 64)
    entries += [(10000, "ssh", _row("openssh", "B", d, "key", CHACHA, k, M.PROVEN_DERIVED,
                                    "chacha20 state of K2/K1 found", locator="openssh:newkeys"))
                for d, k in (("c2s", chacha_c), ("s2c", chacha_s))]
    entries += [(10137, "sshd", _row("openssh", "B", d, "key", CHACHA, k, E.UNVERIFIED,
                                     "newkeys struct validated", locator="openssh:newkeys"))
                for d, k in (("c2s", chacha_c), ("s2c", chacha_s))]
    return entries, keys, (chacha_c, chacha_s)


def _render(image_name="dump.lime"):
    entries, _keys, _chacha = _scenario()
    return R.render_report(V.group_sessions(entries), FOOTER, image_name,
                           scopes={11641: "writable", 10000: "writable"})


def _endpoint_blocks(text):
    """Endpoint line -> list of its following lines (until the next endpoint/session)."""
    blocks, current = {}, None
    for line in text.splitlines():
        if ENDPOINT_LINE.match(line):
            current = blocks.setdefault(line, [])
        elif not line.startswith("    "):
            current = None
        elif current is not None:
            current.append(line)
    return blocks


def test_header_counts_and_title():
    lines = _render().splitlines()
    assert lines[0] == "MemDiver SSH session keys — dump.lime"
    assert lines[1] == "2 session(s), 4 process(es); tiers: A=1 B=1"
    assert R.render_report([], [], None).splitlines()[0] == "MemDiver SSH session keys"


def test_summary_lines_replace_the_counts_line():
    entries, _keys, _chacha = _scenario()
    block = ["=" * 10, " summary", "=" * 10, "", "   body", "=" * 10]
    text = R.render_report(V.group_sessions(entries), FOOTER, "dump.lime", summary_lines=block)
    lines = text.splitlines()
    assert lines[0] == "MemDiver SSH session keys — dump.lime"
    assert lines[1:1 + len(block)] == block
    assert lines[1 + len(block)] == "" and lines[2 + len(block)].startswith("Session #1")
    assert "session(s)" not in text
    assert text.replace("\n".join(block) + "\n", "", 1).count("Session #") == \
        _render().count("Session #")


def test_full_key_hex_present_and_chacha_split():
    text = _render()
    _entries, keys, (chacha_c, chacha_s) = _scenario()
    for key in keys.values():
        assert key.hex() in text
    for key in (chacha_c, chacha_s):
        assert "K2 " + key[:32].hex() in text and "K1 " + key[32:].hex() in text


def test_each_detail_once_per_endpoint():
    text = _render()
    blocks = _endpoint_blocks(text)
    paramiko = next(v for k, v in blocks.items() if "pid 11641" in k)
    joined = " ".join(l.strip() for l in paramiko)
    assert joined.count("oracle:ssh-kdf-consistency: tier A") == 1
    assert " ".join(KDF_DETAIL.split()) in " ".join(joined.split())
    dropbear = next(v for k, v in blocks.items() if "pid 11648" in k)
    for letter in "CDE":
        assert sum("bound to pid 11641 " + letter in l for l in dropbear) == 1
    assert "proof [3] peer-bound:11641: bound to pid 11641 E" in text
    # the two openssh endpoints each print their own (distinct) proof once
    assert text.count("oracle:derived-state: chacha20 state") == 1
    assert text.count("unverified: newkeys struct validated") == 1


def test_value_column_aligned_within_endpoint():
    for header, lines in _endpoint_blocks(_render()).items():
        rows = [l for l in lines if HEX_RUN.search(l) and "proof" not in l]
        offsets = {HEX_RUN.search(l).start() for l in rows}
        assert len(offsets) == 1, (header, rows)
        addresses = {l.index("@0x") for l in rows if "@0x" in l}
        assert len(addresses) <= 1, (header, rows)


def test_addresses_listed_or_summarised():
    text = _render()
    assert "@0x7816e8009424 @0x7816e8019424 @0x7816e8029424" in text
    assert "@0x5832e4a29ba0 (+4 more)" in text and "x5" in text
    assert "32B" in text and "16B" in text and "64B" in text


def test_endpoint_lines_carry_tier_locator_and_scope():
    text = _render()
    assert "  python3/paramiko  pid 11641  tier A  H 0x7816eeebc7d0  scope writable" in text
    assert "  dropbear  pid 11648  tier C  key_context 0x5832e4a29ba0  no resident K" in text
    assert "Session #2  aes256-ctr  hmac-sha2-256  tier A (kdf)" in text


def test_exports_and_legend_sections():
    text = _render()
    assert "\nExports\n" in text and "\nLegend\n" in text
    flat = " ".join(text.split())
    for line in FOOTER:
        assert " ".join(line.split()) in flat
    for needle in ("tier A", "tier B", "tier C", "class D", "kdf = oracle:ssh-kdf-consistency",
                   "c2s = client to server", "advanced CTR counter"):
        assert needle in flat


def test_line_width_except_hex_lines():
    for line in _render().splitlines():
        assert len(line) <= 110 or HEX_RUN.search(line), line


def test_no_asterisks_and_deterministic():
    assert "*" not in _render()
    assert _render() == _render()


def test_wrap_keeps_long_words_whole():
    hex_word = "ab" * 80
    lines = R.wrap("note " + hex_word + " end", "  ", "    ")
    assert hex_word in lines[1] or hex_word in lines[0]
    assert all(len(l) <= R.WIDTH for l in lines if hex_word not in l)
