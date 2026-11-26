"""Packet-residue oracle: a key is proven by a protocol packet it authenticated, left in memory.

A process can retain authenticated packets and tags in its buffers.
A matching tag gives evidence that the candidate authenticates the
resident packet. The oracle searches the SAME memory the candidate was found in
(``ctx["readable"]``, the scan target's readable runs) for such a packet and recomputes its
tag. Proof class D, "key self-consistency (memory only)" (``docs/vol3/TECHNICAL_DETAILS.md``):
nothing outside memory is used, no sample, no traffic capture.

Protocol ``ssh`` (``params["protocol"]``, the default; ``wireguard`` below), RFC 4253 binary packets with ``aes*-ctr`` and
``hmac-sha2-256``: ``uint32 packet_length || byte padding_length || payload || padding``,
``(packet_length + 4) % 16 == 0``, ``4 <= padding_length < packet_length - 1``, a known
message number in byte 5 (``SSH_MESSAGE_TYPES``), and the tag
``HMAC(mac_key, uint32_be(seq) || packet)``. ``seq`` restarts at 0 after NEWKEYS under
strict-kex, so ``seq < params["seq_max"]`` (default 1024) is tried.

Mode ``A`` -- the candidate is a MAC key, the packet plaintext:
    a plaintext packet followed directly by its tag (dropbear decrypts in place in its
    read buffer and leaves the received tag after the packet).
Mode ``C`` -- a MAC key and an encryption key together, the packet ciphertext:
    the ciphertext followed by its tag (OpenSSH's ``output`` buffer, dropbear's write
    buffer). The partner key comes from ``ctx["found"]`` (the other candidates of the
    pass); the counter block is a 16-byte window within ``params["counter_radius"]``
    bytes of the encryption key's AES schedule (libtomcrypt's ``symmetric_CTR`` and
    OpenSSL's ``EVP_CIPHER_CTX`` keep the live counter beside the schedule). The schedule
    is found by its natural / word-swapped needle, as ``derived-state`` does; a window
    that holds a word of the key's encryption or decryption schedule is schedule state and
    skipped. The live counter is past the residue's first block, so up to
    ``params["max_backoff"]`` blocks before it are tried. Block 0 must decrypt to a
    plausible header, and the ciphertext must hold no run of 8 zero bytes, before the
    packet is decrypted whole and its tag checked. A match proves the encryption key, the
    counter (IV) and the MAC key at once; the candidate may be either key
    (``params["role"]``: ``auto`` / ``mac`` / ``enc``).

Mode ``P`` -- the candidate is a 64-byte ``chacha20-poly1305@openssh.com`` key, alone
    (``K_2`` payload key = bytes 0..31, ``K_1`` length key = bytes 32..63, nonce =
    BE64(seq), PROTOCOL.chacha20poly1305): a packet ``enc_len || ciphertext || tag`` it
    authenticated, as on the wire (``wire``: the length decrypted under ``K_1`` selects
    the sequence number) or decrypted in place with its tag kept (``in-place``, dropbear's
    read buffer: plain length || plaintext || tag, re-encrypted for every seq). Only for
    ``params["role"] == "auto"``; ``ctx["found"]`` is ignored. Its caps are
    ``SSH_CHACHA_DEFAULTS`` (``seq_max`` is shared with modes A/C: seq ``0..seq_max-1``);
    the search is ``residue_proof.ssh_chacha_search`` driving the ``chacha`` primitive.
    Cost: one prefilter pass (a dict lookup per 16-bit word) per key and target, a
    Poly1305 per plausible length, and ``seq_max`` re-encryptions per in-place candidate
    (~0.1 s to find a wire packet, ~0.4-0.8 s for a miss on 0.2-1.4 MiB of process memory).

Protocol ``wireguard``, mode ``W`` -- the candidate is a 32-byte transport key, alone:
    a data message (type 4: ``04 00 00 00 || receiver_index (LE32) || counter (LE64) ||
    ChaCha20-Poly1305 body || tag``) the key authenticated, in one of three forms
    (``residue_proof.WG_FORMS``): ``ciphertext`` (as on the wire: the sender's buffer
    after sealing in place, or a receive buffer not decrypted in place), ``plaintext``
    (decrypted in place by the receiver, the original tag still after the padded IP
    packet; the tag is recomputed by re-encrypting) and ``keepalive`` (empty body, header
    || tag). The receiver index need not be known: every header site in memory whose
    receiver index looks random and whose counter is below ``params["counter_max"]``
    (default 2^32: a keypair sends for at most 180 s) is tried, at most
    ``params["max_sites"]`` (default 4096) per target, in memory order. The key proven is
    the one for messages TO the site's receiver index -- the receiving key of the keypair
    whose local index it is, the sending key of the peer's -- so the form does not name a
    direction; ``derived["receiver_index"]`` lets a caller that knows the keypair's
    indices name it. A non-ciphertext body must parse as an IPv4 packet with a valid
    header checksum or an IPv6 packet with a known next header, its padding zero. There
    are no partners (``ctx["found"]`` is ignored) and no role: ``params["role"]`` must be
    ``auto``; the SSH caps do not apply, only ``counter_max`` and ``max_sites``. Cost:
    one header scan per target (cached), then per site two ChaCha20 blocks and a
    Poly1305 for a wrong key; the search is ``residue_proof.wireguard_search`` driving the
    stdlib-only ``chacha`` primitive.

Verdicts (never ``rejected``):

* ``proven`` -- a tag matched. Detail ``packet-residue:<mode>:seq=<n>:va=0x<addr>; ...``
  naming the role, the packet and, for mode C, the partner (its first 4 bytes in hex).
  Mode P: ``packet-residue:P:<form>:seq=<n>:va=0x<addr>; chacha20-poly1305 64-byte key; ...``.
  Mode W: ``packet-residue:W:<form>:counter=<n>:va=0x<addr>; receiver_index 0x...; ...``.
* ``error`` + ``undecided: True`` with detail ``no packet residue matched`` -- nothing
  matched. No evidence against the key: the packet buffers may have been reused or wiped
  (OpenSSH wipes ``outgoing_packet``), and a generated plugin reports ``unverified``.
  Other ``error`` verdicts: malformed candidate, missing primitive, no ``ctx["readable"]``.

The work is capped (``max_packets`` header sites per target, ``max_partners`` candidates of
``found`` paired -- the first ones in the plugin's verify order, so pointer-path / anchor
candidates pair before entropy ones --, ``max_counters`` counter windows per schedule,
``max_backoff`` blocks per window); per-target results are cached on the oracle, so a pass
reads, parses and decrypts a target once. The search itself is the stdlib-only
``residue_proof`` primitive (shared with ``memdiver.ssh``), driving the stdlib-only ``aes``
(ssh modes A/C) or ``chacha`` (ssh mode P, wireguard) (``vol3plugins/linux/secrets/``); all are bound by the
loader (``REQUIRES_PRIMITIVES``), and a verify needs only those of its mode (``MODE_PRIMITIVES``). ``aes``
uses ``cryptography`` when importable. HMAC is the stdlib's.
"""
import json

KIND = "packet-residue"
SAMPLE_KIND = "none"
REQUIRES_PRIMITIVES = ("aes", "residue_proof", "chacha")
PROTOCOLS = ("ssh", "wireguard")
#: Named so a caller gets a clear refusal (none left: ``wireguard`` is built, R9f).
RESERVED_PROTOCOLS = ()
#: THE primitives a verify of each mode uses (a missing one is an ``error`` verdict): ssh
#: modes A/C ``aes``, ssh mode P (a 64-byte chacha20-poly1305 key, role ``auto``) and
#: wireguard mode W ``chacha``. Dispatch, the run-time check and :func:`required_primitives`
#: all read it (:func:`verify_mode` picks the mode).
MODE_PRIMITIVES = {"AC": ("aes", "residue_proof"), "P": ("chacha", "residue_proof"),
                   "W": ("chacha", "residue_proof")}
#: Per protocol, the union of its modes' primitives.
PROTOCOL_PRIMITIVES = {"ssh": ("aes", "residue_proof", "chacha"),
                       "wireguard": MODE_PRIMITIVES["W"]}
ROLES = ("auto", "mac", "enc")
MAC_KEY_LENGTHS = (32,)  # hmac-sha2-256
ENC_KEY_LENGTHS = (16, 24, 32)  # aes128/192/256-ctr
SSH_CHACHA_KEY_LENGTHS = (64,)  # chacha20-poly1305@openssh.com: K_2 || K_1
CANDIDATE_LENGTHS = tuple(sorted(set(MAC_KEY_LENGTHS) | set(ENC_KEY_LENGTHS)
                                 | set(SSH_CHACHA_KEY_LENGTHS)))
#: The caps a caller may override (``residue_proof.DEFAULTS`` holds the same values).
DEFAULTS = {"seq_max": 1024, "max_backoff": 64, "counter_radius": 512, "counter_align": 4,
            "max_counters": 128, "max_packets": 20000, "max_residues": 4096, "max_partners": 64}
# Measured per verify() over real process memory already read (R0f dumps), CPython 3.11.9
# arm64 + cryptography, three 32-byte partners in ``found``: a key with no schedule and no
# residue 0.6 s (2.4 MiB dropbear) / 2.1 s (7 MiB sshd); a proven pair 0.8 s / 5.2 s; an
# AES key whose schedule is resident but whose residue is gone 3.3 s / 30 s (every counter
# window x max_backoff keystream blocks searched). Rounded to the typical sshd case.
COST_US = 5000000
#: WireGuard caps a caller may override (``residue_proof.WG_DEFAULTS`` holds the same values).
WG_DEFAULTS = {"counter_max": 1 << 32, "max_sites": 4096}
WG_KEY_LENGTHS = (32,)  # ChaCha20-Poly1305
#: Mode P caps a caller may override (``residue_proof.SSHCP_DEFAULTS`` minus ``max_hits``:
#: the oracle stops at the first packet); ``seq_max`` is ``DEFAULTS["seq_max"]``.
SSH_CHACHA_DEFAULTS = {"length_min": 8, "length_max": 35000, "inplace_length_max": 1024,
                       "max_sites": 1 << 20, "max_inplace": 4096}
SAMPLE_MAGIC = b"MDRESIDUE1"
SAMPLE_MAX_BYTES = 8192
NO_RESIDUE = "no packet residue matched"


def make_sample(**params):
    """Pack optional params (``protocol``, ``role``, caps); never key material."""
    meta = {k: v for k, v in params.items() if v is not None}
    blob = SAMPLE_MAGIC + json.dumps(meta, sort_keys=True).encode("utf-8")
    if len(blob) > SAMPLE_MAX_BYTES:
        raise ValueError("sample too large")
    return blob


def parse_sample(sample):
    """The params dict packed by :func:`make_sample` (empty for an empty sample)."""
    if not sample:
        return {}
    sample = bytes(sample)
    if not sample.startswith(SAMPLE_MAGIC):
        raise ValueError("not a packet-residue sample (bad magic)")
    try:
        meta = json.loads(sample[len(SAMPLE_MAGIC):].decode("utf-8"))
    except ValueError as exc:
        raise ValueError("malformed packet-residue sample: %s" % exc)
    if not isinstance(meta, dict):
        raise ValueError("malformed packet-residue sample: not an object")
    return meta


def build_oracle(params, sample):
    """Build a verifier; ``params`` override what the sample pins."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError("params must be a dict, not %s" % type(params).__name__)
    merged = dict(parse_sample(sample))
    merged.update({k: v for k, v in params.items() if v is not None})
    return PacketResidueOracle(merged)


def _aes():
    return globals().get("aes")


def checked_protocol(protocol):
    protocol = str(protocol or "ssh")
    if protocol in RESERVED_PROTOCOLS:
        raise ValueError("protocol %r is reserved: its packet residue is not built yet"
                         % protocol)
    if protocol not in PROTOCOLS:
        raise ValueError("protocol must be one of %s, not %r" % (PROTOCOLS, protocol))
    return protocol


def checked_caps(params, defaults=None):
    """The integer caps (*defaults*, ``DEFAULTS`` when omitted, overridden by *params*),
    each at least 1."""
    caps = {}
    for name, default in (DEFAULTS if defaults is None else defaults).items():
        value = int(params.get(name, default))
        if not 1 <= value <= (1 << 32):
            raise ValueError("%s must be 1..2^32, not %r" % (name, value))
        caps[name] = value
    return caps


def _mode_p(length, role):
    """Whether an ssh candidate of *length* bytes (``None``: not bytes) is a mode-P key."""
    return role == "auto" and length in SSH_CHACHA_KEY_LENGTHS


def verify_mode(protocol, role, length):
    """The :data:`MODE_PRIMITIVES` mode a verify of a *length*-byte candidate runs:
    ``W`` (wireguard), ``P`` (ssh, :func:`_mode_p`) or ``AC`` (ssh, also a malformed one)."""
    if protocol == "wireguard":
        return "W"
    return "P" if _mode_p(length, role) else "AC"


def _candidate_length(candidate):
    is_bytes = isinstance(candidate, (bytes, bytearray, memoryview))
    return len(bytes(candidate)) if is_bytes else None


def ssh_primitives(candidate, role="auto"):
    """The primitives an ssh verify of *candidate* uses: ``chacha`` for a 64-byte key under
    role ``auto`` (mode P), ``aes`` otherwise (modes A/C, also for a malformed candidate)."""
    return MODE_PRIMITIVES[verify_mode("ssh", role, _candidate_length(candidate))]


def required_primitives(params, key_lengths):
    """The primitives verifying with *params* candidates of *key_lengths* uses: the union of
    their modes' (:func:`verify_mode`; ``chacha`` only for wireguard or a 64-byte ssh key
    under role ``auto``)."""
    params = params or {}
    protocol = checked_protocol(params.get("protocol"))
    role = str(params.get("role") or "auto")
    lengths = (None,) if protocol == "wireguard" else tuple(int(n) for n in key_lengths)
    needed = set()
    for length in lengths:
        needed.update(MODE_PRIMITIVES[verify_mode(protocol, role, length)])
    return tuple(name for name in REQUIRES_PRIMITIVES if name in needed)


def _core():
    return globals().get("residue_proof")


def _chacha():
    return globals().get("chacha")


# --------------------------------------------------------------------------- shared logic
# The search lives in the ``residue_proof`` primitive (shared with ``memdiver.ssh``); these
# names keep this module's API.


def Memory(runs):  # noqa: N802 - kept as the constructor name of the shared class
    """The target's runs joined into one buffer (``residue_proof.Memory``)."""
    return _core().Memory(runs)


def keystream(aes_key, counter, blocks):
    """AES-CTR keystream of *blocks* blocks from the 128-bit big-endian *counter*."""
    return _core().keystream(_aes(), aes_key, counter, blocks)


# --------------------------------------------------------------------------- oracle


class PacketResidueOracle:
    """Check candidate keys against authenticated packet residue in memory.

    Support SSH MAC, paired MAC and encryption, and ChaCha20-Poly1305
    modes, as well as WireGuard transport packets.
    """

    def __init__(self, params):
        self.protocol = checked_protocol(params.get("protocol"))
        self.role = str(params.get("role") or "auto")
        if self.protocol == "wireguard":
            if self.role != "auto":
                raise ValueError("role %r does not apply to protocol wireguard (a transport "
                                 "key is proven alone): use auto" % self.role)
        elif self.role not in ROLES:
            raise ValueError("role must be one of %s, not %r" % (ROLES, self.role))
        self.caps = checked_caps(params, WG_DEFAULTS if self.protocol == "wireguard" else None)
        self.chacha_caps = (checked_caps(params, SSH_CHACHA_DEFAULTS)
                            if self.protocol == "ssh" else {})
        self.candidate_lengths = self._lengths()
        self.unique = False
        self._search = None
        self._wg_runs = self._wg_memory = None

    def _lengths(self):
        if self.protocol == "wireguard":
            return WG_KEY_LENGTHS
        if self.role == "mac":
            return MAC_KEY_LENGTHS
        if self.role == "enc":
            return ENC_KEY_LENGTHS
        return CANDIDATE_LENGTHS

    def verify(self, candidate, ctx=None):
        """Return a plain-dict verdict; never raises, never ``rejected``."""
        try:
            return self._verify(candidate, ctx or {})
        except Exception as exc:  # the contract: a verdict, never an exception
            return self._verdict("error", "verify failed: %r" % (exc,))

    def _verify(self, candidate, ctx):
        mode = verify_mode(self.protocol, self.role, _candidate_length(candidate))
        missing = [n for n in MODE_PRIMITIVES[mode] if globals().get(n) is None]
        if missing:
            return self._verdict("error", "primitive %s is not available" % ", ".join(missing))
        if not isinstance(candidate, (bytes, bytearray, memoryview)) or not bytes(candidate):
            return self._verdict("error", "candidate must be non-empty bytes")
        key = bytes(candidate)
        readable = ctx.get("readable")
        if not callable(readable):
            return self._verdict("error", "ctx['readable'] is missing: no memory to search")
        if mode == "W":
            return self._verify_wireguard(key, readable())
        if mode == "P":
            return self._verify_ssh_chacha(key, readable())
        search = self._bind_runs(readable())
        partners = search.partners(key, ctx.get("found") or ())
        for attempt in (self._mode_a, self._mode_c_as_mac, self._mode_c_as_enc):
            found = attempt(search, key, partners)
            if found is not None:
                return self._proven(found)
        return self._absent(len(key), len(partners))

    def _verify_wireguard(self, key, runs):
        """Mode W: the first data message *key* authenticated, at any header site."""
        if len(key) not in WG_KEY_LENGTHS:
            return self._verdict("error", "a wireguard transport key is 32 bytes, not %d"
                                 % len(key))
        memory = self._bind_wireguard(runs)
        found = _core().wireguard_search(_chacha(), memory, key, caps=self.caps)
        if found is not None:
            detail, derived = _core().wireguard_detail(found)
            return self._verdict("proven", detail, derived)
        sites = len(_core().wireguard_sites(memory, self.caps))
        verdict = self._verdict("error", "%s; protocol wireguard, %d-byte key, %d header site(s)"
                                % (NO_RESIDUE, len(key), sites), {"protocol": self.protocol})
        verdict["undecided"] = True
        return verdict

    def _verify_ssh_chacha(self, key, runs):
        """Mode P: the first packet the 64-byte chacha20-poly1305 *key* authenticated."""
        memory = self._bind_runs(runs).memory
        caps = dict(self.chacha_caps, seq_max=self.caps["seq_max"])
        hits = _core().ssh_chacha_search(_chacha(), memory, key, caps=caps, limit=1)
        if hits:
            detail, derived = _core().ssh_chacha_detail(hits[0])
            return self._verdict("proven", detail, derived)
        verdict = self._verdict("error", "%s; protocol ssh, chacha20-poly1305, %d-byte key, "
                                "seq < %d" % (NO_RESIDUE, len(key), self.caps["seq_max"]),
                                {"protocol": self.protocol, "mode": "P"})
        verdict["undecided"] = True
        return verdict

    def _bind_wireguard(self, runs):
        """One joined buffer per runs object, so the header-site scan is cached per target."""
        if runs is not self._wg_runs:
            self._wg_runs, self._wg_memory = runs, _core().Memory(runs)
        return self._wg_memory

    def _bind_runs(self, runs):
        """Per-target caches are valid for one runs object (the plugin's per-target read)."""
        if self._search is None:
            self._search = _core().ResidueSearch(_aes(), self.caps)
        return self._search.bind(runs)

    def _plays(self, role, key):
        lengths = MAC_KEY_LENGTHS if role == "mac" else ENC_KEY_LENGTHS
        return self.role in ("auto", role) and len(key) in lengths

    def _mode_a(self, search, key, _partners):
        return search.mode_a(key) if self._plays("mac", key) else None

    def _mode_c_as_mac(self, search, key, partners):
        return search.mode_c_as_mac(key, partners) if self._plays("mac", key) else None

    def _mode_c_as_enc(self, search, key, partners):
        return search.mode_c_as_enc(key, partners) if self._plays("enc", key) else None

    # -- verdicts -------------------------------------------------------------

    def _proven(self, found):
        detail, derived = _core().residue_detail(found, self.protocol)
        return self._verdict("proven", detail, derived)

    def _absent(self, length, partners):
        verdict = self._verdict("error", "%s; protocol %s, role %s, %d-byte key, %d partner(s)"
                                % (NO_RESIDUE, self.protocol, self.role, length, partners),
                                {"protocol": self.protocol})
        verdict["undecided"] = True
        return verdict

    def _verdict(self, status, detail, derived=None):
        return {"status": status, "kind": KIND, "detail": detail, "derived": derived or {}}
