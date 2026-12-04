"""Derived-state oracle: a key is proven by the state its own software derived from it.

Software that uses a key keeps derived state beside it: an AES implementation keeps the
expanded key schedule, an HMAC implementation the SHA-2 chaining states after ``K^ipad`` and
``K^opad`` (the "midstates"), an HKDF user the PRK's HMAC midstates and the keys it expanded.
Each of these is a one-way function of the key. The oracle recomputes them from the candidate
and searches the SAME memory for them (``ctx["find"]``, the memory of the scan target the
candidate was found in). Proof class D, "key self-consistency (memory only)"
(``docs/vol3/TECHNICAL_DETAILS.md``): nothing outside memory is used, no sample, no traffic.

Verdicts (never ``rejected``):

* ``proven`` -- a derived value is found in memory outside the candidate's own bytes. A
  match of a 32-byte pseudorandom value gives strong consistency evidence
  for the candidate. Detail
  ``derived-state:<chain>:<encoding>[+<encoding>...]; <n> hit(s)``.
* ``error`` with detail ``no derived state resident`` and ``undecided: True`` -- nothing
  found. That is no evidence against the key: some implementations keep no derived state
  (dropbear keeps no HMAC midstates), and a generated plugin reports it as ``unverified``.
  Other ``error`` verdicts: malformed candidate, missing primitive, no ``ctx["find"]``.

Chains (``params["chain"]``):

``aes``
    AES-128/192/256 chosen by the key length. Needles: the 32 schedule bytes after round
    key 0, ``expand_key(key)[len(key):len(key) + 32]``, in natural byte order (OpenSSL,
    Go, the kernel's ``crypto_aes_ctx``) and word-swapped (libtomcrypt, which loads the key
    as big-endian u32 words: encoding ``word-swapped``); plus the case of a candidate that
    is itself the word-swapped form of the key (encoding ``swapped-candidate``: libtomcrypt
    keeps no natural copy of the key, so a locator finds ``rk[0..7]``). A hit that starts
    exactly at the candidate's own address + ``len(key)`` COUNTS: that is the schedule
    following the key (round key 0 IS the key), which is precisely the derived state.
    A candidate of 176/208/240 bytes is taken as a whole schedule and checked by the
    FIPS-197 expansion recurrence over its own bytes (natural or word-swapped): consistent
    -> ``proven``, detail ``derived-state:aes-recurrence:<encoding>``; no find needed.
``hmac-sha256`` / ``hmac-sha512``
    The inner and outer chaining states of ``HMAC(key)`` as 8 words, encodings ``le``
    (OpenSSL's ``SHA256_CTX.h[]`` on x86/ARM) and ``be``.
``hkdf-sha256`` or ``hkdf-sha256:<info>``
    RFC 5869 with an empty salt (Go's ``hkdf.New(sha256.New, key, nil, info)``): the PRK's
    HMAC midstates (``prk-le`` / ``prk-be``) and, per info string, the expanded key raw
    (``key<i>-raw``) and, for an AES-sized key, its schedule (``key<i>-natural`` /
    ``key<i>-word-swapped``). Info strings: the one after ``:``, else ``params["infos"]``,
    else the gocryptfs pair ("AES-GCM file content encryption", "EME filename encryption").
    ``params["length"]`` is the expanded key length (default 32).
``tls13-sha256`` / ``tls13-sha384``
    A TLS 1.3 traffic secret (RFC 8446 7.1/7.3) of the suite's hash length (32 / 48 bytes).
    The needles are what a TLS stack derives from it and keeps in its record layer:
    ``HKDF-Expand-Label(secret, "key", "", L)`` raw for L = 16 and 32 (``key<L>-raw``), its
    AES schedule (``key<L>-natural`` / ``key<L>-word-swapped``) and the 12-byte
    ``HKDF-Expand-Label(secret, "iv", "", 12)`` (``iv-raw``).
``ovpn-epoch``
    An OpenVPN 2.7 epoch secret (32 bytes, ``crypto_epoch.c``): OVPN-Expand-Label is
    HKDF-Expand-SHA256 with the label prefix ``"ovpn "`` and an empty context. Needles: the
    ``data_key`` (16 and 32 bytes, raw and its AES schedule), the 12-byte ``data_iv`` and the
    next epoch secret ``datakey upd`` (``next-raw``).

    Every expand-label chain takes only candidates of its secret length, and refuses a
    candidate that ends in 16 zero bytes as undecided: a zero-padded copy of a shorter
    secret is the same HMAC key, so it would derive the same needles.
``chacha20-keystream``
    A 32-byte ChaCha20 key or a 64-byte SSH chacha20-poly1305 key (halves K2, K1): the
    cached key-stream block in the ChaCha context around each half (``ctx["read"]`` or
    ``ctx["readable"]``). ``proven`` (``derived-state:chacha20-keystream:<layout>``) only when
    every half is; see the ``chacha_state_proof`` primitive.

A large pass (``ctx["pending"]``: the keys the caller verifies in this pass, with
``ctx["readable"]`` and ``ctx["find_limit"]``, the hits its ``find`` returns per needle) is
searched with ONE sweep over the memory for the needles of every pending key
(``state_proof.NeedleSweep``, from SWEEP_MIN_NEEDLES needles on): the same hits as
``ctx["find"]``, which is used otherwise (a smaller pass, a ctx without those keys).
Preparing that pass is the dear part (pure-Python HMAC / HKDF per pending key), so it honours
``ctx["deadline"]`` (a ``time.monotonic()`` value): once it passes, the pass is left
unprepared (no sweep) and the verify searches with ``ctx["find"]``; the caller's budget,
checked between verifies, then stops the pass.

The primitives are the stdlib-only ``aes``, ``hkdf_midstate`` and ``state_proof`` (the
needle and search logic, shared with ``memdiver.ssh``; ``vol3plugins/linux/secrets/``),
bound by the loader (``REQUIRES_PRIMITIVES``). The
sample is optional and never carries key material: :func:`make_sample` only pins params.
"""
import json

KIND = "derived-state"
# AES_KEY_LENGTHS / AES_SCHEDULE_LENGTHS / SCHEDULE_NEEDLE_BYTES are ``state_proof``'s
# (read through :func:`_shared` at run time). These copies exist only because
# CANDIDATE_LENGTHS is needed at import, before the loader binds the primitive;
# tests pin them equal to state_proof's.
AES_KEY_LENGTHS = (16, 24, 32)
#: Whole-schedule lengths (recurrence mode) -> the key length they expand from.
AES_SCHEDULE_LENGTHS = {176: 16, 208: 24, 240: 32}
HMAC_SHA256_LENGTHS = (16, 20, 24, 32, 48, 64)
HMAC_SHA512_LENGTHS = (32, 48, 64, 128)
CANDIDATE_LENGTHS = tuple(sorted(set(AES_KEY_LENGTHS) | set(AES_SCHEDULE_LENGTHS)
                                 | set(HMAC_SHA256_LENGTHS) | set(HMAC_SHA512_LENGTHS)))
# Measured per verify() of a WRONG candidate over an 8 MiB memory image already read (the
# plugin reads it once per target), CPython 3.11.9 arm64: aes 3.6 ms (3 finds), hmac-sha256
# 4.8 ms (4 finds), hkdf-sha256 with the two gocryptfs infos 11.7 ms (10 finds). Rounded up
# for the HKDF chain, the dearest.
COST_US = 20000
SAMPLE_KIND = "none"
REQUIRES_PRIMITIVES = ("aes", "hkdf_midstate", "state_proof", "chacha", "chacha_state_proof")
SAMPLE_MAGIC = b"MDDERIVED1"
SAMPLE_MAX_BYTES = 8192
#: HKDF-Expand-Label chains: ``chain -> (hash, label prefix, secret length)``.
EXPAND_LABEL_CHAINS = {"tls13-sha256": ("sha256", b"tls13 ", 32),
                       "tls13-sha384": ("sha384", b"tls13 ", 48),
                       "ovpn-epoch": ("sha256", b"ovpn ", 32)}
#: The AEAD key lengths an expand-label chain derives (AES-128 / AES-256 or ChaCha20).
EXPAND_LABEL_KEY_LENGTHS = (16, 32)
#: The trailing zero run that marks a zero-padded copy of a shorter secret.
ZERO_PAD_TWIN = 16
CHAINS = ("aes", "hmac-sha256", "hmac-sha512", "hkdf-sha256", "chacha20-keystream",
          "tls13-sha256", "tls13-sha384", "ovpn-epoch")
CHACHA_CHAIN = "chacha20-keystream"
#: The chacha20-keystream chain's candidate lengths (one ChaCha20 key, an SSH key pair).
CHACHA_KEY_LENGTHS = (32, 64)
GOCRYPTFS_INFOS = ("AES-GCM file content encryption", "EME filename encryption")
NO_STATE = "no derived state resident"
#: A pass with ``ctx["deadline"]`` checks it every this many pending keys while it
#: prepares their needles (an hkdf-sha256 key costs ~1 ms in pure Python).
DEADLINE_CHECK_KEYS = 32
#: Schedule bytes searched after round key 0 (two round keys: 2^-256 by chance).
SCHEDULE_NEEDLE_BYTES = 32


def make_sample(chain=None, infos=None, length=None):
    """Pack optional params (``chain``, ``infos``, ``length``); never key material."""
    meta = {k: v for k, v in (("chain", chain), ("infos", list(infos) if infos else None),
                              ("length", length)) if v}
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
        raise ValueError("not a derived-state sample (bad magic)")
    try:
        meta = json.loads(sample[len(SAMPLE_MAGIC):].decode("utf-8"))
    except ValueError as exc:
        raise ValueError("malformed derived-state sample: %s" % exc)
    if not isinstance(meta, dict):
        raise ValueError("malformed derived-state sample: not an object")
    return meta


def build_oracle(params, sample):
    """Build a verifier; ``params`` override what the sample pins."""
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError("params must be a dict, not %s" % type(params).__name__)
    merged = dict(parse_sample(sample))
    merged.update({k: v for k, v in params.items() if v is not None})
    return DerivedStateOracle(merged)


def split_chain(chain):
    """``(base, info_or_None)`` of a chain name such as ``hkdf-sha256:<info>``."""
    base, sep, info = str(chain or "").partition(":")
    if base not in CHAINS:
        raise ValueError("chain must be one of %s (hkdf-sha256 may carry ':<info>'), not %r"
                         % (CHAINS, chain))
    if sep and base != "hkdf-sha256":
        raise ValueError("only hkdf-sha256 takes an ':<info>' suffix, not %r" % (chain,))
    return base, (info if sep else None)


def required_primitives(params, key_lengths):
    """The primitives verifying with *params* uses: ``chacha`` + ``chacha_state_proof`` for the
    ``chacha20-keystream`` chain, ``aes`` + ``hkdf_midstate`` + ``state_proof`` for every other
    (the default ``aes`` too). An unknown chain raises ``ValueError``."""
    base, _info = split_chain((params or {}).get("chain", "aes"))
    if base == CHACHA_CHAIN:
        return ("chacha", "chacha_state_proof")
    return ("aes", "hkdf_midstate", "state_proof")


def _infos(info, params):
    if info is not None:
        return (info,)
    infos = params.get("infos")
    if isinstance(infos, str):
        infos = (infos,)
    return tuple(str(i) for i in (infos or GOCRYPTFS_INFOS))


def _deadline(ctx):
    """``ctx["deadline"]`` (a ``time.monotonic()`` value), or None when absent / unusable."""
    deadline = ctx.get("deadline")
    return float(deadline) if isinstance(deadline, (int, float)) else None


def _aes():
    return globals().get("aes")


def _hkdf():
    return globals().get("hkdf_midstate")


def _core():
    return globals().get("state_proof")


def _chacha():
    return globals().get("chacha")


def _chacha_core():
    return globals().get("chacha_state_proof")


def _shared(name):
    """``state_proof``'s constant *name*; this module's import-time copy until it is bound."""
    core = _core()
    return getattr(core, name) if core is not None else globals()[name]


# --------------------------------------------------------------------------- needles
# The logic lives in the ``state_proof`` primitive (shared with ``memdiver.ssh``); these
# names keep this module's API.


def schedule_needles(key, prefix=""):
    """``[(encoding, needle)]``: the schedule after round key 0, natural and word-swapped."""
    return _core().schedule_needles(_aes(), key, prefix)


def aes_needles(key):
    """The candidate's schedule needles, plus those of a word-swapped candidate."""
    return _core().aes_needles(_aes(), key)


def hmac_needles(key, hash_name):
    return _core().hmac_needles(_hkdf(), key, hash_name)


def hkdf_needles(master, infos, length):
    """PRK midstates plus every expanded key (raw and, AES-sized, its schedules)."""
    return _core().hkdf_needles(_aes(), _hkdf(), master, infos, length)


def expand_label(secret, prefix, label, length, hash_name):
    """HKDF-Expand-Label with an empty context (RFC 8446 7.1, OpenVPN's ``"ovpn "`` twin)."""
    full = bytes(prefix) + bytes(label)
    info = (int(length).to_bytes(2, "big") + bytes((len(full),)) + full + b"\x00")
    return _hkdf().hkdf_expand(secret, info, length, hash_name)


def expand_label_needles(chain, secret):
    """``[(encoding, needle)]`` a stack derives from *secret* under an expand-label *chain*.

    Raises ValueError for a candidate of the wrong length or a zero-padded twin."""
    hash_name, prefix, secret_length = EXPAND_LABEL_CHAINS[chain]
    secret = bytes(secret)
    if len(secret) != secret_length:
        raise ValueError("chain %s takes %d-byte secrets, got %d"
                         % (chain, secret_length, len(secret)))
    if not any(secret[-ZERO_PAD_TWIN:]):
        raise ValueError("the candidate ends in %d zero bytes (a zero-padded twin)"
                         % ZERO_PAD_TWIN)
    if chain == "ovpn-epoch":
        key_label, iv_label = b"data_key", b"data_iv"
    else:
        key_label, iv_label = b"key", b"iv"
    needles = []
    for length in EXPAND_LABEL_KEY_LENGTHS:
        key = expand_label(secret, prefix, key_label, length, hash_name)
        needles.append(("key%d-raw" % length, key))
        needles.extend(schedule_needles(key, "key%d-" % length))
    needles.append(("iv-raw", expand_label(secret, prefix, iv_label, 12, hash_name)))
    if chain == "ovpn-epoch":
        needles.append(("next-raw", expand_label(secret, prefix, b"datakey upd", 32, hash_name)))
    return needles


def schedule_is_consistent(blob):
    """The encoding (``natural``/``word-swapped``) under which *blob* is an AES schedule."""
    return _core().schedule_is_consistent(_aes(), blob)


# --------------------------------------------------------------------------- search


def foreign_hits(hits, needle_length, own_start, own_length):
    """Hits not lying wholly inside the candidate's own bytes ``[own_start, +own_length)``."""
    return _core().foreign_hits(hits, needle_length, own_start, own_length)


def search(find, needles, own_start, own_length):
    """``{encoding: hit count}`` of every needle found outside the candidate's bytes."""
    return _core().search(find, needles, own_start, own_length)


class DerivedStateOracle:
    """Proves a key by finding state derived from it in the same memory."""

    def __init__(self, params):
        self.chain, info = split_chain(params.get("chain", "aes"))
        self.infos = _infos(info, params)
        self.length = int(params.get("length", 32))
        if not 1 <= self.length <= 255 * 32:
            raise ValueError("length must be 1..8160 bytes, not %r" % (self.length,))
        self.candidate_lengths = self._lengths()
        self.unique = False
        self._pass = None  # (pending, id(runs), sweep or None, {key: needles}) of the pass

    def _lengths(self):
        if self.chain == "aes":
            return tuple(sorted(set(_shared("AES_KEY_LENGTHS"))
                                | set(_shared("AES_SCHEDULE_LENGTHS"))))
        if self.chain == "hmac-sha512":
            return HMAC_SHA512_LENGTHS
        if self.chain == CHACHA_CHAIN:
            return CHACHA_KEY_LENGTHS
        if self.chain in EXPAND_LABEL_CHAINS:
            return (EXPAND_LABEL_CHAINS[self.chain][2],)
        return HMAC_SHA256_LENGTHS

    def verify(self, candidate, ctx=None):
        """Return a plain-dict verdict; never raises, never ``rejected``."""
        try:
            return self._verify(candidate, ctx or {})
        except Exception as exc:  # the contract: a verdict, never an exception
            return self._verdict("error", "verify failed: %r" % (exc,))

    def _verify(self, candidate, ctx):
        missing = [n for n in required_primitives({"chain": self.chain}, ())
                   if globals().get(n) is None]
        if missing:
            return self._verdict("error", "primitive %s is not available" % ", ".join(missing))
        if self.chain == CHACHA_CHAIN:
            return self._verify_chacha(candidate, ctx)
        if not isinstance(candidate, (bytes, bytearray, memoryview)) or not bytes(candidate):
            return self._verdict("error", "candidate must be non-empty bytes")
        key = bytes(candidate)
        if self.chain == "aes" and len(key) in _shared("AES_SCHEDULE_LENGTHS"):
            return self._recurrence(key)
        if self.chain in EXPAND_LABEL_CHAINS:
            try:
                expand_label_needles(self.chain, key)
            except ValueError as exc:
                return self._absent(str(exc))
        find = ctx.get("find")
        if not callable(find):
            return self._verdict("error", "ctx['find'] is missing: no memory to search")
        sweep, needles = self._pass_sweep(ctx), self._cached_needles(key)
        if sweep is not None and all(sweep.find(n) is not None for _e, n in needles):
            find = sweep.find
        return self._judge(search(find, needles, ctx.get("offset"), len(key)))

    def _needles(self, key):
        if self.chain in EXPAND_LABEL_CHAINS:
            return expand_label_needles(self.chain, key)
        return _core().chain_needles(_aes(), _hkdf(), self.chain, key, self.infos, self.length)

    def _cached_needles(self, key):
        cache = self._pass[3] if self._pass is not None else {}
        if key not in cache:
            cache[key] = self._needles(key)
        return cache[key]

    def _pass_sweep(self, ctx):
        """The pass's ``NeedleSweep`` (built once per pass), or None: no ``pending`` /
        ``readable`` / ``find_limit`` in ctx, or fewer than SWEEP_MIN_NEEDLES needles."""
        pending, readable, limit = ctx.get("pending"), ctx.get("readable"), ctx.get("find_limit")
        if not pending or not callable(readable) or not isinstance(limit, int):
            self._pass = None  # no pass: never grow an earlier pass's needle cache
            return None
        runs = readable()
        if self._pass is None or self._pass[0] is not pending or self._pass[1] != id(runs):
            self._pass = (pending, id(runs), None, {})
            deadline = _deadline(ctx)
            needles = self._pass_needles(pending, deadline)
            if needles is not None and len(needles) >= _core().SWEEP_MIN_NEEDLES:
                sweep = _core().NeedleSweep(runs, needles, limit, deadline)
                if getattr(sweep, "complete", True):
                    self._pass = (pending, id(runs), sweep, self._pass[3])
        return self._pass[2]

    def _pass_needles(self, pending, deadline=None):
        """Every needle of the pending keys this chain searches memory for; None when
        *deadline* (``time.monotonic()``) passed first (the pass is then not prepared)."""
        needles = set()
        for index, key in enumerate(pending):
            if index % DEADLINE_CHECK_KEYS == 0 and _core().deadline_passed(deadline):
                return None
            key = bytes(key)
            if len(key) not in self.candidate_lengths or (
                    self.chain == "aes" and len(key) in _shared("AES_SCHEDULE_LENGTHS")):
                continue
            try:
                needles.update(n for _e, n in self._cached_needles(key))
            except ValueError:
                continue
        return needles

    def _verify_chacha(self, candidate, ctx):
        """The ``chacha20-keystream`` chain: every half's cached key-stream block (its
        primitives checked by :meth:`_verify`)."""
        if not isinstance(candidate, (bytes, bytearray, memoryview)) or not bytes(candidate):
            return self._verdict("error", "candidate must be non-empty bytes")
        key = bytes(candidate)
        if len(key) not in CHACHA_KEY_LENGTHS:
            return self._verdict("error", "a ChaCha20 key is 32 bytes (64 for SSH), got %d"
                                 % len(key))
        find, read = ctx.get("find"), self._chacha_reader(ctx)
        if not callable(find) or read is None:
            return self._verdict("error", "ctx['find'] and ctx['read'] (or ctx['readable']) "
                                          "are needed: no memory to search")
        result = _chacha_core().prove_key(_chacha(), find, read, key)
        halves = dict((name, [dict(h) for h in hits]) for name, hits in result["halves"])
        if not result["proven"]:
            proven = [name for name, hits in result["halves"] if hits]
            verdict = self._absent("chain %s searched; halves proven: %s"
                                   % (self.chain, "+".join(proven) or "none"))
            verdict["derived"]["halves"] = halves
            return verdict
        return self._verdict("proven", _chacha_core().detail(result),
                             {"chain": self.chain, "encodings": _chacha_core().layouts(result),
                              "halves": halves})

    @staticmethod
    def _chacha_reader(ctx):
        read = ctx.get("read")
        if callable(read):
            return read
        readable = ctx.get("readable")
        runs = readable() if callable(readable) else readable
        return _chacha_core().reader_from_runs(runs) if runs is not None else None

    def _recurrence(self, blob):
        encoding = schedule_is_consistent(blob)
        if encoding is None:
            return self._absent("the %d bytes are not a consistent AES schedule" % len(blob))
        return self._verdict("proven", "derived-state:aes-recurrence:%s" % encoding,
                             {"chain": "aes-recurrence", "encodings": [encoding],
                              "key_length": _shared("AES_SCHEDULE_LENGTHS")[len(blob)]})

    def _judge(self, counts):
        if not counts:
            return self._absent("chain %s searched" % self.chain)
        detail = _core().detail(self.chain, counts)
        return self._verdict("proven", detail, {"chain": self.chain, "encodings": sorted(counts),
                                                "hits": dict(counts)})

    def _absent(self, why):
        verdict = self._verdict("error", "%s; %s" % (NO_STATE, why), {"chain": self.chain})
        verdict["undecided"] = True
        return verdict

    def _verdict(self, status, detail, derived=None):
        return {"status": status, "kind": KIND, "detail": detail, "derived": derived or {}}
