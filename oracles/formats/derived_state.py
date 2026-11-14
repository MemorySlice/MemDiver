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
  32-byte pseudorandom function output cannot be in memory by chance, so the key that
  produced it was used by a process here. Detail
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
REQUIRES_PRIMITIVES = ("aes", "hkdf_midstate", "state_proof")
SAMPLE_MAGIC = b"MDDERIVED1"
SAMPLE_MAX_BYTES = 8192
CHAINS = ("aes", "hmac-sha256", "hmac-sha512", "hkdf-sha256")
GOCRYPTFS_INFOS = ("AES-GCM file content encryption", "EME filename encryption")
NO_STATE = "no derived state resident"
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


def _infos(info, params):
    if info is not None:
        return (info,)
    infos = params.get("infos")
    if isinstance(infos, str):
        infos = (infos,)
    return tuple(str(i) for i in (infos or GOCRYPTFS_INFOS))


def _aes():
    return globals().get("aes")


def _hkdf():
    return globals().get("hkdf_midstate")


def _core():
    return globals().get("state_proof")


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

    def _lengths(self):
        if self.chain == "aes":
            return tuple(sorted(set(_shared("AES_KEY_LENGTHS"))
                                | set(_shared("AES_SCHEDULE_LENGTHS"))))
        if self.chain == "hmac-sha512":
            return HMAC_SHA512_LENGTHS
        return HMAC_SHA256_LENGTHS

    def verify(self, candidate, ctx=None):
        """Return a plain-dict verdict; never raises, never ``rejected``."""
        try:
            return self._verify(candidate, ctx or {})
        except Exception as exc:  # the contract: a verdict, never an exception
            return self._verdict("error", "verify failed: %r" % (exc,))

    def _verify(self, candidate, ctx):
        missing = [n for n, p in (("aes", _aes()), ("hkdf_midstate", _hkdf()),
                                  ("state_proof", _core())) if p is None]
        if missing:
            return self._verdict("error", "primitive %s is not available" % ", ".join(missing))
        if not isinstance(candidate, (bytes, bytearray, memoryview)) or not bytes(candidate):
            return self._verdict("error", "candidate must be non-empty bytes")
        key = bytes(candidate)
        if self.chain == "aes" and len(key) in _shared("AES_SCHEDULE_LENGTHS"):
            return self._recurrence(key)
        find = ctx.get("find")
        if not callable(find):
            return self._verdict("error", "ctx['find'] is missing: no memory to search")
        return self._judge(search(find, self._needles(key), ctx.get("offset"), len(key)))

    def _needles(self, key):
        return _core().chain_needles(_aes(), _hkdf(), self.chain, key, self.infos, self.length)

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
