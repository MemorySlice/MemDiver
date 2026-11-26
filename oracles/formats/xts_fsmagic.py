"""dm-crypt / VeraCrypt data-area oracle: a volume key is proven by the filesystem it decrypts.

The candidate is a dm-crypt volume key as the kernel holds it (``key1 || key2`` for XTS).
The evidence is the first bytes of the volume's ENCRYPTED data area (e.g. recovered from
the page cache of a loop-mounted container file). Decrypting them with the right key gives
a well-formed filesystem head; ``fsmagic.best_match`` scores that structure in bits (the
bits a random plaintext would have to hit by chance) and ``min_bits`` (default 64) is the
proof threshold. No header, password or KDF is involved, which is why this is the proof for
VeraCrypt: its header is encrypted under the password-derived key, so it cannot prove a
master key recovered from memory, while its data area can.

Verdicts:

* ``proven``   -- a filesystem / volume head with at least ``min_bits`` bits decrypts out.
* ``rejected`` -- the key is the wrong length for the cipher spec, or (ONLY when the sample
  names the filesystem) the decrypted probe blocks show none of its magics and look random,
  or no head is found and every written unit decrypts to >= 7.0 bits/byte of entropy.
* ``error``    -- no verdict: ``no-written-units`` (every sampled unit is all-zero
  ciphertext, i.e. never written or not resident), ``plaintext-structured-unrecognized``
  (some unit decrypts to structured bytes yet no known head: a filesystem this module does
  not know, or a wrong ``fs`` / geometry), or ``unrecognized-fs-unknown`` (random-looking
  plaintext, but with ``fs="unknown"`` the sample cannot say that the key is wrong).

Exclude all-zero ciphertext units from the evidence.

Geometry (as in the dm table ``<start> <len> crypt <spec> <key> <iv_offset> <dev>
<offset> [sector_size:N] [iv_large_sectors]``): ``spec`` is ``<cipher>-<chain>-<iv>`` with
``cipher`` ``aes``, ``serpent`` or ``twofish``, ``chain`` ``xts`` or ``cbc`` and ``iv``
``plain64``, ``plain``, ``plain64be`` or ``essiv:sha256`` (``aes-xts-plain64``,
``serpent-cbc-essiv:sha256``, ...). Cipher cascades (VeraCrypt ``aes-twofish-serpent``,
``serpent-twofish-aes``, ...) are NOT supported: such a volume chains several keys through
several ciphers, and this oracle decrypts with exactly one cipher and one key;
``sector_size`` the encryption unit (512..4096); ``iv_offset`` the table's IV offset in
512-byte sectors; ``iv_large`` the ``iv_large_sectors`` option; ``data_offset`` the byte
offset of the data area in the container (informational, and the base of ``veracrypt``).
Aliases: ``iv_mode`` = ``plain64`` | ``plain`` | ``plain64be`` | ``essiv-sha256`` |
``veracrypt`` sets the IV part of ``spec`` and keeps its cipher (``essiv-sha256`` always
means ``<cipher>-cbc-essiv:sha256``: name ``<cipher>-xts-essiv:sha256`` in ``spec`` for XTS;
``veracrypt`` = ``<cipher>-xts-plain64`` with ``iv_offset = data_offset / 512``, ``data_offset`` defaulting to
131072, i.e. ``iv_offset`` 256, as cryptsetup's tcrypt mapping does); ``first_unit`` is the
IV sector of the data area's first unit (it sets ``iv_offset``: equal to it, or shifted left
by ``log2(sector_size / 512)`` with ``iv_large``).

Sample (``make_sample``, at most 8 KiB)::

    b"MDXF" || u8 version (1) || BE16 len(header) || header JSON || payload
    header  = {"spec", "sector_size", "iv_offset", "iv_large", "data_offset", "fs",
               "extents": [[rel_offset, length], ...]}   (+ optional "key_bytes")
    payload = the ciphertext of every extent, concatenated in order

``rel_offset`` counts from the start of the data area (= the decrypted device offset that
``fsmagic`` reads) and is a multiple of ``sector_size``; a length is a multiple of 16 (a
shorter last unit is a prefix of that unit, which XTS and CBC decrypt alike). The default
extent is ``[0, 4096)``; ``btrfs_unit=True`` (implied by ``fs="btrfs"``) adds the 512 bytes
at 64 KiB holding the btrfs magic. The sample holds ciphertext only.

The crypto lives in the stdlib-only primitives ``aes`` (``dm_decrypt_unit``,
``dm_decrypt_block``, ``dm_iv_sector``), ``blockmodes`` (the same dm-crypt XTS / CBC / IV
semantics for any 16-byte block cipher), ``serpent`` and ``twofish`` (``new(key)`` cipher
factories handed to ``blockmodes.dm_decrypt_unit``) and ``fsmagic`` (``classify``,
``best_match``, ``PROBES``), bound by the loader (see ``REQUIRES_PRIMITIVES``); ``aes`` uses
``cryptography`` when importable and pure Python otherwise, Serpent and Twofish are always
pure Python. When a primitive the spec needs is not loaded ``verify`` returns an ``error``
verdict naming it.

XTS takes 32, 48 and 64-byte keys (AES-128/192/256-XTS), including equal-half keys: a real
Linux 6.12 dm-crypt accepted all of them, and its ciphertext for every spec above, key size
and sector geometry is pinned in tests/fixtures/dmcrypt_kernel_vectors (``aes`` routes the
shapes OpenSSL's own XTS refuses through a composed two-ECB path). Serpent and Twofish take
the same lengths (XTS 32/48/64, CBC 16/24/32); ``blockmodes``, ``serpent`` and ``twofish``
are pinned to real-kernel Serpent / Twofish dm-crypt ciphertext in the same fixture.
"""
import collections
import json
import math
import re
import struct

KIND = "xts-fsmagic"
CANDIDATE_LENGTHS = (16, 24, 32, 48, 64)
# Measured per verify() of a WRONG candidate, best of 3 x 3000, CPython 3.11.9 /
# cryptography 46.0.3, Apple M1 Max, ext4 sample with 4096-byte units: 19.5 us when the sample
# names its filesystem (the probe rejects after one short decryption), 172 us with
# fs="unknown" (every candidate is fully decrypted and its entropy measured).
# A WRONG 48-byte (AES-192-XTS) candidate on the same ext4 sample (same method/machine,
# ext4_csum head, one run measuring both): 26.8 us named / 167 us fs="unknown", against
# 11.6 / 118 us for a 64-byte one in that run; 48 goes through the composed two-ECB path,
# not OpenSSL's XTS. 48-byte volumes are rare, so COST_US keeps the 32/64-byte figure.
# oracle.cost_us reports the one that applies.
# COST_US / UNKNOWN_FS_COST_US are these AES figures (the module-level contract constant).
COST_US = 20
UNKNOWN_FS_COST_US = 180
# Serpent / Twofish: pure Python only (no library exposes them), so these ARE pure-Python
# figures and the oracle reports backend "<cipher>/pure-python", not the bare "pure-python"
# a generated plugin multiplies by 20. Measured per verify() of a WRONG candidate, best of
# 3 x 20, same machine/interpreter, ext4 sample with 4096-byte units (xts-plain64):
# serpent 3.72 / 3.62 ms named (32 / 64-byte key), 4.27 / 4.30 ms fs="unknown"; twofish
# 2.92 / 3.11 ms named, 5.89 / 6.57 ms fs="unknown". Key setup (~1 ms per Serpent or Twofish
# key; XTS keys two, ESSIV a third) dominates, which is why the probe decrypts the unit's
# prefix in one call. oracle.cost_us reports the figure of the oracle's own cipher.
COST_US_BY_CIPHER = {"aes": COST_US, "serpent": 3700, "twofish": 3100}
UNKNOWN_FS_COST_US_BY_CIPHER = {"aes": UNKNOWN_FS_COST_US, "serpent": 4300, "twofish": 6600}
SAMPLE_KIND = ("the first ciphertext bytes of a dm-crypt / VeraCrypt data area (default 4 KiB) "
               "+ its dm geometry (spec, sector_size, iv_offset, iv_large) and filesystem")
REQUIRES_PRIMITIVES = ("aes", "fsmagic", "blockmodes", "serpent", "twofish")

SAMPLE_MAGIC = b"MDXF"
SAMPLE_VERSION = 1
SAMPLE_MAX_BYTES = 8192
SAMPLE_PARSE_MAX_BYTES = 1 << 20
DEFAULT_EXTENT_BYTES = 4096
BTRFS_UNIT_OFFSET = 0x10000
BTRFS_UNIT_BYTES = 512
VERACRYPT_DATA_OFFSET = 131072
DM_SECTOR_BYTES = 512
AES_BLOCK = 16
DEFAULT_MIN_BITS = 64
RANDOM_ENTROPY_BITS = 7.0
MIN_ENTROPY_SAMPLE = 256  # fewer plaintext bytes say nothing reliable about entropy
RANDOM_PROBE_DISTINCT = 14  # 16 random bytes have >= 14 distinct values ~99% of the time

CIPHERS = ("aes", "serpent", "twofish")
_CHAIN_IVS = ("xts-plain64", "xts-plain", "xts-plain64be", "xts-essiv:sha256",
              "cbc-plain64", "cbc-plain", "cbc-plain64be", "cbc-essiv:sha256")
SPECS = tuple("%s-%s" % (cipher, tail) for cipher in CIPHERS for tail in _CHAIN_IVS)
IV_MODES = ("plain64", "plain", "plain64be", "essiv-sha256", "veracrypt")
FS_NAMES = ("ext4", "xfs", "vfat", "ntfs", "lvm2", "swap", "gpt", "btrfs", "unknown")
FS_ALIASES = {"ext2": "ext4", "ext3": "ext4", "fat": "vfat", "fat12": "vfat", "fat16": "vfat",
              "fat32": "vfat", "msdos": "vfat", "exfat": "unknown", "": "unknown",
              "auto": "unknown", "none": "unknown"}
# (cipher, chain) -> key lengths; XTS keys are key1||key2 (two equal halves).
KEY_LENGTHS = dict(((cipher, chain), lengths) for cipher in CIPHERS
                   for chain, lengths in (("xts", (32, 48, 64)), ("cbc", (16, 24, 32))))
# LVM2 may put its label in any of sectors 0..3; fsmagic.PROBES lists sector 1 only.
_EXTRA_PROBES = (("lvm2", 0x000, b"LABELONE"), ("lvm2", 0x400, b"LABELONE"),
                 ("lvm2", 0x600, b"LABELONE"))
_SPEC_RE = re.compile(r"^(aes|serpent|twofish)-(xts|cbc)-(plain64be|plain64|plain|essiv:sha256)$")


# --------------------------------------------------------------------------
# Geometry
# --------------------------------------------------------------------------

def _as_int(value, name, low=0):
    if isinstance(value, bool) or not isinstance(value, int) or value < low:
        raise ValueError("%s must be an integer >= %d, not %r" % (name, low, value))
    return value


def canonical_fs(fs):
    """``"ext3"`` -> ``"ext4"``, ``None`` -> ``"unknown"``; ValueError for anything unknown."""
    name = "unknown" if fs is None else str(fs).strip().lower()
    name = FS_ALIASES.get(name, name)
    if name not in FS_NAMES:
        raise ValueError("unknown filesystem %r; known: %s" % (fs, ", ".join(FS_NAMES)))
    return name


def canonical_spec(spec, iv_mode=None):
    """The dm cipher spec, with ``iv_mode`` (an alias) replacing its IV part."""
    spec = str(spec or "aes-xts-plain64").strip().lower()
    match = _SPEC_RE.match(spec)
    if match is None or spec not in SPECS:
        raise ValueError("unsupported dm-crypt spec %r; supported: %s (cascades are not)"
                         % (spec, ", ".join(SPECS)))
    cipher, chain = match.group(1), match.group(2)
    if iv_mode is None:
        return spec
    mode = str(iv_mode).strip().lower()
    if mode not in IV_MODES:
        raise ValueError("iv_mode must be one of %s, not %r" % (", ".join(IV_MODES), iv_mode))
    if mode == "essiv-sha256":
        return "%s-cbc-essiv:sha256" % cipher
    if mode == "veracrypt":
        if chain != "xts":
            raise ValueError("iv_mode veracrypt is %s-xts-plain64, not %s" % (cipher, spec))
        return "%s-xts-plain64" % cipher
    return "%s-%s-%s" % (cipher, chain, mode)


def spec_cipher(spec):
    """``"serpent"`` of ``"serpent-xts-plain64"``."""
    return spec.split("-")[0]


def _spec_key_lengths(spec):
    cipher, chain = spec.split("-")[:2]
    return KEY_LENGTHS[(cipher, chain)]


def _unit_shift(sector_size):
    return (sector_size // DM_SECTOR_BYTES).bit_length() - 1


def resolve_geometry(spec="aes-xts-plain64", sector_size=512, iv_offset=0, iv_large=False,
                     data_offset=0, iv_mode=None, first_unit=None, key_bytes=None):
    """Canonical geometry dict; the ``iv_mode`` / ``first_unit`` aliases are folded in."""
    sector_size = _as_int(sector_size, "sector_size", DM_SECTOR_BYTES)
    if sector_size > 4096 or sector_size & (sector_size - 1):
        raise ValueError("sector_size must be a power of two in 512..4096, not %d" % sector_size)
    iv_offset = _as_int(iv_offset, "iv_offset")
    data_offset = _as_int(data_offset, "data_offset")
    if not isinstance(iv_large, bool):
        raise ValueError("iv_large must be a bool, not %r" % (iv_large,))
    spec = canonical_spec(spec, iv_mode)
    if iv_mode is not None and str(iv_mode).strip().lower() == "veracrypt":
        data_offset = data_offset or VERACRYPT_DATA_OFFSET
        iv_offset = _agree(iv_offset, data_offset // DM_SECTOR_BYTES, "iv_offset (veracrypt)")
    if first_unit is not None:
        unit_iv = _as_int(first_unit, "first_unit")
        iv_offset = _agree(iv_offset, unit_iv << _unit_shift(sector_size) if iv_large
                           else unit_iv, "iv_offset (first_unit)")
    geometry = {"spec": spec, "sector_size": sector_size, "iv_offset": iv_offset,
                "iv_large": iv_large, "data_offset": data_offset}
    if key_bytes is not None:
        allowed = _spec_key_lengths(spec)
        if _as_int(key_bytes, "key_bytes", 1) not in allowed:
            raise ValueError("key_bytes %d does not fit %s (%s)" % (key_bytes, spec, allowed))
        geometry["key_bytes"] = key_bytes
    return geometry


def _agree(given, derived, name):
    if given not in (0, derived):
        raise ValueError("%s: %d contradicts the derived %d" % (name, given, derived))
    return derived


def key_lengths(geometry):
    """Exact candidate lengths for this geometry."""
    if geometry.get("key_bytes"):
        return (geometry["key_bytes"],)
    return _spec_key_lengths(geometry["spec"])


# --------------------------------------------------------------------------
# Sample blob
# --------------------------------------------------------------------------

def make_sample(data_area, spec="aes-xts-plain64", sector_size=512, iv_offset=0,
                iv_large=False, data_offset=0, fs="unknown", btrfs_unit=False,
                iv_mode=None, first_unit=None, key_bytes=None):
    """Pack the first ciphertext bytes of a data area plus its geometry (<= 8 KiB).

    ``data_area`` starts at the first byte of the encrypted data area (the container offset
    ``data_offset``). The first 4 KiB are kept, plus 512 bytes at 64 KiB with ``btrfs_unit``.
    """
    if not isinstance(data_area, (bytes, bytearray, memoryview)):
        raise ValueError("data_area must be bytes")
    data_area = bytes(data_area)
    geometry = resolve_geometry(spec, sector_size, iv_offset, iv_large, data_offset,
                                iv_mode, first_unit, key_bytes)
    fs = canonical_fs(fs)
    head = min(DEFAULT_EXTENT_BYTES, len(data_area)) // AES_BLOCK * AES_BLOCK
    if not head:
        raise ValueError("data_area holds no whole 16-byte block")
    extents = [(0, data_area[:head])]
    if btrfs_unit or fs == "btrfs":
        end = BTRFS_UNIT_OFFSET + BTRFS_UNIT_BYTES
        if len(data_area) < end:
            raise ValueError("btrfs_unit needs %d bytes of data_area, got %d" % (end, len(data_area)))
        extents.append((BTRFS_UNIT_OFFSET, data_area[BTRFS_UNIT_OFFSET:end]))
    header = dict(geometry, fs=fs, extents=[[rel, len(buf)] for rel, buf in extents])
    head_json = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    blob = (SAMPLE_MAGIC + struct.pack(">BH", SAMPLE_VERSION, len(head_json)) + head_json
            + b"".join(buf for _, buf in extents))
    if len(blob) > SAMPLE_MAX_BYTES:
        raise ValueError("sample is %d bytes, over the %d cap" % (len(blob), SAMPLE_MAX_BYTES))
    return blob


def sample_from_file(raw, params=None):
    """A sample from a raw container file, cut at the geometry's ``data_offset``.

    ``make_sample(raw)`` treats byte 0 as the data area, which for a VeraCrypt volume (or a
    LUKS image) is the header, so the right key would decrypt garbage. The oracle ``params``
    (``iv_mode``, ``data_offset``, ``spec``, ``sector_size``, ``iv_offset``, ``fs``, ...) say
    where the data area starts and how it is encrypted, exactly as ``build_oracle`` reads them.
    """
    params = dict(params or {})
    given = dict((k, params[k]) for k in _GEOMETRY_KEYS if params.get(k) is not None)
    geometry = resolve_geometry(iv_mode=params.get("iv_mode"),
                                first_unit=params.get("first_unit"), **given)
    raw = bytes(raw)
    start = geometry["data_offset"]
    if start >= len(raw):
        raise ValueError("data_offset %d is past the end of a %d-byte file" % (start, len(raw)))
    return make_sample(raw[start:], fs=params.get("fs", "unknown"), **geometry)


def parse_sample(sample):
    """``(header dict, [(rel_offset, ciphertext), ...])`` of a make_sample() blob."""
    if not isinstance(sample, (bytes, bytearray, memoryview)):
        raise ValueError("sample must be bytes")
    sample = bytes(sample)
    start = len(SAMPLE_MAGIC) + 3
    if not sample.startswith(SAMPLE_MAGIC) or len(sample) < start:
        raise ValueError("not an xts-fsmagic sample (bad magic or too short)")
    if len(sample) > SAMPLE_PARSE_MAX_BYTES:
        raise ValueError("xts-fsmagic sample of %d bytes is implausibly large" % len(sample))
    version, head_len = struct.unpack_from(">BH", sample, len(SAMPLE_MAGIC))
    if version != SAMPLE_VERSION:
        raise ValueError("xts-fsmagic sample version %d is not %d" % (version, SAMPLE_VERSION))
    header = json.loads(sample[start:start + head_len].decode("utf-8"))
    if not isinstance(header, dict):
        raise ValueError("xts-fsmagic sample header is not a JSON object")
    return header, _split_extents(header, sample[start + head_len:])


def _split_extents(header, payload):
    raw = header.get("extents")
    if not isinstance(raw, list) or not raw:
        raise ValueError("xts-fsmagic sample header has no extents")
    sector_size = header.get("sector_size", 512)
    extents, at = [], 0
    for item in raw:
        if not (isinstance(item, list) and len(item) == 2):
            raise ValueError("extent %r is not [rel_offset, length]" % (item,))
        rel, length = _as_int(item[0], "extent offset"), _as_int(item[1], "extent length", 1)
        if isinstance(sector_size, int) and sector_size > 0 and rel % sector_size:
            raise ValueError("extent offset %d is not aligned to sector_size %d" % (rel, sector_size))
        if length % AES_BLOCK:
            raise ValueError("extent length %d is not a multiple of 16" % length)
        extents.append((rel, payload[at:at + length]))
        at += length
    if at != len(payload):
        raise ValueError("extents cover %d bytes but the payload holds %d" % (at, len(payload)))
    return extents


# --------------------------------------------------------------------------
# The oracle
# --------------------------------------------------------------------------

_GEOMETRY_KEYS = ("spec", "sector_size", "iv_offset", "iv_large", "data_offset", "key_bytes")


def build_oracle(params, sample):
    """Build a verifier.

    ``params`` (all optional) override the sample: ``spec``, ``sector_size``, ``iv_offset``,
    ``iv_large``, ``data_offset``, ``key_bytes``, ``fs``, and the aliases ``iv_mode`` and
    ``first_unit``; plus ``min_bits`` (default 64) and ``entropy_min`` (default 7.0).
    """
    if params is None:
        params = {}
    if not isinstance(params, dict):
        raise ValueError("params must be a dict, not %s" % type(params).__name__)
    header, extents = parse_sample(sample)
    merged = {k: header.get(k) for k in _GEOMETRY_KEYS if header.get(k) is not None}
    merged.update({k: params[k] for k in _GEOMETRY_KEYS if params.get(k) is not None})
    geometry = resolve_geometry(iv_mode=params.get("iv_mode"),
                                first_unit=params.get("first_unit"), **merged)
    fs = canonical_fs(params.get("fs", header.get("fs")))
    min_bits = _as_int(params.get("min_bits", DEFAULT_MIN_BITS), "min_bits", 1)
    entropy_min = float(params.get("entropy_min", RANDOM_ENTROPY_BITS))
    return XtsFsmagicOracle(geometry, fs, extents, min_bits, entropy_min)


def _primitives():
    return globals().get("aes"), globals().get("fsmagic")


def _needed_primitives(cipher):
    """Primitive names the cipher's decryption path needs (``fsmagic`` judges the result)."""
    return ("aes", "fsmagic") if cipher == "aes" else ("blockmodes", cipher, "fsmagic")


def _missing_primitives(cipher):
    return [name for name in _needed_primitives(cipher) if globals().get(name) is None]


class _AesUnits:
    """dm-crypt units through the ``aes`` primitive's own optimized dm path (unchanged)."""

    def __init__(self, aes, spec, backend=None):
        self.aes, self.spec = aes, spec
        self.backend = backend or aes.backend()

    def iv_sector(self, dm_sector, iv_offset, sector_size, iv_large):
        return self.aes.dm_iv_sector(dm_sector, iv_offset, sector_size, iv_large)

    def decrypt_unit(self, key, iv, unit):
        return self.aes.dm_decrypt_unit(key, self.spec, iv, unit)

    def decrypt_blocks(self, key, iv, unit, first, last):
        """Blocks ``first..last`` of the plaintext unit.

        Pure Python decrypts only the 1-2 blocks needed (``dm_decrypt_block``); with an
        accelerated ``aes`` one library call over the unit's prefix is cheaper than the two
        single-block calls (measured 14 vs 27 us for the ext4 probe at 0x438).
        """
        if self.backend == "cryptography":
            prefix = self.aes.dm_decrypt_unit(key, self.spec, iv, unit[:(last + 1) * AES_BLOCK])
            return prefix[first * AES_BLOCK:]
        return b"".join(self.aes.dm_decrypt_block(key, self.spec, iv, unit, i)
                        for i in range(first, last + 1))


class _BlockmodesUnits:
    """dm-crypt units of Serpent / Twofish: ``blockmodes`` driving the cipher's factory."""

    def __init__(self, blockmodes, cipher_module, spec):
        self.blockmodes, self.new_cipher, self.spec = blockmodes, cipher_module.new, spec
        # Not the bare "pure-python": COST_US_BY_CIPHER already is the pure-Python figure,
        # so a generated plugin must not apply its x20 accelerated-to-pure factor.
        self.backend = "%s/pure-python" % spec_cipher(spec)

    def iv_sector(self, dm_sector, iv_offset, sector_size, iv_large):
        return self.blockmodes.dm_iv_sector(dm_sector, iv_offset, sector_size, iv_large)

    def decrypt_unit(self, key, iv, unit):
        return self.blockmodes.dm_decrypt_unit(self.new_cipher, key, self.spec, iv, unit)

    def decrypt_blocks(self, key, iv, unit, first, last):
        """Blocks ``first..last``: the unit's prefix in one call (key setup dominates)."""
        return self.decrypt_unit(key, iv, unit[:(last + 1) * AES_BLOCK])[first * AES_BLOCK:]


def _unit_cipher(spec, backend=None):
    """The unit decryptor for ``spec``, or ``None`` when a primitive it needs is not loaded.

    ``backend`` (the oracle's) picks the AES block path, so overriding ``oracle.backend``
    still selects it as before.
    """
    cipher = spec_cipher(spec)
    if _missing_primitives(cipher):
        return None
    if cipher == "aes":
        return _AesUnits(globals()["aes"], spec, backend)
    return _BlockmodesUnits(globals()["blockmodes"], globals()[cipher], spec)


def shannon_entropy(data):
    """Bits per byte of ``data`` (0.0 for empty input)."""
    if not data:
        return 0.0
    total = float(len(data))
    return -sum(n / total * math.log2(n / total) for n in collections.Counter(data).values())


class XtsFsmagicOracle:
    """Verifies a dm-crypt volume key against the ciphertext head of its data area."""

    unique = True

    def __init__(self, geometry, fs, extents, min_bits, entropy_min):
        self.geometry, self.fs = geometry, fs
        self.spec, self.sector_size = geometry["spec"], geometry["sector_size"]
        self.candidate_lengths = key_lengths(geometry)
        self.min_bits, self.entropy_min = min_bits, entropy_min
        self.cipher = spec_cipher(self.spec)
        self.cost_us = (COST_US_BY_CIPHER if fs != "unknown"
                        else UNKNOWN_FS_COST_US_BY_CIPHER)[self.cipher]
        self.units = [(rel + at, buf[at:at + self.sector_size])
                      for rel, buf in extents for at in range(0, len(buf), self.sector_size)]
        self.written = [(off, unit) for off, unit in self.units if any(unit)]
        self.zero_units = len(self.units) - len(self.written)
        units = _unit_cipher(self.spec)
        self.backend = units.backend if units is not None else None
        self._probes = None

    # -- cheap stage --------------------------------------------------------

    def prefilter(self, candidate):
        """A rejection reason (wrong length; probes of the named fs decrypt to noise) or None."""
        try:
            reason = self._length_reason(candidate)
            return reason or self._probe_reason(bytes(candidate))
        except Exception:  # a prefilter rejects nothing it cannot judge
            return None

    def _length_reason(self, candidate):
        if len(candidate) not in self.candidate_lengths:
            return "candidate is %d bytes; %s takes %s" % (
                len(candidate), self.spec, list(self.candidate_lengths))
        return None

    def _iv_sector(self, units, rel_offset):
        g = self.geometry
        return units.iv_sector(rel_offset // DM_SECTOR_BYTES, g["iv_offset"], g["sector_size"],
                               g["iv_large"])

    def _probe_plan(self, units, fsmagic):
        """``[(magic offset, magic, unit offset, unit, iv sector)]`` for the named fs's probes."""
        if self._probes is None:
            plan = []
            for name, offset, magic in tuple(fsmagic.PROBES) + _EXTRA_PROBES:
                if name != self.fs:
                    continue
                for unit_off, unit in self.written:
                    if unit_off <= offset and offset + len(magic) <= unit_off + len(unit):
                        plan.append((offset, magic, unit_off, unit, self._iv_sector(units, unit_off)))
            self._probes = plan
        return self._probes

    def _probe_reason(self, key):
        """Rejection reason when the named fs's magics are absent and the blocks look random."""
        units, fsmagic = _unit_cipher(self.spec, self.backend), globals().get("fsmagic")
        if self.fs == "unknown" or units is None:
            return None
        plan = self._probe_plan(units, fsmagic)
        if not plan:
            return None
        for offset, magic, unit_off, unit, iv in plan:
            plain = self._decrypt_span(units, key, unit, iv, offset - unit_off, len(magic))
            if plain[0] == magic or len(set(plain[1])) < RANDOM_PROBE_DISTINCT:
                return None
        return "no %s magic at %s; probe blocks decrypt to random bytes" % (
            self.fs, ", ".join("%#x" % p[0] for p in plan))

    def _decrypt_span(self, units, key, unit, iv, at, length):
        """``(bytes at [at, at+length) of the plaintext unit, the first decrypted block)``."""
        first, last = at // AES_BLOCK, (at + length - 1) // AES_BLOCK
        blocks = units.decrypt_blocks(key, iv, unit, first, last)
        start = at - first * AES_BLOCK
        return blocks[start:start + length], blocks[:AES_BLOCK]

    # -- full verification -------------------------------------------------

    def verify(self, candidate, ctx=None):
        """Return a plain-dict verdict; never raises. ``ctx`` is accepted and unused."""
        try:
            return self._verify(candidate)
        except Exception as exc:  # the contract: a verdict, never an exception
            return self._verdict("error", "verify failed: %r" % (exc,))

    def _verify(self, candidate):
        if not isinstance(candidate, (bytes, bytearray, memoryview)):
            return self._verdict("error", "candidate must be bytes, not %s" % type(candidate).__name__)
        key = bytes(candidate)
        reason = self._length_reason(key)
        if reason:
            return self._verdict("rejected", reason)
        missing = _missing_primitives(self.cipher)
        if missing:
            return self._verdict("error", "primitives %s are not loaded (needed: %s)" % (
                ", ".join(missing), " and ".join(_needed_primitives(self.cipher))))
        units, fsmagic = _unit_cipher(self.spec, self.backend), globals()["fsmagic"]
        if not self.written:
            return self._verdict("error", "no-written-units: all %d sampled units are zero "
                                 "ciphertext" % len(self.units))
        reason = self._probe_reason(key)
        if reason:
            return self._verdict("rejected", "probe: " + reason)
        return self._judge_plaintext(fsmagic, self._decrypt_written(units, key))

    def _decrypt_written(self, units, key):
        """``[(rel offset, plaintext unit)]`` for every non-zero ciphertext unit."""
        return [(off, units.decrypt_unit(key, self._iv_sector(units, off), unit))
                for off, unit in self.written]

    def _judge_plaintext(self, fsmagic, plain_units):
        extents = _merge_contiguous(plain_units)
        match = fsmagic.best_match(extents, self.min_bits)
        if match is not None:
            return self._verdict("proven", "%s head, %d bits: %s" % (match.fs, match.bits, match.detail),
                                 self._evidence(match))
        found = fsmagic.classify(extents)
        entropies = [shannon_entropy(unit) for _, unit in plain_units]
        low = min(entropies)
        random_units = all(len(unit) >= MIN_ENTROPY_SAMPLE and h >= self.entropy_min
                           for (_, unit), h in zip(plain_units, entropies))
        if self.fs != "unknown" and not found and random_units:
            return self._verdict("rejected", "no %s head; all %d written units decrypt to random "
                                 "bytes (min %.2f bits/byte)" % (self.fs, len(plain_units), low))
        if not random_units:
            return self._verdict("error", "plaintext-structured-unrecognized: min entropy %.2f "
                                 "bits/byte, best head %s" % (low, _describe(found)))
        return self._verdict("error", "unrecognized-fs-unknown: no head and random-looking "
                             "plaintext (min %.2f bits/byte); name the fs to allow a rejection" % low)

    def _evidence(self, match):
        evidence = dict(self.geometry, fs=match.fs, bits=match.bits, match=match.detail,
                        expected_fs=self.fs, units=len(self.written), zero_units=self.zero_units,
                        backend=self.backend)
        evidence["fs_mismatch"] = self.fs not in ("unknown", match.fs)
        return evidence

    def _verdict(self, status, detail, derived=None):
        return {"status": status, "kind": KIND, "detail": detail, "derived": derived or {}}


def _merge_contiguous(units):
    """``{start: bytes}`` with touching units joined, so fsmagic reads fields across units."""
    merged = {}
    run_start, run = None, []
    for off, plain in sorted(units):
        if run_start is not None and off == run_start + sum(len(p) for p in run):
            run.append(plain)
            continue
        if run_start is not None:
            merged[run_start] = b"".join(run)
        run_start, run = off, [plain]
    if run_start is not None:
        merged[run_start] = b"".join(run)
    return merged


def _describe(found):
    if not found:
        return "none"
    return "%s (%d bits)" % (found[0].fs, found[0].bits)
