"""``linux.dmcrypt`` beyond AES: Serpent and Twofish keys recovered from their kernel contexts
(O1), proven by decrypting the device (O3), and the ``capi:`` cipher-string form.

Synthetic kernel memory reuses the ``Mem`` / ``make_tfm`` / ``make_crypt_config`` helpers of
``tests/test_vol3plugins_linux_dmcrypt.py``: a v6.8 x86 ``xts(serpent)`` is the GENERIC
crypto/xts.c template (``xts_tfm_ctx {child, tweak}``), the child an ECB transform (directly, or
simd -> cryptd -> inner driver), the tweak a ``crypto_cipher``; ``essiv(...)`` adds an IV cipher
keyed with ``sha256(volume key)``.  Every context is ``serpent.kernel_ctx`` /
``twofish.kernel_ctx`` of its key; ciphertext comes from ``blockmodes.dm_encrypt_unit``.
"""

import base64
import hashlib
import json
import struct
from pathlib import Path

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.linux import dmcrypt  # noqa: E402
from memdiver.vol3plugins.linux.secrets import aes, blockmodes, luks, serpent, twofish  # noqa: E402
from tests.test_vol3plugins_linux_dmcrypt import KL, Mem, located, make_crypt_config, make_tfm  # noqa: E402
from tests.test_vol3plugins_linux_dmcrypt_o3 import (CIPHER_MAP, PLAIN_MAP, Pages, config, head,  # noqa: E402
                                                     noise, prover)

CIPHERS = {"serpent": serpent, "twofish": twofish}
K16A, K16B = bytes(range(0x10, 0x20)), bytes(range(0xA0, 0xB0))
K32A, K32B = bytes(range(0x20, 0x40)), bytes(range(0xC0, 0xE0))
TAIL_WIPED = b""


def tweak_pointer(skcipher: int) -> int:
    """``struct crypto_cipher *`` points at the ``crypto_tfm`` itself (no skcipher header)."""
    return skcipher + KL["crypto_skcipher.base"]


def ecb_child(mem: Mem, name: str, key: bytes, simd: bool = False) -> int:
    """``ecb(<name>)``: the context directly, or simd -> cryptd -> ``__ecb-<name>-avx2``."""
    module = CIPHERS[name]
    inner = make_tfm(mem, "__ecb(%s)" % name, "__ecb-%s-avx2" % name, module.kernel_ctx(key))
    if not simd:
        return inner
    cryptd = make_tfm(mem, "ecb(%s)" % name, "cryptd(__ecb-%s-avx2)" % name, struct.pack("<QQ", 1, inner))
    return make_tfm(mem, "ecb(%s)" % name, "ecb-%s-avx2" % name, struct.pack("<Q", cryptd))


def xts_template(mem: Mem, name: str, key: bytes, simd: bool = False) -> int:
    """crypto/xts.c: ``xts_setkey`` gives the child key1, the tweak cipher key2."""
    half = len(key) // 2
    child = ecb_child(mem, name, key[:half], simd)
    tweak = make_tfm(mem, name, "%s-generic" % name, CIPHERS[name].kernel_ctx(key[half:]))
    return make_tfm(mem, "xts(%s)" % name, "xts(ecb-%s-avx2)" % name,
                    struct.pack("<QQ", child, tweak_pointer(tweak)), ctx_size=16)


def essiv_template(mem: Mem, name: str, inner_api: str, inner: int, key: bytes) -> int:
    """crypto/essiv.c: ``essiv_tfm_ctx {skcipher, essiv_cipher, hash}``, IV cipher keyed H(key)."""
    salt = make_tfm(mem, name, "%s-generic" % name, CIPHERS[name].kernel_ctx(hashlib.sha256(key).digest()))
    return make_tfm(mem, "essiv(%s,sha256)" % inner_api, "essiv(%s,sha256-ni)" % inner_api,
                    struct.pack("<QQQ", inner, tweak_pointer(salt), 0), ctx_size=32)


def device(name: str, key: bytes, tail: bytes = TAIL_WIPED, cipher: str = None, simd: bool = False):
    mem = Mem(0x20000)
    outer = xts_template(mem, name, key, simd)
    cfg = make_crypt_config(mem, cipher or "%s-xts-plain64" % name, [outer], len(key), tail)
    reader, found, why = located(mem, cfg)
    assert found is not None, why
    return reader, found


# --------------------------------------------------------------------------- O1: key from the contexts


@pytest.mark.parametrize("name", ["serpent", "twofish"])
def test_xts_template_halves_recovered_with_crypt_config_key_wiped(name):
    reader, cfg = device(name, K16A + K16B)
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert (recovery.key, recovery.source, recovery.o1) == (K16A + K16B, "tfm-schedule", "O1:schedule")
    assert recovery.order_known and not recovery.conflict
    verdict = dmcrypt.decide(recovery)
    assert (verdict.status, verdict.oracle) == ("proven", "O1:schedule")


def test_serpent_256_xts_through_simd_and_cryptd():
    reader, cfg = device("serpent", K32A + K32B, simd=True)
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert (recovery.key, recovery.o1, recovery.order_known) == (K32A + K32B, "O1:schedule", True)


def test_twofish_256_xts_infers_the_32_byte_halves():
    reader, cfg = device("twofish", K32A + K32B)
    assert dmcrypt.recover_key(reader, KL, cfg).key == K32A + K32B


@pytest.mark.parametrize("name", ["serpent", "twofish"])
def test_resident_crypt_config_key_is_compared_with_the_contexts(name):
    reader, cfg = device(name, K16A + K16B, tail=K16A + K16B)
    same = dmcrypt.recover_key(reader, KL, cfg)
    assert (same.key, same.source, same.o1, same.conflict) == (K16A + K16B, "crypt_config.key", "O1:schedule",
                                                                False)
    reader, cfg = device(name, K16A + K16B, tail=K32A)
    other_tail = dmcrypt.recover_key(reader, KL, cfg)
    assert (other_tail.key, other_tail.alternates[-1][0]) == (K16A + K16B, K32A)
    assert other_tail.conflict and dmcrypt.decide(other_tail).status == "conflict"


def test_wiped_contexts_fall_back_to_the_unverified_tail():
    mem = Mem(0x20000)
    zero = make_tfm(mem, "xts(serpent)", "xts-serpent-mystery", bytes(2 * serpent.KERNEL_CTX_SIZE))
    cfg_addr = make_crypt_config(mem, "serpent-xts-plain64", [zero], 32, K16A + K16B)
    reader, cfg, _ = located(mem, cfg_addr)
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert (recovery.key, recovery.o1) == (K16A + K16B, "") and "no serpent context" in recovery.detail
    assert dmcrypt.decide(recovery).status == "unverified"


@pytest.mark.parametrize("name", ["serpent", "twofish"])
def test_fused_context_leaves_the_half_order_to_o3(name):
    """A pre-5.12 fused ``*_xts_ctx {tweak_ctx, crypt_ctx}``: one context, no slot roles."""
    module = CIPHERS[name]
    mem = Mem(0x20000)
    fused = make_tfm(mem, "xts(%s)" % name, "xts-%s-mystery" % name,
                     module.kernel_ctx(K16B) + module.kernel_ctx(K16A))
    reader, cfg, _ = located(mem, make_crypt_config(mem, "%s-xts-plain64" % name, [fused], 32))
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert (recovery.key, recovery.order_known) == (K16B + K16A, False)
    assert dmcrypt.decide(recovery).oracle == "unverified:xts-order"
    o3_cfg = config("%s-xts-plain64" % name, key_size=32)
    settled = dmcrypt.decide(recovery, None, (), prover(_device_pages(name, K16A + K16B, o3_cfg), o3_cfg))
    assert (settled.status, settled.key, settled.oracle) == ("proven", K16A + K16B, "O1+O3:vfat")


# --------------------------------------------------------------------------- ESSIV: the salt is never the key


@pytest.mark.parametrize("name, key", [("serpent", K16A), ("twofish", K16A), ("serpent", K32A)])
def test_cbc_essiv_reports_the_data_key_not_the_salt(name, key):
    mem = Mem(0x20000)
    cbc = make_tfm(mem, "cbc(%s)" % name, "cbc(%s-generic)" % name, CIPHERS[name].kernel_ctx(key))
    outer = essiv_template(mem, name, "cbc(%s)" % name, cbc, key)
    reader, cfg, _ = located(mem, make_crypt_config(mem, "%s-cbc-essiv:sha256" % name, [outer], len(key)))
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert (recovery.key, recovery.o1, recovery.order_known) == (key, "O1:schedule", True)
    assert "sha256(data) IV key" in recovery.detail


def test_essiv_salt_alone_is_never_reported():
    mem = Mem(0x20000)
    cbc = make_tfm(mem, "cbc(serpent)", "cbc(serpent-generic)", bytes(serpent.KERNEL_CTX_SIZE))
    outer = essiv_template(mem, "serpent", "cbc(serpent)", cbc, K32A)
    reader, cfg, _ = located(mem, make_crypt_config(mem, "serpent-cbc-essiv:sha256", [outer], 32))
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert recovery.key is None and dmcrypt.decide(recovery).status == "none"


def test_xts_essiv_drops_the_salt_context():
    mem = Mem(0x20000)
    xts = xts_template(mem, "serpent", K16A + K16B)
    outer = essiv_template(mem, "serpent", "xts(serpent)", xts, K16A + K16B)
    reader, cfg, _ = located(mem, make_crypt_config(mem, "serpent-xts-essiv:sha256", [outer], 32))
    recovery = dmcrypt.recover_key(reader, KL, cfg)
    assert (recovery.key, recovery.order_known, recovery.o1) == (K16A + K16B, True, "O1:schedule")


# --------------------------------------------------------------------------- O3 through blockmodes


def _encrypt_device(name: str, key: bytes, cfg, plaintext: bytes) -> bytes:
    size, out = cfg.sector_size, b""
    for start in range(0, len(plaintext), size):
        iv_sector = blockmodes.dm_iv_sector(start // 512, cfg.iv_offset, size)
        out += blockmodes.dm_encrypt_unit(CIPHERS[name].new, key, cfg.cipher_string, iv_sector,
                                          plaintext[start:start + size])
    return out


def _device_pages(name: str, key: bytes, cfg, plaintext: bytes = None, resident_plain=()) -> Pages:
    plaintext = head("vfat16") if plaintext is None else plaintext
    pages = Pages()
    pages.add_bytes(CIPHER_MAP, cfg.start * 512, _encrypt_device(name, key, cfg, plaintext))
    for index in resident_plain:
        pages.add(PLAIN_MAP, index, plaintext[index * 4096:(index + 1) * 4096])
    return pages


O3_SPECS = [
    ("serpent", "serpent-xts-plain64", K16A + K16B),
    ("twofish", "twofish-xts-plain64", K16A + K16B),
    ("serpent", "serpent-cbc-essiv:sha256", K32A),
    ("twofish", "twofish-cbc-plain64be", K16A),
    ("serpent", "capi:xts(serpent)-plain64", K32A + K32B),
    ("twofish", "capi:cbc(twofish)-essiv:sha256", K32A),
]


@pytest.mark.parametrize("name, spec, key", O3_SPECS, ids=[s for _n, s, _k in O3_SPECS])
def test_unit_0_decrypts_to_the_filesystem_head(name, spec, key):
    cfg = config(spec, key_size=len(key), iv_offset=256)
    verdict, detail, evidence = prover(_device_pages(name, key, cfg), cfg)(key)
    assert (verdict, evidence) == ("pass", "vfat"), detail


@pytest.mark.parametrize("name", ["serpent", "twofish"])
def test_resident_pair_proves_and_a_wrong_key_fails(name):
    cfg = config("%s-xts-plain64" % name, key_size=32)
    plaintext = bytes(4096) + noise(4096, 11)
    o3 = prover(_device_pages(name, K16A + K16B, cfg, plaintext, [1]), cfg)
    assert o3(K16B + K16A)[0] == "fail"
    assert o3(K16A + K16B)[::2] == ("pass", "pagecache-pair")


@pytest.mark.parametrize("name", ["serpent", "twofish"])
def test_recovered_key_proven_and_wrong_key_conflicts_or_rejects(name):
    cfg = config("%s-xts-plain64" % name, key_size=32)
    pages = _device_pages(name, K16A + K16B, cfg, bytes(4096) + noise(4096, 12), [1])

    def oracle(recovery):  # one prover per device and decision, as the plugin builds them
        return dmcrypt.decide(recovery, None, (), prover(pages, cfg)).oracle

    assert oracle(dmcrypt.Recovery(K16A + K16B, "tfm-schedule", "O1:schedule", "")) == "O1+O3:pagecache-pair"
    assert oracle(dmcrypt.Recovery(K32A, "tfm-schedule", "O1:schedule", "")) == "conflict:pagecache"
    assert oracle(dmcrypt.Recovery(K32A, "crypt_config.key", "", "")) == "rejected:pagecache"


def test_dm_decrypt_unit_dispatch():
    unit = noise(512, 13)
    key = K16A + K16B
    assert dmcrypt.dm_decrypt_unit(key, "aes-xts-plain64", 5, unit) == aes.dm_decrypt_unit(
        key, "aes-xts-plain64", 5, unit)
    assert dmcrypt.dm_decrypt_unit(key, "capi:xts(aes)-plain64", 5, unit) == aes.dm_decrypt_unit(
        key, "aes-xts-plain64", 5, unit)
    assert dmcrypt.dm_decrypt_unit(key, "capi:xts(serpent)-plain64", 5, unit) == blockmodes.dm_decrypt_unit(
        serpent.new, key, "serpent-xts-plain64", 5, unit)
    with pytest.raises(ValueError):
        dmcrypt.dm_decrypt_unit(key, "cast6-xts-plain64", 5, unit)


KERNEL_VECTORS = json.loads((Path(__file__).resolve().parent / "fixtures" / "dmcrypt_kernel_vectors"
                             / "vectors.json").read_text())


def _kernel_stream(label: str, length: int) -> bytes:
    """make_vectors.py's plaintext: SHA-256(seed || label || BE64 counter) concatenated."""
    seed, out, counter = KERNEL_VECTORS["seed"].encode(), b"", 0
    while len(out) < length:
        out += hashlib.sha256(seed + label.encode() + counter.to_bytes(8, "big")).digest()
        counter += 1
    return out[:length]


def _capi(spec: str) -> str:
    cipher, chain, iv = spec.split("-", 2)
    return "capi:%s(%s)-%s" % (chain, cipher, iv)


@pytest.mark.parametrize("vector", KERNEL_VECTORS["vectors"], ids=lambda v: v["id"])
def test_o3_decrypts_what_a_real_kernel_wrote(vector):
    """Every real-kernel dm-crypt vector (AES, Serpent, Twofish), legacy and ``capi:`` spelling."""
    size, key = vector["sector_size"], bytes.fromhex(vector["key"])
    ciphertext = base64.b64decode(vector["ciphertext_b64"])
    plaintext = _kernel_stream("plain/" + vector["id"], KERNEL_VECTORS["device_bytes"])
    for index in range(len(ciphertext) // size):
        unit = vector["first_unit"] + index
        iv_sector = aes.dm_iv_sector(unit * size // 512, vector["iv_offset"], size, vector["iv_large_sectors"])
        for spec in (vector["spec"], _capi(vector["spec"])):
            decrypted = dmcrypt.dm_decrypt_unit(key, spec, iv_sector, ciphertext[index * size:(index + 1) * size])
            assert decrypted == plaintext[unit * size:(unit + 1) * size], spec


# --------------------------------------------------------------------------- capi: cipher strings


@pytest.mark.parametrize("text", [
    "capi:xts(aes)-plain64", "capi:cbc(aes)-essiv:sha256", "capi:xts(serpent)-plain64",
    "capi:cbc(twofish)-plain64be", "capi:authenc(hmac(sha256),xts(aes))-random", "capi:xts(aes)",
    "aes-xts-plain64", "serpent-cbc-essiv:sha256",
])
def test_cipher_string_re_accepts_both_forms(text):
    assert dmcrypt.CIPHER_STRING_RE.match(text)


@pytest.mark.parametrize("text", ["capi:", "capi:xts(aes", "capi:xts(aes)-", "AES-XTS-PLAIN64", "aes"])
def test_cipher_string_re_rejects_garbage(text):
    assert not dmcrypt.CIPHER_STRING_RE.match(text)


@pytest.mark.parametrize("name", ["serpent", "twofish"])
def test_capi_device_is_located_and_its_key_recovered(name):
    reader, cfg = device(name, K16A + K16B, cipher="capi:xts(%s)-plain64" % name)
    assert cfg.spec == luks.parse_cipher_spec("capi:xts(%s)-plain64" % name, 32)
    assert dmcrypt.recover_key(reader, KL, cfg).key == K16A + K16B


def test_capi_aes_device_is_located():
    mem = Mem()
    child = make_tfm(mem, "ecb(aes)", "ecb(aes-generic)", aes.kernel_crypto_aes_ctx(K16A))
    tweak = make_tfm(mem, "aes", "aes-generic", aes.kernel_crypto_aes_ctx(K16B))
    outer = make_tfm(mem, "xts(aes)", "xts(ecb(aes-generic))",
                     struct.pack("<QQ", child, tweak_pointer(tweak)), ctx_size=16)
    reader, cfg, why = located(mem, make_crypt_config(mem, "capi:xts(aes)-plain64", [outer], 32))
    assert cfg is not None, why
    assert dmcrypt.recover_key(reader, KL, cfg).key == K16A + K16B


def test_ctx_key_lengths():
    xts = config("serpent-xts-plain64", key_size=64)
    xts.spec = luks.parse_cipher_spec("serpent-xts-plain64", 64)
    assert dmcrypt.ctx_key_lengths(xts, dmcrypt.CTX_CIPHERS["serpent"]) == (32,)
    essiv = config("twofish-cbc-essiv:sha256", key_size=16)
    essiv.spec = luks.parse_cipher_spec("twofish-cbc-essiv:sha256", 16)
    assert dmcrypt.ctx_key_lengths(essiv, dmcrypt.CTX_CIPHERS["twofish"]) == (16, 32)
