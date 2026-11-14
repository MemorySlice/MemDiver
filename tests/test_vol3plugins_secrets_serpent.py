"""Tests for vol3plugins/linux/secrets/serpent.py: kernel-exact Serpent and serpent_ctx key recovery.

Vector sources (all copied verbatim as hex literals below):

* NESSIE: https://biham.cs.technion.ac.il/Reports/Serpent/Serpent-{128,192,256}-128.verified.test-vectors
  (set 1 vector #0 and set 4 vector #0 for each key size).
* Original submission (Anderson/Biham/Knudsen): https://www.cl.cam.ac.uk/~rja14/Papers/serpent.tar.gz,
  floppy4/ecb_vk.txt KEYSIZE=128 I=1 -- matches Linux only after reversing key, plaintext and
  ciphertext; reversed, it is exactly testmgr.h serpent_tv_template[3].
* Kernel: https://raw.githubusercontent.com/torvalds/linux/v6.8/crypto/testmgr.h
  serpent_tv_template, serpent_cbc_tv_template, serpent_xts_tv_template.
"""

import os
import random
import struct
import time

import pytest

from memdiver.vol3plugins.linux.secrets import serpent

RNG = random.Random(0x5E2BE47)

NESSIE = [  # (key, plaintext, ciphertext) in NESSIE print order == Linux byte order
    ("80" + "00" * 15, "00" * 16, "264e5481eff42a4606abda06c0bfda3d"),  # 128, set 1 #0
    ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
     "563e2cf8740a27c164804560391e9b27"),  # 128, set 4 #0
    ("80" + "00" * 23, "00" * 16, "9e274ead9b737bb21efcfca548602689"),  # 192, set 1 #0
    ("000102030405060708090a0b0c0d0e0f1011121314151617", "00112233445566778899aabbccddeeff",
     "6ab816c82de53b93005008afa2246a02"),  # 192, set 4 #0
    ("80" + "00" * 31, "00" * 16, "a223aa1288463c0e2be38ebd825616c0"),  # 256, set 1 #0
    ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
     "00112233445566778899aabbccddeeff", "2868b7a2d28ecd5e4fdefac3c4330074"),  # 256, set 4 #0
]

# serpent.tar.gz floppy4/ecb_vk.txt, KEYSIZE=128, PT=0, I=1 (printed as big-endian numbers).
ANDERSON_VK1 = ("80000000000000000000000000000000", "00" * 16, "49afbfad9d5a34052cd8ffa5986bd2dd")

TESTMGR_ECB = [  # torvalds/linux v6.8 crypto/testmgr.h serpent_tv_template: (key, ptext, ctext)
    (
        "",
        "000102030405060708090a0b0c0d0e0f",
        "1207fcce9bd0d6476ae98fbed143a0e2",
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f",
        "4c7d8a328072a22c823e4a1f3acda16d",
    ),
    (
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
        "000102030405060708090a0b0c0d0e0f",
        "de269ff833e432b85b2e88d2701ce75c",
    ),
    (
        "00000000000000000000000000000080",
        "00000000000000000000000000000000",
        "ddd26b98a5ffd82c05345a9dadbfaf49",
    ),
    (
        "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55",
        (
            "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f087"
            "1e9229c034cb62f96d049b0fa63dd448df760d8118af23ba51e85cf38a21952c"
            "c337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
            "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b0276"
            "0da418af46dd51e87f168a21b82cc35af165fc93079e35cc40d76e057910a71b"
            "b249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
            "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af188"
            "1f932ac135cc63fa6e059c10a73ed549e0770e8219b024bb52e95df48b22962d"
            "c438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
            "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c0377"
            "0ea519b047de52e980178b22b92dc45bf266fd94089f36cd41d86f067a11a81c"
            "b34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
            "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf289"
            "20942bc236cd64fb6f069d11a83fd64ae1780f831ab125bc53ea5ef58c00972e"
            "c539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
            "6a01750ca317ae45dc50e77e158920b7"
        ),
        (
            "fbb05ddec0fefcebb1801043de6270bdfa8a93ea6bf7c5d70cd1bb2925144c22"
            "77a63800dbb9e207d1ac82baea67aa399934895b54e912133b04e51242c579ab"
            "0dc73c582da398f6e4619e170bcee8aab56c1a3a6752816a04ff8a1b96fee687"
            "3cd4397d369b03d5b6a0753c83e61c739d742b77532de5bd69da7a01f56a7039"
            "30d42cf28e064b39b3121db31746e6d6b6313634383c1d699f47289a1d967054"
            "8e88cbe0f56aae0a3cd5931c21c9143a239c9b79c775c839a6ac659a9937af6d"
            "bdb532fdd89c957bc66a8064eaef6d3fa9fe5b16a3cf32c8ef5022209330bee2"
            "380565afbab6e472a9ee054288bd9d49ad93ca4d4511434db8f5742b48e721e4"
            "4e3a4cde657a5aad86e623ec6ba717e6f6a1ac29aef99b6973656551d60b4e8c"
            "17159db0cfb2422b51c303e8b77d2d39e8109316c8684c60877014d00157cb42"
            "1359b17f124fbbc7bd2bd4a912264fdefd72ecd76f9714900e3713e6671de5fe"
            "9e183c8f3a3f599b718005353f400b2176e5ef426cdb31055f05cf14e3f061a2"
            "49035e772e20baa1af4651c02bc4641e65cc51580adff05f759f48cd81ecc3f6"
            "edc94b7b4e2623e1bbe9830bcfe4de0048ffbf6cb47216efc746ee488cb8af45"
            "9176e76e653d158610f8db66977c434d79124ece06d1d16a34c1c9f2284acd02"
            "75559bff3673ab7cf4462eebacf3d2b7"
        ),
    ),
]

TESTMGR_CBC = [  # torvalds/linux v6.8 crypto/testmgr.h serpent_cbc_tv_template: (key, iv, ptext, ctext)
    (
        "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55",
        "e22489ee53b81d5fc4298ef3359aff64",
        (
            "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f087"
            "1e9229c034cb62f96d049b0fa63dd448df760d8118af23ba51e85cf38a21952c"
            "c337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
            "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b0276"
            "0da418af46dd51e87f168a21b82cc35af165fc93079e35cc40d76e057910a71b"
            "b249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
            "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af188"
            "1f932ac135cc63fa6e059c10a73ed549e0770e8219b024bb52e95df48b22962d"
            "c438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
            "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c0377"
            "0ea519b047de52e980178b22b92dc45bf266fd94089f36cd41d86f067a11a81c"
            "b34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
            "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf289"
            "20942bc236cd64fb6f069d11a83fd64ae1780f831ab125bc53ea5ef58c00972e"
            "c539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
            "6a01750ca317ae45dc50e77e158920b7"
        ),
        (
            "80cf11411ab94b9cffb76ceaf0af776e7175959d4e1ccfad8134e98fae5a911c"
            "3863357e79180ae8670676d5ff222fdab62d5713b63cbc97fe537535977f51ea"
            "df5de89dccd9aee76267ff04c218225f2e06c1e226cdc61ee52c4e8723ddf041"
            "08a5b43e071e0bbb7284f80a3f385e911526e1dba43d74d2411e3fa9c67d2aab"
            "27df891d863ef75af6e30fc76b4c967c2d12a50592cbd74a4d1e8821e163b4fc"
            "4af2cd35b9d770975a5e7e965220dc25e96b36b4e098852c3cd2f7788a73269b"
            "af0b11e84d6723e977df58f66f9ea4c510a1820e80a08f4ba1c012544ec92092"
            "1100104eb37cca63e53fd34137cd74b7a57c61b80b7a7f4dfe967d1bbe6037b7"
            "81926667151e399852c0f469c0994f5a2e32ad7c8be9ad0555f90a1f975cfa2b"
            "f499763a6e4de14c144e6f87ee1a85a396c66649da0d71ac040546d3900f6464"
            "01662c625d34d1cb3a24ce95efae2c970e0c1d3649ebe93d62a619289e26b43f"
            "d755423ccd720af07de9954586edb1e08de9c5861324287d74efca50127e648f"
            "1bf55bfee2acfae7bd388c1120efb1aa7be5e578ad9d2da28edd48b3ef18927e"
            "e6750d546411a33adb970fd3df07d37e1ed187e474bb46f4ba232d8d290712cf"
            "34cd727f0130e7a0f8dda808f0bcb1a2cce16b5fbeeaf1e402c4affaad31f4bf"
            "fc66aa37f237396bbc083aa229b3dfd1"
        ),
    ),
]

TESTMGR_XTS = [  # torvalds/linux v6.8 crypto/testmgr.h serpent_xts_tv_template: (key, iv, ptext, ctext)
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "e108b81d2cf53364c81204c7b370e8c46a31c5f300cab916dee27766f7fe6208",
    ),
    (
        "1111111111111111111111111111111122222222222222222222222222222222",
        "33333333330000000000000000000000",
        "4444444444444444444444444444444444444444444444444444444444444444",
        "1a0a095fcd070798418612afb3d76813ed81cd0687431abb133dd61e2be177be",
    ),
    (
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f022222222222222222222222222222222",
        "33333333330000000000000000000000",
        "4444444444444444444444444444444444444444444444444444444444444444",
        "f99b28b85caf8c61b61c818f2c8760890d8d7ae86048cc86c16845aa00e924c5",
    ),
    (
        "2718281828459045235360287471352631415926535897932384626433832795",
        "00000000000000000000000000000000",
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        ),
        (
            "fe474ac8607eb48b0d10f4b00dbaf853656e384bdbaab19e28cab022b38575f4"
            "005c751406d62582e6cb08f72990238ea46857e4f0d832f3805167b50b8569e8"
            "19fec4c73eea90d38fa3f20aac174ba0635a160ff0ce661f2c2107f1a403a344"
            "4161875d6bb3efd4fcaa327e55580441c90733c6a268d65a55794b6fcf89b919"
            "e5541315b21afa15c2f00659faa0250558fa4391168540bb0d344dc51e20d508"
            "cd222241119f6c7c8d57c9ba57e82cf7a042a8defca3ca984b43b1ce4bbf0167"
            "6e2960bd1014848283820c637392027c553720801751c8bc4602cb38076de285"
            "aa29af24580df075080aa5342516f374a70b97bec1a9dc291a0a56c11a91978c"
            "0bc716ed5a22a62e8c2b4f547647538ee800ec92b955e6a2f3e24f6a6660d087"
            "e6d1cce36ac52d21cc9d6ab675aae219219fa15e4cfd72f9944e63c7aefced47"
            "e2fe7a6377fe9782b1106e361de1c480ec6941eca78ae02fe34926a241b2080f"
            "28b4a739a1992d1e434235d0cfec7767b23b9e1c35de4f5e733f5d6f074b2e50"
            "ab6c6bffea0067aa0e8232dd3db5e5762b773fbe1275fb92c689674dcaf7d450"
            "c07447ccd90ad4c63b172ee335bb53b586ad51ccd596b8dc0357e698522f6162"
            "c45c9c367107fb94e302c42b0875c735fb2e887bbb6700e1c9dd99b213531a4e"
            "768719041a2f383eef91641d18074e3188217cb0a5124c3cb020bddadff97cdd"
        ),
    ),
    (
        (
            "2718281828459045235360287471352662497757247093699959574966967627"
            "3141592653589793238462643383279502884197169399375105820974944592"
        ),
        "ff000000000000000000000000000000",
        (
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
            "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
            "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
            "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
            "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
            "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
            "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
        ),
        (
            "2bc9b46b1094a932aab020c6443d741f7501a7f6f5f7621b801b82cb0159917f"
            "803a98f0d2cac4c334fde611f933451248c58c25f1c5c523d344b473d504c0b7"
            "ca2ff5cdc5b4ddb0f460e8fbc69cc578cdec7ddc199c7264630b382e76dd2d36"
            "49b01dea789e00ca20cc1b1e9874abed79f7d06cd8938029aca55e34a9aba055"
            "9aeaaa954d7bfe46268afd88a2a8a6ae254217bf768f1c3dec9ada6496b561ff"
            "99eb129685829dd5818514a859ac8c94bb3b852bdfb30cba82c64dca86ea5328"
            "4ce04e31e3732f799d42e103e38bc4ff05ca817bdaa2de633a10bec2ac32c405"
            "477eef67e25f5baeedf17034169a077bf2252bb0f83c159aa659555fc1f41ecd"
            "931f06bad49a2269fa8e950df323592cfe00baf00ebc6dd662f07a0e833edb32"
            "fd437dda425187439df9eff43097f80988fc3f9370c14aec275f11ac71c74846"
            "2ff9df8d9ff72e560d4eb03276ce8681cddfe400bffd5f24aff79adeff18ac14"
            "90c50139340f24f3132f5e4f309a3640eceabccd9e0e5b235088974069b137f5"
            "c315f93fb77964e87b1020b92b46835bd839fce4fa8852f272b0974e89b34800"
            "c116735077baa665202db0022789da9945fbe9d31d392fd62ada091211afe657"
            "01048aff868bacf8eee41c985bcf6b76a30e337440183972665031fd70dfe851"
            "962136b29bfa85d13005c8929880ff7aaf430bc520419220d4a09198115f4db1"
        ),
    ),
]


def _h(text):
    return bytes.fromhex(text)


def _cbc_encrypt(cipher, iv, data):
    out, prev = [], iv
    for i in range(0, len(data), 16):
        prev = cipher.encrypt_block(bytes(a ^ b for a, b in zip(data[i:i + 16], prev)))
        out.append(prev)
    return b"".join(out)


def _cbc_decrypt(cipher, iv, data):
    plain = cipher.decrypt_blocks(data)
    chain = iv + data[:-16]
    return bytes(a ^ b for a, b in zip(plain, chain))


def _xts_tweaks(cipher2, iv, blocks):
    """IEEE 1619: T_0 = E_k2(iv), T_{j+1} = T_j * alpha in GF(2^128), little-endian."""
    tweak = int.from_bytes(cipher2.encrypt_block(iv), "little")
    out = []
    for _ in range(blocks):
        out.append(tweak.to_bytes(16, "little"))
        tweak = ((tweak << 1) ^ (0x87 if tweak >> 127 else 0)) & ((1 << 128) - 1)
    return b"".join(out)


def _xts(key, iv, data, decrypt):
    half = len(key) // 2
    cipher1, cipher2 = serpent.new(key[:half]), serpent.new(key[half:])
    tweaks = _xts_tweaks(cipher2, iv, len(data) // 16)
    masked = bytes(a ^ b for a, b in zip(data, tweaks))
    crypted = cipher1.decrypt_blocks(masked) if decrypt else cipher1.encrypt_blocks(masked)
    return bytes(a ^ b for a, b in zip(crypted, tweaks))


def _random_bytes(count):
    return bytes(RNG.getrandbits(8) for _ in range(count))


# --------------------------------------------------------------------------- public API


def test_public_constants():
    assert serpent.BLOCK_SIZE == 16
    assert serpent.NAME == "serpent"
    assert serpent.KEY_SIZES == (16, 24, 32)
    assert serpent.KERNEL_CTX_SIZE == 528
    assert serpent.backend() == "pure-python"
    assert isinstance(serpent.new(bytes(16)), serpent.Serpent)


# --------------------------------------------------------------------------- known answers


@pytest.mark.parametrize("key,plain,cipher", NESSIE)
def test_nessie_vectors_match_directly(key, plain, cipher):
    box = serpent.new(_h(key))
    assert box.encrypt_block(_h(plain)).hex() == cipher
    assert box.encrypt_blocks(_h(plain)).hex() == cipher
    assert box.decrypt_block(_h(cipher)).hex() == plain
    assert box.decrypt_blocks(_h(cipher)).hex() == plain


def test_anderson_vectors_match_only_byte_reversed():
    key, plain, cipher = (_h(x) for x in ANDERSON_VK1)
    assert serpent.new(key).encrypt_block(plain) != cipher
    assert serpent.new(key[::-1]).encrypt_block(plain[::-1]) == cipher[::-1]
    assert (key[::-1].hex(), cipher[::-1].hex()) == (TESTMGR_ECB[3][0], TESTMGR_ECB[3][2])


@pytest.mark.parametrize("index", range(len(TESTMGR_ECB)))
def test_testmgr_ecb(index):
    key, plain, cipher = (_h(x) for x in TESTMGR_ECB[index])
    box = serpent.new(key)
    assert box.encrypt_blocks(plain) == cipher
    assert box.decrypt_blocks(cipher) == plain
    assert box.encrypt_block(plain[:16]) == cipher[:16]
    assert box.decrypt_block(cipher[-16:]) == plain[-16:]


def test_testmgr_ecb_vector0_is_the_empty_key():
    assert len(_h(TESTMGR_ECB[0][0])) == 0  # klen 0: the kernel pads to 01 00 .. 00


@pytest.mark.parametrize("index", range(len(TESTMGR_CBC)))
def test_testmgr_cbc(index):
    key, iv, plain, cipher = (_h(x) for x in TESTMGR_CBC[index])
    box = serpent.new(key)
    assert _cbc_encrypt(box, iv, plain) == cipher
    assert _cbc_decrypt(box, iv, cipher) == plain


@pytest.mark.parametrize("index", range(len(TESTMGR_XTS)))
def test_testmgr_xts(index):
    key, iv, plain, cipher = (_h(x) for x in TESTMGR_XTS[index])
    assert _xts(key, iv, plain, decrypt=False) == cipher
    assert _xts(key, iv, cipher, decrypt=True) == plain


# --------------------------------------------------------------------------- packed == reference


@pytest.mark.parametrize("blocks", [1, 2, 31, 32, 256])
def test_lane_packed_matches_per_block(blocks):
    box = serpent.new(_random_bytes(RNG.choice(serpent.KEY_SIZES)))
    data = _random_bytes(16 * blocks)
    per_block_enc = b"".join(box.encrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))
    per_block_dec = b"".join(box.decrypt_block(data[i:i + 16]) for i in range(0, len(data), 16))
    assert box.encrypt_blocks(data) == per_block_enc
    assert box.decrypt_blocks(data) == per_block_dec
    assert box.decrypt_blocks(per_block_enc) == data


def test_ecb_of_nothing_is_nothing():
    box = serpent.new(bytes(32))
    assert box.encrypt_blocks(b"") == b"" and box.decrypt_blocks(b"") == b""


def test_lane_cache_survives_many_sizes():
    box = serpent.new(bytes(16))
    data = _random_bytes(16 * 20)
    for blocks in range(1, 21):
        chunk = data[:16 * blocks]
        assert box.decrypt_blocks(box.encrypt_blocks(chunk)) == chunk


# --------------------------------------------------------------------------- bad lengths


@pytest.mark.parametrize("length", [33, 40, 64])
def test_bad_key_length_raises(length):
    with pytest.raises(ValueError):
        serpent.new(bytes(length))
    with pytest.raises(ValueError):
        serpent.kernel_ctx(bytes(length))


@pytest.mark.parametrize("length", [0, 15, 17, 32])
def test_bad_block_length_raises(length):
    box = serpent.new(bytes(16))
    with pytest.raises(ValueError):
        box.encrypt_block(bytes(length))
    with pytest.raises(ValueError):
        box.decrypt_block(bytes(length))


@pytest.mark.parametrize("length", [1, 15, 17, 4095])
def test_bad_ecb_length_raises(length):
    box = serpent.new(bytes(16))
    with pytest.raises(ValueError):
        box.encrypt_blocks(bytes(length))
    with pytest.raises(ValueError):
        box.decrypt_blocks(bytes(length))


# --------------------------------------------------------------------------- kernel context


def _kernel_style_ctx(key):
    """Independent port of __serpent_setkey(): prekeys, then S-box groups via 16-entry tables."""
    padded = key if len(key) == 32 else key + b"\x01" + bytes(31 - len(key))
    words = list(struct.unpack("<8I", padded))
    for i in range(132):
        mixed = words[i] ^ words[i + 3] ^ words[i + 5] ^ words[i + 7] ^ 0x9E3779B9 ^ i
        words.append(((mixed << 11) | (mixed >> 21)) & 0xFFFFFFFF)
    prekeys, out = words[8:], []
    for group in range(33):
        table = serpent._serpent_SBOXES[(3 - group) % 8]
        quad = [0, 0, 0, 0]
        for bit in range(32):
            nibble = sum(((prekeys[4 * group + k] >> bit) & 1) << k for k in range(4))
            for k in range(4):
                quad[k] |= ((table[nibble] >> k) & 1) << bit
        out.extend(quad)
    return struct.pack("<132I", *out)


@pytest.mark.parametrize("length", [0, 1, 5, 16, 24, 31, 32])
def test_kernel_ctx_layout(length):
    key = _random_bytes(length)
    ctx = serpent.kernel_ctx(key)
    assert len(ctx) == serpent.KERNEL_CTX_SIZE
    assert ctx == _kernel_style_ctx(key)


@pytest.mark.parametrize("length", range(33))
def test_key_from_ctx_roundtrip(length):
    key = _random_bytes(length)
    ctx = serpent.kernel_ctx(key)
    assert serpent.key_from_ctx(ctx, length) == key
    padded = key + (b"\x01" + bytes(31 - length) if length < 32 else b"")
    assert serpent.key_from_ctx(ctx) == padded


def test_key_from_ctx_rejects_wrong_padding_length():
    ctx = serpent.kernel_ctx(_random_bytes(16))
    assert serpent.key_from_ctx(ctx, 24) is None
    assert serpent.key_from_ctx(ctx, 15) is None


def test_key_from_ctx_accepts_longer_buffer_and_rejects_short_one():
    key = _random_bytes(32)
    ctx = serpent.kernel_ctx(key)
    assert serpent.key_from_ctx(ctx + b"\xff" * 16, 32) == key
    assert serpent.key_from_ctx(ctx[:-1]) is None


def test_key_from_ctx_rejects_random_and_zero_memory():
    for _ in range(50):
        assert serpent.key_from_ctx(_random_bytes(528)) is None
    assert serpent.key_from_ctx(bytes(528)) is None
    assert serpent.key_from_ctx(b"\xff" * 528) is None


def test_key_from_ctx_rejects_every_single_bit_flip():
    ctx = bytearray(serpent.kernel_ctx(_random_bytes(32)))
    for bit in range(528 * 8):
        ctx[bit // 8] ^= 1 << (bit % 8)
        assert serpent.key_from_ctx(bytes(ctx)) is None, bit
        ctx[bit // 8] ^= 1 << (bit % 8)


def test_key_from_ctx_rejects_bad_key_len():
    with pytest.raises(ValueError):
        serpent.key_from_ctx(serpent.kernel_ctx(bytes(16)), 33)


# --------------------------------------------------------------------------- prefilter


def test_looks_like_ctx_finds_real_contexts_at_offsets():
    for length in (16, 24, 32):
        ctx = serpent.kernel_ctx(_random_bytes(length))
        assert serpent.looks_like_ctx(ctx)
        assert serpent.looks_like_ctx(b"\x00" * 13 + ctx, 13)
        assert not serpent.looks_like_ctx(b"\x00" * 13 + ctx, 12)


def test_looks_like_ctx_rejects_random_windows_and_short_buffers():
    memory = os.urandom(10000 + 48)
    assert not any(serpent.looks_like_ctx(memory, offset) for offset in range(10000))
    assert not serpent.looks_like_ctx(bytes(48))
    assert not serpent.looks_like_ctx(serpent.kernel_ctx(bytes(16))[:47])
    assert not serpent.looks_like_ctx(serpent.kernel_ctx(bytes(16)), -1)


# --------------------------------------------------------------------------- speed


def test_packed_4k_decrypt_is_fast():
    """Soft bound that will not flake under load: best of 5 runs (~0.3 ms on an M1 Max) vs 50 ms."""
    box = serpent.new(bytes(32))
    sector = os.urandom(4096)
    best = float("inf")
    for _ in range(5):
        start = time.perf_counter()
        box.decrypt_blocks(sector)
        best = min(best, time.perf_counter() - start)
    assert best < 0.05


def test_public_scanner_helpers_match_the_internals():
    """``PHI`` and ``inverse_subkey_anf`` are the public names linux.dmcrypt --nosymbols uses."""
    assert serpent.PHI == 0x9E3779B9
    for group in range(33):
        assert serpent.inverse_subkey_anf(group) == serpent._serpent_INV_ANF[serpent._serpent_subkey_sbox(group)]
