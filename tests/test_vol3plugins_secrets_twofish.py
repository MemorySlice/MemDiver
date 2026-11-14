"""Tests for vol3plugins/linux/secrets/twofish.py: the cipher, ``struct twofish_ctx``, key recovery.

Vector sources:
* Schneier et al., ecb_ival.txt (https://www.schneier.com/wp-content/uploads/2015/12/ecb_ival.txt):
  the intermediate-value tests (S-box key words and subkeys K0..K39) and the ecb_tbl.txt
  chain excerpt it embeds (I=1..10, 48, 49 per key size).
* torvalds/linux v6.8 crypto/testmgr.h ``tf_tv_template``, ``tf_cbc_tv_template`` and
  ``tf_xts_tv_template``, copied as hex.
* torvalds/linux v6.8 crypto/twofish_common.c: q0/q1 and samples of mds[][], plus a literal
  port of ``__twofish_setkey`` (CALC_S / CALC_SB*_2 / CALC_K*) that pins the ctx layout.
"""

import os
import random
import struct
import time

import pytest

from memdiver.vol3plugins.linux.secrets import twofish

RNG = random.Random(0x7F15)
MASK32 = 0xFFFFFFFF

# crypto/testmgr.h v6.8 tf_tv_template (line 11867)
TF_TV_TEMPLATE = [
    (
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "9f589f5cf6122c32b6bfec2f2ae8c35a",
    ),
    (
        "0123456789abcdeffedcba98765432100011223344556677",
        "00000000000000000000000000000000",
        "cfd1d2e5a9be9cdf501f13b892bd2248",
    ),
    (
        "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
        "00000000000000000000000000000000",
        "37527be0052334b89f0cfccae87cfa20",
    ),
    (
        "3f85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f",
        "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
        "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
        "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
        "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
        "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
        "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
        "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
        "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
        "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
        "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
        "6a01750ca317ae45dc50e77e158920b7",
        "88cb1ec2af8a97fff690469c4a0f08dcdeabadfafca8c23de0e48b3fd5a3f714349eb608b2dda8f5dffac7e809507608"
        "a2b66a59c02b6d0589f682f0d3db0602b5115c5e791aac435cc0304b6b16a140802788ba2c7442e01ba58508b9e6227a"
        "363b0d9fa0226c2a917547bc67214ef9eaffd9d5c0fc9e2c3eadc6610e937a2209c88dc18eb48b5cc62442b8236680a9"
        "320b7a29bfb30b63432713a9beebbdf3336270e21b867aa1514a16fe29637ed07aa46e2cf8c1dbe8cb4dd28c0414b466"
        "41b73a96167c1d5bb641426443ee6e7c8baf019ca46e758fde109fa6e7d6449766a3960f1c2560f53c2e32690e82ff27"
        "0fb506dad831156cdf186c87f53b119a1b421f5b29199613682e5e081c8f324b81776df4a00142ecdd5bfd3a8e6a14fb"
        "8354df0f86b7ea404639f72a898d4e965f5f6d76c6139d3d1d5f0c7de2bcc21616be893eb061a25dafd1405f1ab82641"
        "c6bd36efed29506d10ef26e8a893113f2d1f88207745f56608b9f1efb193a88165c5cd3e8c06602cb2107aca052559db"
        "c728f52035529e62f888241c4d84123939e42ef4d49d2bbc8766e6c06b319a6603dc95d86bd0308fdf8f8dfaec1f08bd"
        "a363e2714f03948750df151fed3aa37f1f2ab5a169ac4b0d849b2ae955dd46911533f32b9b469700f029d8595d3337f9"
        "58339b78c758486b2c7564c4cac17ed5",
    ),
]

# crypto/testmgr.h v6.8 tf_cbc_tv_template (line 12028)
TF_CBC_TV_TEMPLATE = [
    (
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "9f589f5cf6122c32b6bfec2f2ae8c35a",
    ),
    (
        "00000000000000000000000000000000",
        "9f589f5cf6122c32b6bfec2f2ae8c35a",
        "00000000000000000000000000000000",
        "d491db16e7b1c39e86cb086b789f5419",
    ),
    (
        "00000000000000000000000000000000",
        "d491db16e7b1c39e86cb086b789f5419",
        "00000000000000000000000000000000",
        "05ef8c61a811582634ba5cb7106aa641",
    ),
    (
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
        "9f589f5cf6122c32b6bfec2f2ae8c35ad491db16e7b1c39e86cb086b789f541905ef8c61a811582634ba5cb7106aa641",
    ),
    (
        "85623f1cf9d61cf9d6b3906d4a906d4a2704e12704e1be9b78be9b7855320f55",
        "e22489ee53b81d5fc4298ef3359aff64",
        "56ed841b8f26bd31c85ff66a01980ca33ad145dc730a7e15ac20b74ee559f0871e9229c034cb62f96d049b0fa63dd448"
        "df760d8118af23ba51e85cf38a21952cc337ce65fc70079e12a940d74be27910841bb226bd54eb5ff68d01982fc63ad1"
        "68ff730aa115ac43da4ee57c13871eb529c057ee62f990049b32c93dd46b02760da418af46dd51e87f168a21b82cc35a"
        "f165fc93079e35cc40d76e057910a71bb249e054eb82198d24bb2fc65df468ff960aa138cf43da71087c13aa1eb54ce3"
        "57ee851c9027be32c960f76b02990da43bd246dd740b7f16ad21b84fe65af1881f932ac135cc63fa6e059c10a73ed549"
        "e0770e8219b024bb52e95df48b22962dc438cf66fd71089f13aa41d84ce37a11851cb327be55ec60f78e029930c73bd2"
        "6900740ba216ad44db4fe67d14881fb62ac158ef63fa91059c33ca3ed56c03770ea519b047de52e980178b22b92dc45b"
        "f266fd94089f36cd41d86f067a11a81cb34ae155ec831a8e25bc30c75ef56900970ba239d044db72097d14ab1fb64de4"
        "58ef861d9128bf33ca61f86c039a0ea53cd347de750c8017ae22b950e75bf28920942bc236cd64fb6f069d11a83fd64a"
        "e1780f831ab125bc53ea5ef58c00972ec539d067fe7209a014ab42d94de47b12861db428bf56ed61f88f039a31c83cd3"
        "6a01750ca317ae45dc50e77e158920b7",
        "c8fff253a62709d13338c2c00c147eb5261b050c05123fc0f91c022840966fd03d32dfda56006eee5b2a729dc24d19bc"
        "8c53fa876fdd81a3b1d34465dfe763384afcdcec3f268eb843fcfe18b5116d31818b0d75f680ec8404b9e60963ed39db"
        "c3f614d66e5e8bbd3efad798506fd96302cd0d394b0dec80e36a17f4ccadff6845ddc8831d41960d912e05d35982e043"
        "904fb9f7ad6b2eafa7840053cd6fd10c4ef95a23fbcac7d3a9aa9db23f66f1ac25218ff7eff26adfe8da751a8af1dd38"
        "1ff93d684abb9e341f661f9c2b54ff607f294b55808f4ea7a69a0ad90d1900f81fbc0c406bec99259470740e1dc5bc12"
        "f342be95bffb4e559ab9ce14165bdcd375426204311f957c661a97dc2f405c3978e602db49e1c647c2789abbf3becb93"
        "d8b8e8bb8cb39ba7c289f39188833df029a2cdb57916c24011038e9cfdc943c4c219f04a32ef0c2bd32be9d44cde95cf"
        "0403d32c7f82c8fa0fd87a397b01419c78b6c9bff9785788b1a5e1e0d916d4c8eec4be7b555900481bbc14fa2a9dc91c"
        "fb283f95ddb7d6ce3a7f090c0e69307dbc689c912a595704ed1a1e00b1859204288c0c3cc1d512f74c3eb0e786626891"
        "fcc4e2cea6dc5e935d8d8c68b3b2b96416b8c86fd8ee21bdac180c7d0d05abf1fadde248df4c023969a162bd493a9d91"
        "307056a437dd7cc00aa330102625412c",
    ),
]

# crypto/testmgr.h v6.8 tf_xts_tv_template (line 12865)
TF_XTS_TV_TEMPLATE = [
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "00000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "4bc9444a11a3efac3074e44452779743a760b2452ef900909faafd896e9d4ae0",
    ),
    (
        "1111111111111111111111111111111122222222222222222222222222222222",
        "33333333330000000000000000000000",
        "4444444444444444444444444444444444444444444444444444444444444444",
        "570e8fe52a35614f32d3bd360515442c5806f7f800a8b6d5c62892dbd834a2e9",
    ),
    (
        "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f022222222222222222222222222222222",
        "33333333330000000000000000000000",
        "4444444444444444444444444444444444444444444444444444444444444444",
        "96458f8d7a75b1de400c8956f64da70738bb5be9cd84aeb27b6a62f48cb537ea",
    ),
    (
        "2718281828459045235360287471352631415926535897932384626433832795",
        "00000000000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
        "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
        "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "a978ae1eeaa2444ca27a641faf46c1e06cb2f3929ad67d58b82db95d58076650ea35358cb24661065d65fc578f6974ab"
        "8a0669b56cda66c75290bb8e6d8bb5a2781dc2a9c27300c332367c976b4e8a50e49183968ff4941aa627e133cb91c65f"
        "9475bcd73e3e6f9ea931805ee5dbc853017368322519fafbe4cfb93ea2a08f31bf540693a8b10fb67c3cde6f0ffb0c11"
        "398039099765f283aee6a16f47b849de9936207d973becfab4336e7ac746844991cde1570ded400813f14e3ea4a45ce6"
        "d20c208f3edf3f479a2fde6d66c9994a2d9e9d4b1a27a21299f0f8b1b6f657c3ca1ca38eed3928b5101b4b0842004ad3"
        "ad5ac68ec8bb95c44baafed542a8a36d3cf334912db4dd200c906da39b669d2402a6a93f3f585d472465637ebd8ce652"
        "7def335363ecaa0b6415a9a61f10003835a8e7be237022e0d3b9e6fde6aa0350f33c27368bccfe9c9ca3b3e7689ba271"
        "e007d91f681fac5e7a7485a96a90ab2c3851bc1f434a561cf847034e67a81f9904397332b28679e7142870b8e27d6985"
        "b60fc5d0d0015ce6090f75f7b681d211209ca1ee114479d0b23477da109a6f6fef7cd9dc35b761ddf1a4c61cbf0522ac"
        "fe2f850044df331635b6a3d370df69356ac7b4994527c88e5a1430d0553e4f640d38e3df8ba8932675aef6b5230b1731"
        "bf27b8b59431a78f43c44624224f8f7ee5f46d1e0e187abba68ffb4949d87e5a",
    ),
    (
        "271828182845904523536028747135266249775724709369995957496696762731415926535897932384626433832795"
        "02884197169399375105820974944592",
        "ff000000000000000000000000000000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f"
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f"
        "909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf"
        "c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f"
        "505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf"
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf"
        "e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        "d74b937d13a2a2e135397188761ec9ea86adf314483d5ee9e92db25659359dec84fa7e9d6d33368fcef4a9210b5f96ec"
        "cbf95768338839bf2fbb5903bd668b111165512eb86705d127115cd4cc97c2b3a955af0756d1dcf585dc46e6f024eb93"
        "4df09bf5731cda0322c83a4fb4199109540bf6fe173d1a53726079cb0e328a77d5eddb33d762166963e0abb5f69c5f3d"
        "69356186f886b9896e5935acf66b33a0eaef9662d8a9cf56bfdb8afda18277733d944a49426d0860a1eaabb6881394b8"
        "5198db3585dff6b98fcddf80d3402d72b8b26c024335222a31edcd1619df620f29cf8704ec024fe4a2ed73c669d37e89"
        "0b76107cd6f96a25edcc605d6120c19756915728be710dcddec49e5591bed1289b90eb73f36851c6df82ccd81fce5b27"
        "c0605e33d6a720eab254c75d6a3b6747cfa0e3ab86afc142e6b0234aaf53dfa0ad12323103f721be2dd58242b64a3dcd"
        "d88177a949986c09c5a3611262856bcdb3f4200c41c40537465feb718bf1af6ebaf3502efea837ebe88c4fa40cf131c8"
        "6e714fa5d79773e0934a2fda7be020541f8d85790b7b5e75b90767ccc8e72115a7c898ff4b801c12a854e13852e67481"
        "9747a1410ec050e3550ec3a77077ce07ed8c88e6a15b14ece6de066d74c5d9fae52f5affc805ee273561bf0b19789bd2"
        "04c705b179b4ff5ff3ea675278c2ce70a4050bb2b3a830973730e1918db32aff",
    ),
]


# Schneier ecb_ival.txt: (key, S-box key words S_0.., CT of PT=0, subkeys K0..K39)
ECB_IVAL = [
    (
        "00000000000000000000000000000000",
        "00000000 00000000",
        "9f589f5cf6122c32b6bfec2f2ae8c35a",
        "52c54dde 11f0626d 7cac9d4a 4d1b4aaa b7b83a10 1e7d0beb ee9c341f cfe14be4 f98ffef9 9c5b3c17 "
        "15a48310 342a4d81 424d89fe c14724a7 311b834c fde87320 3302778f 26cd67b4 7a6c6362 c2baf60e "
        "3411b994 d972c87f 84adb1ea a7dee434 54d2960f a2f7caa8 a6b8ff8c 8014c425 6a748d1c edbaf720 "
        "928ef78c 0338ee13 9949d6be c8314176 07c07d68 ecae7ea7 1fe71844 85c05c89 f298311e 696ea672 ",
    ),
    (
        "0123456789abcdeffedcba98765432100011223344556677",
        "b89ff6f2 b255bc4b 45661061",
        "cfd1d2e5a9be9cdf501f13b892bd2248",
        "38394a24 c36d1175 e802528f 219bfeb4 b9141ab4 bd3e70cd af609383 fd36908a 03efb931 1d2ee7ec "
        "a7489d55 6e44b6e8 714ad667 653ad51f b6315b66 b27c05af a06c8140 9853d419 4016e346 8d1c0dd4 "
        "f05480be b6af816f 2d7dc789 45b7bd3a 57f8a163 2befda69 26ae7271 c2900d79 ed323794 3d3ffd80 "
        "5de68e49 9c3d2478 df326fe3 5911f70d c229f13b b1364772 4235364d 0cec363a 57c8dd1f 6a1ad61e ",
    ),
    (
        "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff",
        "b89ff6f2 b255bc4b 45661061 8e4447f7",
        "37527be0052334b89f0cfccae87cfa20",
        "5ec769bf 44d13c60 76cd39b1 16750474 349c294b ec21f6d6 4fbd10b4 578da0ed c3479695 9b6958fb "
        "6a7fbc4e 0bf1830b 61b5e0fb d78d9730 7c6cf0c4 2f9109c8 e69ea8d1 ed99bdff 35dc0bbd a03e5018 "
        "fb18ea0b 38bd43d3 76191781 37a9a0d3 72427bea 911cc0b8 f1689449 71009ca9 b6363e89 494d9855 "
        "590bbc63 f95a28b5 fb72b4e1 2a43505c bfd34176 5c133d12 3a9247f7 9a3331dd ee7515e6 f0d54dcd ",
    ),
]

# ecb_tbl.txt excerpt embedded in ecb_ival.txt: key size -> {I: CT}.  PT_I = CT_{I-1} and
# KEY_I = (CT_{I-2} || CT_{I-3} || CT_{I-4})[:key size], everything before I=1 being zero.
ECB_TBL_CT = {
    16: {
        1: "9f589f5cf6122c32b6bfec2f2ae8c35a", 2: "d491db16e7b1c39e86cb086b789f5419",
        3: "019f9809de1711858faac3a3ba20fbc3", 4: "6363977de839486297e661c6c9d668eb",
        5: "816d5bd0fae35342bf2a7412c246f752", 6: "5449eca008ff5921155f598af4ced4d0",
        7: "6600522e97aeb3094ed5f92afcbcdd10", 8: "34c8a5fb2d3d08a170d120ac6d26dbfa",
        9: "28530b358c1b42ef277de6d4407fc591", 10: "8a8ab983310ed78c8c0ecde030b8dca4",
        48: "6b459286f3ffd28d49f15b1581b08e42", 49: "5d9d4eeffa9151575524f115815a12e0",
    },
    24: {
        1: "efa71f788965bd4453f860178fc19101", 2: "88b2b2706b105e36b446bb6d731a1e88",
        3: "39da69d6ba4997d585b6dc073ca341b2", 4: "182b02d81497ea45f9daacdc29193a65",
        5: "7aff7a70ca2ff28ac31dd8ae5daaab63", 6: "d1079b789f666649b6bd7d1629f1f77e",
        7: "3af6f7ce5bd35ef18bec6fa787ab506b", 8: "ae8109bfda85c1f2c5038b34ed691bff",
        9: "893fd67b98c550073571bd631263fc78", 10: "16434fc9c8841a63d58700b5578e8f67",
        48: "f0ab73301125fa21ef70be5385fb76b6", 49: "e75449212beef9f4a390bd860a640941",
    },
    32: {
        1: "57ff739d4dc92c1bd7fc01700cc8216f", 2: "d43bb7556ea32e46f2a282b7d45b4e0d",
        3: "90afe91bb288544f2c32dc239b2635e6", 4: "6cb4561c40bf0a9705931cb6d408e7fa",
        5: "3059d6d61753b958d92f4781c8640e58", 6: "e69465770505d7f80ef68ca38ab3a3d6",
        7: "5ab67a5f8539a4a5fd9f0373ba463466", 8: "dc096bcd99fc72f79936d4c748e75af7",
        9: "c5a3e7cee0f1b7260528a68fb4ea05f2", 10: "43d5cec327b24ab90ad34a79d0469151",
        48: "431058f4dbc7f734da4f02f04cc4f459", 49: "37fe26ff1cf66175f5ddf4c33b97a205",
    },
}

# crypto/twofish_common.c v6.8: q0[], q1[] and the first/last entries of each mds[c][].
KERNEL_Q0 = bytes.fromhex(
    "a967b3e804fda3769a928078e4ddd1380dc6359818f7ec6c43753726fa139448f2d08b308454df23195b3d59f3aea282"
    "6301832ed9519b7ca6eba5be160ce361c08c3af5732c250bbb4e896b536ab4f1e1e6bd45e2f4b666cc950356d41c1ed7"
    "fbc38eb5e9cfbfbaea7739af33c96271817909ad24cdf9d8e5c5b94d440886e7a11daaed0670b2d2417ba01131c22790"
    "20f660ff965cb1ab9e9c521b5f930aef918549ee2d4f8f3b47876d46d63e69642acecb2ffc97057aac7fd51a4b0ea75a"
    "28143f29883c4c02b8dab017551f8a7d57c78d74b7c49f727e152212580799346e50de6865bcdbf8c8a82b40dcfe32a4"
    "ca1021f0d35d0f006f9d36424a5ec1e0")
KERNEL_Q1 = bytes.fromhex(
    "75f3c6f4db7bfbc84ad3e66b457de84bd632d8fd3771f1e1300ff81b87fa063f5ebaae5b8a00bc9d6dc1b10e805dd2d5"
    "a0840714b5902ca3b2734c549274365138b0bd5afc6062966c42f7107c28278c13959cc724463b70cae385cb11d093b8"
    "a68320ff9f77c3cc036f08bf40e72be2790caa82413aeab9e49aa4977eda7a176694a11d3df0deb30b72a71cefd1533e"
    "8f33265fec762a498188ee21c41aebd9c53999cdad318b011823dd1f4e2df9484ff2658e785c58198de59857677f0564"
    "af63b6fef5b73ca5cee96844e04d4369292eac1559a80a9e6e47df34356acfdc22c9c09b89d4edab12a20d52bb022fa9"
    "d7611eb45004f6c2162586565509be91")
KERNEL_MDS_SAMPLES = (  # mds[c][0], mds[c][1], mds[c][2], mds[c][255]
    (0xBCBC3275, 0xECEC21F3, 0x202043C6, 0x1313EF91),
    (0xA9D93939, 0x67901717, 0xB3719C9C, 0xE0D8A8A8),
    (0xBC75BC32, 0xECF3EC21, 0x20C62043, 0x139113EF),
    (0xD939A9D9, 0x90176790, 0x719CB371, 0xD8A8E0D8),
)


def _h(text):
    return bytes.fromhex("".join(text.split()))


def _words(text):
    return [int(word, 16) for word in text.split()]


def _ctx_fields(ctx):
    words = struct.unpack("<1064I", ctx)
    return [list(words[256 * c:256 * (c + 1)]) for c in range(4)], list(words[1024:1032]), list(words[1032:])


# --------------------------------------------------------------------------- independent kernel port


def _gf_mul(a, b, poly):
    out = 0
    while b:
        if b & 1:
            out ^= a
        a, b = a << 1, b >> 1
        if a & 0x100:
            a ^= poly
    return out


def _kernel_mds_tables():
    """mds[c][i] = MDS * (q(i) at row c), q = q1, q0, q1, q0 (twofish_common.c comment)."""
    matrix = ((0x01, 0xEF, 0x5B, 0x5B), (0x5B, 0xEF, 0xEF, 0x01),
              (0xEF, 0x5B, 0x01, 0xEF), (0xEF, 0x01, 0xEF, 0x5B))
    qs = (KERNEL_Q1, KERNEL_Q0, KERNEL_Q1, KERNEL_Q0)
    return [[sum(_gf_mul(matrix[r][c], qs[c][i], 0x169) << (8 * r) for r in range(4))
             for i in range(256)] for c in range(4)]


MDS = _kernel_mds_tables()
Q0, Q1 = KERNEL_Q0, KERNEL_Q1
RS_COLUMNS = ((0x01, 0xA4, 0x02, 0xA4), (0xA4, 0x56, 0xA1, 0x55), (0x55, 0x82, 0xFC, 0x87),
              (0x87, 0xF3, 0xC1, 0x5A), (0x5A, 0x1E, 0x47, 0x58), (0x58, 0xC6, 0xAE, 0xDB),
              (0xDB, 0x68, 0x3D, 0x9E), (0x9E, 0xE5, 0x19, 0x03))  # CALC_S comments


def _rol(value, shift):
    return ((value << shift) | (value >> (32 - shift))) & MASK32


def _calc_s(key):
    """sa..sp: four bytes per 8-byte key chunk, CALC_S over the RS columns."""
    s = []
    for base in range(0, len(key), 8):
        out = [0, 0, 0, 0]
        for i, column in enumerate(RS_COLUMNS):
            for row in range(4):
                out[row] ^= _gf_mul(column[row], key[base + i], 0x14D)
        s += out
    return s + [0] * (16 - len(s))


def _port_sboxes(key, s):
    sa, sb, sc, sd, se, sf, sg, sh, si, sj, sk, sl, sm, sn, so, sp = s
    boxes = [[], [], [], []]
    for i in range(256):
        a, b = Q0[i], Q1[i]  # calc_sb_tbl[2i], calc_sb_tbl[2i+1]
        if len(key) == 16:  # CALC_SB_2
            row = (MDS[0][Q0[a ^ sa] ^ se], MDS[1][Q0[b ^ sb] ^ sf],
                   MDS[2][Q1[a ^ sc] ^ sg], MDS[3][Q1[b ^ sd] ^ sh])
        elif len(key) == 24:  # CALC_SB192_2
            row = (MDS[0][Q0[Q0[b ^ sa] ^ se] ^ si], MDS[1][Q0[Q1[b ^ sb] ^ sf] ^ sj],
                   MDS[2][Q1[Q0[a ^ sc] ^ sg] ^ sk], MDS[3][Q1[Q1[a ^ sd] ^ sh] ^ sl])
        else:  # CALC_SB256_2
            row = (MDS[0][Q0[Q0[Q1[b ^ sa] ^ se] ^ si] ^ sm], MDS[1][Q0[Q1[Q1[a ^ sb] ^ sf] ^ sj] ^ sn],
                   MDS[2][Q1[Q0[Q0[a ^ sc] ^ sg] ^ sk] ^ so], MDS[3][Q1[Q1[Q0[b ^ sd] ^ sh] ^ sl] ^ sp])
        for c in range(4):
            boxes[c].append(row[c])
    return boxes


def _port_k2(key, a, b, c, d, j):
    return (MDS[0][Q0[a ^ key[j + 8]] ^ key[j]] ^ MDS[1][Q0[b ^ key[j + 9]] ^ key[j + 1]]
            ^ MDS[2][Q1[c ^ key[j + 10]] ^ key[j + 2]] ^ MDS[3][Q1[d ^ key[j + 11]] ^ key[j + 3]])


def _port_k192_2(key, a, b, c, d, j):
    return _port_k2(key, Q0[a ^ key[j + 16]], Q1[b ^ key[j + 17]], Q0[c ^ key[j + 18]], Q1[d ^ key[j + 19]], j)


def _port_k256_2(key, a, b, j):
    return _port_k192_2(key, Q1[b ^ key[j + 24]], Q1[a ^ key[j + 25]], Q0[a ^ key[j + 26]], Q0[b ^ key[j + 27]], j)


def _port_pair(key, k, l, m, n):
    """CALC_K / CALC_K192 / CALC_K256: one (x, rol32(y, 9)) subkey pair."""
    if len(key) == 16:
        x, y = _port_k2(key, k, l, k, l, 0), _port_k2(key, m, n, m, n, 4)
    elif len(key) == 24:
        x, y = _port_k192_2(key, l, l, k, k, 0), _port_k192_2(key, n, n, m, m, 4)
    else:
        x, y = _port_k256_2(key, k, l, 0), _port_k256_2(key, m, n, 4)
    y = _rol(y, 8)
    x = (x + y) & MASK32
    y = (y + x) & MASK32
    return [x, _rol(y, 9)]


def kernel_setkey_port(key):
    """Literal port of crypto/twofish_common.c v6.8 ``__twofish_setkey``, packed LE."""
    boxes = _port_sboxes(key, _calc_s(key))
    w = sum((_port_pair(key, Q0[i], Q1[i], Q0[i + 1], Q1[i + 1]) for i in range(0, 8, 2)), [])
    k = sum((_port_pair(key, Q0[i + 8], Q1[i + 8], Q0[i + 9], Q1[i + 9]) for i in range(0, 32, 2)), [])
    return struct.pack("<1064I", *(boxes[0] + boxes[1] + boxes[2] + boxes[3] + w + k))


def test_port_tables_match_the_kernel_source():
    for c, samples in enumerate(KERNEL_MDS_SAMPLES):
        assert (MDS[c][0], MDS[c][1], MDS[c][2], MDS[c][255]) == samples
    assert bytes(twofish._TWOFISH_Q[0]) == KERNEL_Q0
    assert bytes(twofish._TWOFISH_Q[1]) == KERNEL_Q1
    assert [list(t) for t in twofish._TWOFISH_KERNEL_MDS] == MDS


@pytest.mark.parametrize("key_size", twofish.KEY_SIZES)
def test_kernel_ctx_equals_a_literal_port_of_twofish_setkey(key_size):
    for _ in range(3):
        key = bytes(RNG.getrandbits(8) for _ in range(key_size))
        assert twofish.kernel_ctx(key) == kernel_setkey_port(key)


# --------------------------------------------------------------------------- known answers


@pytest.mark.parametrize("key_hex, sbox_hex, ct_hex, subkeys_hex", ECB_IVAL)
def test_ecb_ival_subkeys_sbox_key_and_ciphertext(key_hex, sbox_hex, ct_hex, subkeys_hex):
    key = _h(key_hex)
    ctx = twofish.kernel_ctx(key)
    assert len(ctx) == twofish.KERNEL_CTX_SIZE == 4256
    _, w, k = _ctx_fields(ctx)
    assert w + k == _words(subkeys_hex)
    sbox_words = [struct.unpack("<I", s)[0] for s in twofish._twofish_sbox_key(key)]
    assert sbox_words == _words(sbox_hex)
    cipher = twofish.new(key)
    assert cipher.encrypt_block(bytes(16)) == _h(ct_hex)
    assert cipher.decrypt_block(_h(ct_hex)) == bytes(16)


@pytest.mark.parametrize("key_size", twofish.KEY_SIZES)
def test_ecb_tbl_chain(key_size):
    cts = [bytes(16)] * 4  # newest first
    for i in range(1, 50):
        key = b"".join(cts[1:4])[:key_size]
        ct = twofish.new(key).encrypt_block(cts[0])
        assert twofish.new(key).decrypt_block(ct) == cts[0]
        cts.insert(0, ct)
        if i in ECB_TBL_CT[key_size]:
            assert ct.hex() == ECB_TBL_CT[key_size][i], "I=%d" % i


@pytest.mark.parametrize("vector", TF_TV_TEMPLATE, ids=lambda v: "klen%d-len%d" % (len(v[0]) // 2, len(v[1]) // 2))
def test_testmgr_ecb(vector):
    key, pt, ct = (_h(x) for x in vector)
    cipher = twofish.new(key)
    assert cipher.encrypt_blocks(pt) == ct
    assert cipher.decrypt_blocks(ct) == pt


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


@pytest.mark.parametrize("vector", TF_CBC_TV_TEMPLATE, ids=lambda v: "len%d" % (len(v[2]) // 2))
def test_testmgr_cbc(vector):
    key, iv, pt, ct = (_h(x) for x in vector)
    cipher = twofish.new(key)
    assert _cbc_encrypt(cipher, iv, pt) == ct
    assert _cbc_decrypt(cipher, iv, ct) == pt


def _xts(key, iv, data, encrypt):
    """IEEE 1619 XTS: T = E_k2(iv); C = E_k1(P ^ T) ^ T; T *= alpha (little-endian)."""
    half = len(key) // 2
    data_cipher, tweak_cipher = twofish.new(key[:half]), twofish.new(key[half:])
    tweak = int.from_bytes(tweak_cipher.encrypt_block(iv), "little")
    run = data_cipher.encrypt_block if encrypt else data_cipher.decrypt_block
    out = []
    for i in range(0, len(data), 16):
        t = tweak.to_bytes(16, "little")
        out.append(bytes(a ^ b for a, b in zip(run(bytes(a ^ b for a, b in zip(data[i:i + 16], t))), t)))
        tweak = ((tweak << 1) & ((1 << 128) - 1)) ^ (0x87 if tweak >> 127 else 0)
    return b"".join(out)


@pytest.mark.parametrize("vector", TF_XTS_TV_TEMPLATE, ids=lambda v: "klen%d-len%d" % (len(v[0]) // 2, len(v[2]) // 2))
def test_testmgr_xts(vector):
    key, iv, pt, ct = (_h(x) for x in vector)
    assert _xts(key, iv, pt, True) == ct
    assert _xts(key, iv, ct, False) == pt


# --------------------------------------------------------------------------- cipher interface


def test_public_constants_and_backend():
    assert (twofish.BLOCK_SIZE, twofish.NAME, twofish.KEY_SIZES) == (16, "twofish", (16, 24, 32))
    assert twofish.KERNEL_CTX_SIZE == 4 * (4 * 256 + 8 + 32)
    assert twofish.backend() == "pure-python"
    assert isinstance(twofish.new(bytes(16)), twofish.Twofish)


@pytest.mark.parametrize("key_size", twofish.KEY_SIZES)
def test_encrypt_decrypt_inverse_on_random_data(key_size):
    cipher = twofish.new(os.urandom(key_size))
    data = os.urandom(16 * 37)
    ct = cipher.encrypt_blocks(data)
    assert cipher.decrypt_blocks(ct) == data
    assert ct[16:32] == cipher.encrypt_block(data[16:32])
    assert cipher.encrypt_blocks(b"") == b""


@pytest.mark.parametrize("bad_len", [0, 8, 15, 17, 20, 33, 64])
def test_bad_key_length_raises(bad_len):
    with pytest.raises(ValueError):
        twofish.Twofish(bytes(bad_len))
    with pytest.raises(ValueError):
        twofish.kernel_ctx(bytes(bad_len))


def test_bad_block_lengths_raise():
    cipher = twofish.new(bytes(16))
    for bad in (b"", bytes(15), bytes(17), bytes(32)):
        with pytest.raises(ValueError):
            cipher.encrypt_block(bad)
        with pytest.raises(ValueError):
            cipher.decrypt_block(bad)
    for bad in (bytes(1), bytes(31), bytes(4097)):
        with pytest.raises(ValueError):
            cipher.encrypt_blocks(bad)
        with pytest.raises(ValueError):
            cipher.decrypt_blocks(bad)
    with pytest.raises(ValueError):
        twofish.key_from_ctx(bytes(4256), key_len=20)


# --------------------------------------------------------------------------- ctx prefilter + key recovery


@pytest.mark.parametrize("key_size", twofish.KEY_SIZES)
def test_key_from_ctx_roundtrip(key_size):
    for _ in range(3):
        key = os.urandom(key_size)
        ctx = twofish.kernel_ctx(key)
        assert twofish.looks_like_ctx(ctx)
        assert twofish.key_from_ctx(ctx, key_len=key_size) == key


@pytest.mark.parametrize("key_size", twofish.KEY_SIZES)
def test_key_from_ctx_without_key_length(key_size):
    key = os.urandom(key_size)
    assert twofish.key_from_ctx(twofish.kernel_ctx(key)) == key


def test_key_from_ctx_wrong_length_hint_finds_nothing():
    ctx = twofish.kernel_ctx(os.urandom(16))
    assert twofish.key_from_ctx(ctx, key_len=24) is None


def test_key_from_ctx_reads_a_longer_buffer_and_offsets():
    key = os.urandom(24)
    blob = os.urandom(100) + twofish.kernel_ctx(key) + os.urandom(50)
    assert twofish.looks_like_ctx(blob, 100)
    assert not twofish.looks_like_ctx(blob, 0)
    assert not twofish.looks_like_ctx(blob, len(blob) - 4000)
    assert twofish.key_from_ctx(blob[100:]) == key


def test_random_windows_are_rejected():
    rng = random.Random(1)
    windows = [bytes(rng.getrandbits(8) for _ in range(twofish.KERNEL_CTX_SIZE)) for _ in range(10000)]
    assert sum(twofish.looks_like_ctx(w) for w in windows) == 0
    assert twofish.key_from_ctx(windows[0]) is None
    assert twofish.key_from_ctx(bytes(4256)) is None
    assert not twofish.looks_like_ctx(bytes(4255))


def _flip(ctx, word_index, bit):
    buf = bytearray(ctx)
    buf[4 * word_index + bit // 8] ^= 1 << (bit % 8)
    return bytes(buf)


@pytest.mark.parametrize("key_size", twofish.KEY_SIZES)
@pytest.mark.parametrize("where", ["s0", "s3", "w", "k"])
def test_one_flipped_bit_is_rejected(key_size, where):
    key = bytes(RNG.getrandbits(8) for _ in range(key_size))
    ctx = twofish.kernel_ctx(key)
    index = {"s0": 17, "s3": 3 * 256 + 200, "w": 1024 + 5, "k": 1032 + 31}[where]
    tampered = _flip(ctx, index, RNG.randrange(32))
    assert twofish.key_from_ctx(tampered) is None
    assert twofish.key_from_ctx(tampered, key_len=key_size) is None


def test_s_box_tamper_that_stays_in_the_mds_image_still_fails_confirmation():
    """Swap two s[0] entries: still a permutation image (passes looks_like_ctx), wrong ctx."""
    key = os.urandom(16)
    sboxes, w, k = _ctx_fields(twofish.kernel_ctx(key))
    sboxes[0][3], sboxes[0][4] = sboxes[0][4], sboxes[0][3]
    tampered = struct.pack("<1064I", *(sboxes[0] + sboxes[1] + sboxes[2] + sboxes[3] + w + k))
    assert twofish.looks_like_ctx(tampered)
    assert twofish.key_from_ctx(tampered) is None


def test_key_from_ctx_soft_time_bound_for_256_bit_keys():
    """Generous bound (the measured cost is ~1 s on an M1 Max); guards against a 2^24 brute force."""
    key = os.urandom(32)
    ctx = twofish.kernel_ctx(key)
    started = time.perf_counter()
    assert twofish.key_from_ctx(ctx) == key
    assert time.perf_counter() - started < 60
