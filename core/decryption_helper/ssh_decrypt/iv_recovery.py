"""AES-CTR IV recovery: known plaintext for bare AES keys, rewinding a live counter."""

from __future__ import annotations

import struct
from typing import Iterable, Iterator, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .wire import (MAX_PACKET_LENGTH, MIN_KNOWN_CONTINUATION, MIN_KNOWN_CONTINUATION_ETM, MSG_EXT_INFO,
                   MSG_SERVICE_ACCEPT, MSG_SERVICE_REQUEST, increment_block, known_message_number, read_u32,
                   ssh_string, xor_bytes)

# An sshd snapshots its live counter when it hands the session to the post-auth
# child, a few KiB into the stream. 4096 blocks (64 KiB) bounds the rewind search.
MAX_REWIND_BLOCKS = 4096


def is_aligned(length: int, etm: bool) -> bool:
    return (length if etm else 4 + length) % 16 == 0


def service_message_prefixes(msg_type: int, etm: bool) -> Iterator[bytes]:
    """SERVICE_REQUEST/ACCEPT "ssh-userauth" for every legal padding length."""
    payload = bytes([msg_type]) + ssh_string(b"ssh-userauth")
    for padding in range(4, 256):
        length = 1 + len(payload) + padding
        if is_aligned(length, etm):
            yield struct.pack(">IB", length, padding) + payload


def ext_info_prefixes(etm: bool, max_length: int) -> Iterator[bytes]:
    """EXT_INFO whose first extension is server-sig-algs (value length unknown)."""
    for count in range(1, 5):
        head = bytes([MSG_EXT_INFO]) + struct.pack(">I", count) + ssh_string(b"server-sig-algs")
        for length in range(1 + len(head) + 4 + 4, max_length + 1):
            if not is_aligned(length, etm):
                continue
            for padding in range(4, 36):  # minimal padding plus up to two extra blocks
                if 1 + len(head) + 4 + padding <= length:
                    yield struct.pack(">IB", length, padding) + head


def first_message_guesses(direction: str, etm: bool, max_length: int) -> List[Tuple[str, Iterable[bytes]]]:
    if direction == "c2s":
        return [('SERVICE_REQUEST "ssh-userauth"', service_message_prefixes(MSG_SERVICE_REQUEST, etm))]
    # the small SERVICE_ACCEPT set first: EXT_INFO has thousands of length guesses
    return [('SERVICE_ACCEPT "ssh-userauth"', service_message_prefixes(MSG_SERVICE_ACCEPT, etm)),
            ("EXT_INFO server-sig-algs", ext_info_prefixes(etm, max_length))]


def known_continuation(etm: bool) -> int:
    """Known bytes required in block 1 to accept a recovered IV.

    With encrypt-then-MAC the 4-byte length is sent in the clear, so the encrypted
    known plaintext of SERVICE_REQUEST/ACCEPT shrinks from 22 to 18 bytes. The clear
    length already pins the padding (one guess per message), so the 2 bytes left in
    block 1 are the check; every later packet must still decrypt to a sound structure.
    """
    return MIN_KNOWN_CONTINUATION_ETM if etm else MIN_KNOWN_CONTINUATION


def recover_ctr_iv(key: bytes, ciphertext: bytes, prefixes: Iterable[bytes],
                   min_continuation: int = MIN_KNOWN_CONTINUATION) -> Optional[bytes]:
    """IV = AES-dec(K, C0 xor P0); accept it only if block 1 decrypts to the known bytes."""
    guesses = [prefix for prefix in prefixes if len(prefix) >= 16 + min_continuation]
    if len(ciphertext) < 32 or not guesses:
        return None
    # ECB is one raw AES block decrypt per guess (C0 xor P0), not message encryption
    aes = Cipher(algorithms.AES(key), modes.ECB())  # nosec B305
    ivs = aes.decryptor().update(b"".join(xor_bytes(ciphertext[:16], guess[:16]) for guess in guesses))
    counters = b"".join(increment_block(ivs[index:index + 16]) for index in range(0, len(ivs), 16))
    keystream = aes.encryptor().update(counters)
    for index, guess in enumerate(guesses):
        known = guess[16:32]
        block = keystream[index * 16:index * 16 + len(known)]
        if xor_bytes(ciphertext[16:16 + len(known)], block) == known:
            return ivs[index * 16:index * 16 + 16]
    return None


def plausible_packet_start(head: bytes, etm: bool, clear_length: Optional[int], max_length: int) -> bool:
    """Can the first decrypted block start a packet? The checks recover_ctr_iv's guesses
    pass by construction: a block-aligned length, padding >= 4, a known message number."""
    if etm:
        length, padding, number = clear_length, head[0], head[1]
    else:
        length, padding, number = read_u32(head), head[4], head[5]
    return (length is not None and 12 <= length <= min(max_length, MAX_PACKET_LENGTH)
            and is_aligned(length, etm) and 4 <= padding < length and known_message_number(number))


def rewound_counters(key: bytes, live_iv: bytes, first_block: bytes, rewinds: Sequence[int],
                     etm: bool, clear_length: Optional[int], max_length: int) -> Iterator[Tuple[int, bytes]]:
    """(blocks, IV) for every rewind of ``live_iv`` whose first block decrypts plausibly.

    One ECB pass computes the key stream block of every candidate counter at once.
    """
    live = int.from_bytes(live_iv, "big")
    ivs = [((live - blocks) % (1 << 128)).to_bytes(16, "big") for blocks in rewinds]
    # ECB is one raw AES block encryption per candidate counter, not message encryption
    keystream = Cipher(algorithms.AES(key), modes.ECB()).encryptor().update(b"".join(ivs))  # nosec B305
    for index, blocks in enumerate(rewinds):
        head = xor_bytes(first_block, keystream[index * 16:index * 16 + 16])
        if plausible_packet_start(head, etm, clear_length, max_length):
            yield blocks, ivs[index]
