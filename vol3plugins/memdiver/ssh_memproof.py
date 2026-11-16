"""Memory-only proofs for ``memdiver.ssh`` Tier B/C keys (proof class D).

A Tier B (OpenSSH ``newkeys``) or Tier C (ChaCha pair, AES schedule) row carries a key that a
structure validated, but no KDF proved. This module tries the two memory-only oracles over
the SAME process memory the row was found in (read once by the plugin):

* encryption keys (AES): ``derived-state`` -- the key's expanded schedule after round key 0,
  natural or word-swapped (``state_proof``); then ``packet-residue`` mode C -- a leftover
  ``ciphertext || MAC`` decrypted with the key and a counter block beside its schedule, the
  tag checked with one of the process's MAC-key candidates (``residue_proof``).
* MAC keys (HMAC-SHA2): ``derived-state`` -- the HMAC ipad/opad midstates; then
  ``packet-residue`` mode A (a plaintext packet with its tag), then mode C with the
  process's AES-key candidates.
* ``chacha20-poly1305@openssh.com`` keys (64 bytes, ``K_2 || K_1``): ``derived-state`` --
  the key-stream block a ChaCha20 context caches beside each half (OpenSSL 3
  ``PROV_CHACHA20_CTX`` in OpenSSH, libtomcrypt ``chacha_state`` in Dropbear;
  ``chacha_state_proof``), proven only when BOTH halves are; then ``packet-residue`` mode P
  -- a leftover packet whose Poly1305 tag the key computes (wire form, or Dropbear's
  in-place decrypted form), which proves both halves together (``residue_proof``).

A proof shows "a live key of this algorithm in this process"; the row's direction and role
stay what the structure said (``newkeys`` mode, ``key_context`` half). A found proof sets
``Proven`` to ``oracle:derived-state`` / ``oracle:packet-residue`` and appends the oracle's
detail. Nothing found leaves the row ``unverified`` -- absent state is never evidence against
a key (dropbear keeps no HMAC midstates, OpenSSH wipes its plaintext packets).

Cost is bounded: at most :data:`MAX_CANDIDATES` rows are tried per process, mode C pairs at
most :data:`MAX_PARTNERS` partners, and the residue search (the dear part: seconds per key)
stops at a per-process deadline of :data:`RESIDUE_BUDGET_S` seconds.
"""
import time

from ..linux.secrets import (aes, chacha, chacha_state_proof, hkdf_midstate, residue_proof,
                             state_proof)

DERIVED_STATE = state_proof.DERIVED_STATE
PACKET_RESIDUE = "packet-residue"
PROVEN_DERIVED = "oracle:" + DERIVED_STATE
PROVEN_RESIDUE = "oracle:" + PACKET_RESIDUE
MAX_CANDIDATES = 64            # rows tried per process (the format's 64-partner cap)
MAX_PARTNERS = 64              # mode C partners per key
RESIDUE_BUDGET_S = 30.0        # per process, residue search only (derived state is ms)
AES_LENGTHS = state_proof.AES_KEY_LENGTHS
HMAC_CHAINS = (("sha2-512", "sha512", 64), ("sha2-256", "sha256", 32))
FIND_LIMIT = 16                # hits kept per derived-state needle
CHACHA_KEY_LENGTH = residue_proof.SSHCP_KEY_BYTES


class Proof(object):
    """One memory-only proof: the ``Proven`` value and the detail naming the oracle."""

    def __init__(self, proven, detail):
        self.proven = proven
        self.detail = detail


def hmac_hash(mac_name, key):
    """``sha256``/``sha512`` for an HMAC-SHA2 MAC key of the right length, else None."""
    for marker, hash_name, length in HMAC_CHAINS:
        if marker in (mac_name or "") and len(key) == length:
            return hash_name
    return None


def residue_mac(mac_name, key):
    """Whether packet residue can check this MAC: hmac-sha2-256, MAC over the plaintext
    (encrypt-and-MAC; an ``-etm`` MAC covers the ciphertext and is not built)."""
    name = mac_name or ""
    return "sha2-256" in name and "etm" not in name and \
        len(key) in residue_proof.MAC_KEY_LENGTHS


def is_aes_key(row):
    return row.kind == "key" and len(row.key) in AES_LENGTHS and \
        row.cipher.startswith("aes")


def is_chacha_key(row):
    """A 64-byte ``chacha20-poly1305@openssh.com`` key (``K_2 || K_1``)."""
    return row.kind == "key" and len(row.key) == CHACHA_KEY_LENGTH and \
        row.cipher.startswith("chacha20")


def is_mac_key(row):
    return row.kind == "mac" and hmac_hash(row.cipher, row.key) is not None


class MemoryProver(object):
    """The two oracles over one process's :class:`ssh_engine.Memory` (built lazily)."""

    def __init__(self, memory, budget_s=RESIDUE_BUDGET_S):
        self.memory = memory
        self.budget_s = budget_s
        self._residue = None
        self._hits = {}

    # -- derived state --------------------------------------------------------

    def _find(self, needle, limit=FIND_LIMIT):
        """The first *limit* hits of *needle*, one memory pass per distinct needle.

        Rows of one process often share a key (Tier B and C, several copies), hence the
        same needles. A single regex alternation over all needles was measured 7-14x
        SLOWER than one ``bytes.find`` pass per needle, so the needles are only deduped.
        """
        hits = self._hits.get((needle, limit))
        if hits is None:
            hits = self._hits[needle, limit] = self.memory.find_all(needle, limit=limit)
        return list(hits)

    def derived_state(self, chain, needles, own_va, length):
        """A :class:`Proof` when a needle is found outside the key's own bytes."""
        counts = state_proof.search(self._find, needles, own_va, length)
        if not counts:
            return None
        return Proof(PROVEN_DERIVED, state_proof.detail(chain, counts))

    def aes_state(self, key, own_va):
        return self.derived_state("aes", state_proof.aes_needles(aes, key), own_va, len(key))

    def hmac_state(self, key, hash_name, own_va):
        needles = state_proof.hmac_needles(hkdf_midstate, key, hash_name)
        return self.derived_state("hmac-" + hash_name, needles, own_va, len(key))

    def chacha_state(self, key):
        """64-byte ChaCha20-Poly1305 key: a Proof when BOTH halves have a context whose
        cached key-stream block the half recomputes."""
        result = chacha_state_proof.prove_key(
            chacha, lambda needle: self._find(needle, chacha_state_proof.MAX_KEY_HITS),
            self.memory.read, key)
        if not result["proven"]:
            return None
        counts = ", ".join("%s %d hit(s)" % (name, len(hits)) for name, hits in result["halves"])
        return Proof(PROVEN_DERIVED, "%s; %s" % (chacha_state_proof.detail(result), counts))

    # -- packet residue -------------------------------------------------------

    def residue(self):
        """The shared residue search over this process's runs, deadline from first use."""
        if self._residue is None:
            deadline = time.monotonic() + self.budget_s
            self._residue = residue_proof.ResidueSearch(
                aes, {"max_partners": MAX_PARTNERS}, deadline).bind(self.memory.segments)
        return self._residue

    def residue_proof(self, attempts):
        """The first residue match of ``attempts`` (callables of the search) as a Proof."""
        search = self.residue()
        for attempt in attempts:
            if search.expired():
                return None
            found = attempt(search)
            if found is not None:
                return Proof(PROVEN_RESIDUE, residue_proof.residue_detail(found)[0])
        return None

    def chacha_residue(self, key):
        """64-byte ChaCha20-Poly1305 key: mode P (a wire or in-place packet it authenticated)
        within the shared residue deadline."""
        search = self.residue()
        if search.expired():
            return None
        hits = residue_proof.ssh_chacha_search(chacha, search.memory, key,
                                               deadline=search.deadline)
        if not hits:
            return None
        return Proof(PROVEN_RESIDUE, residue_proof.ssh_chacha_detail(hits[0], len(hits))[0])

    def budget_spent(self):
        return self._residue is not None and self._residue.expired()

    # -- per key --------------------------------------------------------------

    def prove_enc(self, key, own_va, macs):
        """AES key: schedule, then mode C against the MAC candidates *macs*."""
        proof = self.aes_state(key, own_va)
        if proof is None and macs:
            proof = self.residue_proof([lambda s: s.mode_c_as_enc(key, macs[:MAX_PARTNERS])])
        return proof

    def prove_chacha(self, key):
        """ChaCha20-Poly1305 key: cached blocks (constant time), then mode P."""
        return self.chacha_state(key) or self.chacha_residue(key)

    def prove_mac(self, key, mac_name, own_va, encs):
        """HMAC key: midstates, then mode A, then mode C against the AES candidates *encs*."""
        proof = self.hmac_state(key, hmac_hash(mac_name, key), own_va)
        if proof is None and residue_mac(mac_name, key):
            proof = self.residue_proof([lambda s: s.mode_a(key),
                                        lambda s: s.mode_c_as_mac(key, encs[:MAX_PARTNERS])])
        return proof


def _own_va(row):
    return row.addresses[0] if row.addresses else None


def _partners(rows):
    """``(aes keys, hmac-sha2-256 MAC keys)`` of the process's rows, verify order, unique."""
    encs = _unique(r.key for r in rows if is_aes_key(r))
    macs = _unique(r.key for r in rows if r.kind == "mac" and residue_mac(r.cipher, r.key))
    return encs, macs


def _unique(keys):
    out = []
    for key in keys:
        if key not in out:
            out.append(key)
    return out


def _prove_row(prover, row, encs, macs):
    if is_chacha_key(row):
        return prover.prove_chacha(row.key)
    if is_aes_key(row):
        return prover.prove_enc(row.key, _own_va(row), [m for m in macs if m != row.key])
    return prover.prove_mac(row.key, row.cipher, _own_va(row),
                            [e for e in encs if e != row.key])


def _claim(row, proof):
    """What the proof shows, honestly: a live key of the algorithm in this process."""
    if is_chacha_key(row):
        what = "ChaCha20-Poly1305 key (both 32-byte halves)"
    else:
        what = "%s key" % ("MAC" if row.kind == "mac" else "AES-%d" % (len(row.key) * 8))
    return ("; memory-only proof (class D): %s -- a live %s in this process; direction from "
            "the structure, not the proof" % (proof.detail, what))


def candidates(rows, unverified):
    """Tier B/C AES, ChaCha20-Poly1305 and HMAC-SHA2 rows still ``unverified``, at most
    MAX_CANDIDATES."""
    found = [r for r in rows if r.tier in ("B", "C") and r.proven == unverified
             and (is_aes_key(r) or is_chacha_key(r) or is_mac_key(r))]
    return found[:MAX_CANDIDATES]


def upgrade(memory, rows, unverified, stats, budget_s=RESIDUE_BUDGET_S):
    """Prove Tier B/C key rows from memory alone, in place; returns the rows."""
    todo = candidates(rows, unverified)
    if not todo:
        return rows
    prover = MemoryProver(memory, budget_s)
    encs, macs = _partners(rows)
    proven = 0
    for row in todo:
        proof = _prove_row(prover, row, encs, macs)
        if proof is not None:
            row.proven, row.detail = proof.proven, row.detail + _claim(row, proof)
            proven += 1
        elif prover.budget_spent():
            row.detail += "; memory-only proof: residue budget (%.0f s) spent" % budget_s
    stats["memory-proof-tried"] = len(todo)
    stats["memory-proven"] = proven
    return rows
