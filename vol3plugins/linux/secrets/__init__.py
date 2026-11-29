"""Self-contained secret-proving primitives for MemDiver's Linux Volatility 3 plugins.

The dm-crypt, WireGuard and fscrypt plugins use these modules to PROVE that a key recovered
from a memory image is the real one, from the image alone: an AES key schedule found next
to the raw key, a decrypted XTS sector that parses, an X25519 private key whose public key
matches the peer table, an fscrypt key identifier recomputed from the kernel's HKDF state.

What lives here
---------------
* ``aes``           -- AES block/ECB/CBC/CTR/XTS/GCM/SIV, dm-crypt ESSIV, and the exact key-schedule
  layouts the kernel keeps in ``struct crypto_aes_ctx`` (``key_enc`` / ``key_dec``).
* ``serpent``       -- Serpent in the Linux (NESSIE) byte order, bitsliced ECB, and
  ``kernel_ctx`` / ``key_from_ctx`` for ``struct serpent_ctx`` (post-S-box subkeys). Pure Python.
* ``twofish``       -- Twofish with the kernel's fused-MDS tables (``struct twofish_ctx``), and
  ``key_from_ctx`` (meet-in-the-middle on the h() byte chains). Pure Python.
* ``blockmodes``    -- dm-crypt XTS/CBC and the kernel IV generators for any 16-byte block
  cipher, which the caller passes in.
* ``chacha``        -- ChaCha20, HChaCha20, Poly1305 and (X)ChaCha20-Poly1305, pure Python only:
  the no-library tier of the gocryptfs format oracle (XChaCha vaults).
* ``gocryptfs_vault`` -- gocryptfs derived (live) keys: EME filename en/decryption, name
  evidence bits, AES-256 key from a 240-byte enc/dec schedule, vault reading, block-0 open.
* ``keyscan``       -- the stdlib scan core of ``memdiver.keyscan``: AES key schedules (natural and
  word-swapped) and ChaCha20 states found without a protocol; proof class D, role unknown.
* ``x25519``        -- RFC 7748 X25519 (WireGuard static and ephemeral keys), clamping.
* ``ed25519``       -- RFC 8032 Ed25519 public key from a 32-byte seed (proves an OpenSSH Ed25519
  private key re-derives its public key). Pure Python.
* ``nist_ec``       -- NIST P-256/P-384/P-521 ``d * G`` and the on-curve check (proves an OpenSSH
  ECDSA private key). Pure Python.
* ``openssh_shield`` -- OpenSSH (>= 8.1) shielded private keys: finds ``struct sshkey``'s shield
  members, unshields (SHA-512 of the 16 KiB pre-key, AES-256-CTR) and proves the key pair by
  re-derivation; the core of ``memdiver.ssh_hostkeys`` and the ``openssh_shielded_key`` finder.
* ``hkdf_midstate`` -- pure-Python SHA-512 compression and HMAC/HKDF-Expand resumed from the
  HMAC-SHA512 ipad/opad midstates that fscrypt keeps instead of its HKDF PRK, plus the
  parsers for both kernel layouts of that state and fscrypt's info-string/identifier rules.
* ``cpython_heap`` -- CPython's object layout and pymalloc allocator, symbol-free: pool headers
  validated in anonymous memory, blocks live/freed/virgin from the pool free lists, objects typed
  through ``ob_type -> tp_name``, ``bytes``/``int`` decoders (3.8-3.13); the core of MemDiver's
  opt-in ``cpython`` heap allocator.

The self-contained rule (enforced by ``tests/test_vol3plugins_secrets_aes.py``)
--------------------------------------------------------------------------------
Generated single-file plugins can inline these primitives directly.
Keep the modules self-contained so attached primitives run under
stock Volatility with only the standard library:

* module level imports the Python standard library only -- never ``memdiver``,
  ``volatility3`` or a sibling module, and no relative imports;
* no ``__file__`` and no ``from __future__`` (it is a SyntaxError anywhere but the top of the
  file the module is pasted into);
* ``cryptography`` is an optional accelerator, imported lazily inside a function behind
  ``try/except``; the pure-Python path must return byte-identical results.  Setting the
  environment variable ``MEMDIVER_PUREPY_CRYPTO=1`` forces the pure path (read at call time);
  each module's ``backend()`` reports which path is active;
* private names carry a per-module prefix (``_aes_``, ``_x25519_``, ``_sha512_`` ...) so two
  modules can share one namespace; the public ``backend()`` is the only name they share, so
  inline each module into its own namespace (or rename ``backend``) when combining them.
"""
