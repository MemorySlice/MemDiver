# Oracle interface

An oracle is a Python script that tests a candidate. Its `verify` function
returns `True` if the candidate meets the verification conditions. Supply
the oracle to the pipeline to check candidates against your evidence.

1. `consensus-begin/add/finalize` builds the variance matrix.
2. `search-reduce` narrows the candidate set via alignment + entropy.
3. `brute-force` iterates every `(offset, key_size)` slice through your
   oracle. When one returns `True`, memdiver records the hit and the
   neighborhood variance slice from the stored Welford state.
4. `emit-plugin` turns that neighborhood into a Volatility3 plugin.

Pass the script with `--oracle /abs/path/to/script.py`. MemDiver
prints the SHA-256 of the loaded file to stderr on startup and refuses
to load oracles from group- or world-writable files or directories.

Before it imports the script in-process, MemDiver replays the *load path*
(`import` plus `build_oracle(config)`, never `verify()`) in a throwaway
subprocess. That subprocess runs under a wall-clock timeout and best-effort
CPU/memory limits (`MEMDIVER_ORACLE_SANDBOX_TIMEOUT`,
`MEMDIVER_ORACLE_SANDBOX_CPU`, `MEMDIVER_ORACLE_SANDBOX_MEM`, see
[](../user_guide/configuration.md)). Thus MemDiver rejects an oracle that
hangs or exhausts memory while loading before it can crash the process.
That probe is the only containment. `verify()` itself runs unsandboxed,
equivalent to `find -exec`. The script runs with your privileges, on your
evidence, with full filesystem and network access. Sandboxes break
legitimate network-replay and filesystem-probe oracles. Treat unknown oracles like any other piece of
untrusted code.

## Two accepted shapes

MemDiver detects the script interface and provides a
`verify(bytes) -> bool` callable internally.

### Shape 1 — stateless function

Use this when your verification is cheap and has no setup cost.

```python
# my_oracle.py
EXPECTED = bytes.fromhex("deadbeef" * 8)

def verify(candidate: bytes) -> bool:
    return candidate == EXPECTED
```

Run it with:

```bash
memdiver brute-force \
    --candidates candidates.json \
    --dump reference.msl \
    --oracle /abs/path/to/my_oracle.py \
    --key-sizes 32 \
    -o hits.json
```

### Shape 2 — stateful factory

Use this when verification needs to cache derivations (KDF, scrypt),
hold a network socket open, or mmap a large ciphertext once.

```python
# tls_oracle.py
from pathlib import Path

def build_oracle(config: dict):
    return TlsOracle(config)

class TlsOracle:
    def __init__(self, config: dict):
        self.record = Path(config["encrypted_record"]).read_bytes()
        # TLS 1.3 has no explicit nonce: nonce = write_iv XOR seq (RFC 8446 5.3)
        self.seq = int(config.get("seq", 0))

    def verify(self, candidate: bytes) -> bool:
        if len(candidate) not in (32, 48):
            return False
        try:
            # derive key + iv from candidate as traffic secret, AEAD-decrypt
            # with nonce = iv XOR seq and AAD = the 5-byte record header
            ...
            return True
        except Exception:
            return False

    def close(self):  # optional, called on teardown
        pass
```

The `config` dict comes from an optional TOML file:

```bash
memdiver brute-force \
    --candidates candidates.json \
    --dump reference.msl \
    --oracle /abs/path/to/tls_oracle.py \
    --oracle-config /abs/path/to/tls_oracle.toml \
    --key-sizes 32,48 \
    -o hits.json
```

```toml
# tls_oracle.toml
encrypted_record = "/home/you/captures/record_0.bin"  # one record, header included
seq = 0
```

### Describing a match (optional)

A Shape 2 oracle can also say *what* a confirmed candidate matched. Give it a
`describe_match()` method. The brute force calls it right after `verify()`
returned `True` and stores the returned dict on the hit as `match` in
`hits.json`:

```python
    def describe_match(self) -> dict | None:
        return {"client_random": self.last_session.client_random.hex()}
```

The dict must be JSON-serialisable. Anything else, an empty dict, or an
exception is dropped, but the hit itself is always kept. Without the method,
hits have no `match` key. The first-party pcap oracle uses this hook to report
each hit's `client_random`.

Accepting `(32, 48)` regardless of the hash, as the sketch above does, has a
trap. HMAC zero-pads short keys, so a 32-byte SHA-256 secret followed by
16 zero bytes derives the same keys as the secret. BoringSSL stores secrets in
48-byte arrays, so this padded copy really is in memory, and each secret would
be confirmed twice. Accept only the hash length of the negotiated suite.

## Contract notes

- Always return a plain `bool` — not `True`/`False`/`None`, not an int.
  Non-bool returns are coerced via `bool()` but explicit beats implicit.
- **Reject the wrong key length cheaply.** The hot loop can try 16, 24,
  and 32-byte candidates at every offset. A fast length-check keeps
  expensive derivations off the short-key path.
- **Catch exceptions internally.** A raised exception is treated as a
  `False` return and logged at debug level, but a deterministic `False`
  makes stacks and latency easier to read.
- **Do not hold global state across runs.** Each `memdiver brute-force`
  invocation loads the module fresh. If you use Shape 2 with
  `--jobs > 1`, each worker process re-imports and re-runs
  `build_oracle`. Thus any caching must live in instance state.
  `--jobs` defaults to `0` = auto, which resolves to a small worker pool
  for a large exhaustive sweep. A multi-worker run is thus the default
  path, not an opt-in. Keep `build_oracle` cheap, because it runs once per
  worker. Pass `--jobs 1` to force the single-process path.
- **The oracle has no visibility into which offset is being tested.**
  This is by design — memdiver owns the offset bookkeeping so the hit
  metadata (offset, neighborhood variance, vol3 anchor) stays
  consistent across all users of the interface.

## Ready-made templates

- `docs/oracle/examples/generic_aes_gcm.py` — stateless AES-GCM boilerplate.
- `docs/oracle/examples/gocryptfs.py` — HKDF + AES-GCM verification of a
  gocryptfs file-content key derived from a candidate master key.
- `docs/oracle/examples/tls13_stub.py` — complete TLS 1.3 traffic-secret
  oracle (stateful: HKDF-Expand-Label key and IV, nonce = IV XOR sequence
  number, record header as AAD, optional `seq_window`).

Copy any of these into your experiment directory, adjust the `config`
keys for your target, and point `--oracle` at the result.

## Running oracles from the web UI

The pipeline wizard's **Oracle** stage drives the same registry through
`/api/oracles` (`api/routers/oracles.py`). The figure shows the life of
one oracle, from enabling the directory to a pipeline run.

:::{figure} ../_static/figures/oracle/oracle_lifecycle.svg
:alt: A state diagram of a bring-your-own oracle in the web UI. Top row, left to right: the DISABLED state (no oracle directory, the default) goes to the ENABLED state (oracle directory, mode 0o700) through POST /enable, or through the MEMDIVER_ORACLE_DIR variable, in which case /enable answers 409. While disabled, upload or example load answers 503. From ENABLED, POST /upload or loading a bundled example runs the load probe, a throwaway subprocess that calls build_oracle with an empty config and never verify. A hang, crash or limit hit takes a dashed refused route: the file is deleted. Otherwise the oracle enters the UNARMED state, stored as uuid.py at mode 0o600 plus a uuid.json sidecar. From UNARMED, optional tests (dry-run with your samples, smoke-test with 16 samples) return a verdict: discriminates, accepts_noise, never_accepts, inconclusive or no_positive_control. DELETE /{id} removes the .py and .json files, from UNARMED or ARMED. POST /{id}/arm, which echoes the sha256 you saw, carries the config and replays the load strictly, leads to the ARMED state; a refused arm (409 sha256 mismatch, 400 for an unexpanded ${VAR} in config) stays unarmed. A server restart re-hashes the file and brings an ARMED oracle back to UNARMED. From ARMED, the oracle_id goes to the pipeline run, POST /api/pipeline/run, where brute force calls verify; an unarmed oracle_id answers 409. A highlighted warning says that once armed, verify runs unsandboxed inside the MemDiver process with your privileges and full filesystem and network access, like find -exec, so arm only oracles you trust.
:width: 100%
:align: center

The oracle lifecycle in the web UI: only an armed oracle reaches a pipeline run, and a restart disarms it.
:::

**Enable an oracle directory first.** MemDiver stores and executes oracles
from a dedicated directory. Storing one is a consent decision, so this
directory is off until you opt in. The Oracle stage shows a consent panel
that calls `POST /api/oracles/enable` (optional body `{"path": "/abs/dir"}`,
the default is `<memdiver home>/oracles`). MemDiver validates the directory,
creates it with mode `0o700` and saves it in the user-local
`<memdiver home>/config.json`. The choice takes effect immediately.

The precedence is `MEMDIVER_ORACLE_DIR`
(environment or `.env`) > the saved choice > disabled. An empty
`MEMDIVER_ORACLE_DIR` counts as unset. While the variable is set the UI
cannot change the directory — `POST /enable` answers **409** and
`GET /api/oracles/status` reports `env_pinned: true` and `source: "env"`.
Until a directory is enabled, upload and example-load answer **503**
(and there is nothing registered to arm or delete). Full details: [](../user_guide/configuration.md#directories-chosen-in-the-ui).

**Three checks.** MemDiver checks an uploaded (or example-loaded) oracle
leniently at upload. It refuses only a hang or crash during the load probe,
because a Shape 2 oracle with no config yet is expected to raise. It stores
the oracle as `<uuid>.py` at mode `0o600`, unarmed. **Arming**
(`POST /api/oracles/{id}/arm`) is strict:

- The body echoes the sha256 the UI displayed (409 on mismatch with the
  file on disk).
- The body can carry the oracle's `config`.
- Arming rejects config values that still contain an unexpanded `${VAR}`
  placeholder.
- Arming replays the load with that config.

The brute-force run loads the oracle strictly again. Registered oracles
survive a server restart, but always come back unarmed.

**Testing before arming.** Neither test needs the oracle to be armed:

- `POST /api/oracles/{id}/dry-run` grades up to 64 base64 samples *you*
  choose and returns pass/fail counts — it only means as much as the
  samples do.
- `POST /api/oracles/{id}/smoke-test` lets the server choose the samples
  (`source_paths` required, `key_size` default 32, `negatives` default 15).
  It uses one **positive control**: the run's master key from the
  `meta.json` that owns the first dump. It adds N **negative controls**:
  real `key_size`-byte windows read at random offsets of that same first
  dump (`app/oracle_smoke_test.py`). The server draws offsets in the dump's
  `vas` (captured-memory) view, or `raw` for a flat dump. It never uses the
  zero-padded `va` view, so no negative is a byte the dump did not capture.
  The server redraws a window equal to the key. It uses windows with fewer
  than 8 distinct byte values only as a last-resort top-up, reported in
  `negatives.low_entropy_included` and in `caveats`. Pass `seed` for a
  reproducible draw. It returns a `verdict`:

  | `verdict` | Meaning |
  |---|---|
  | `accepts_noise` | At least one random dump window was accepted — the oracle says yes to arbitrary memory. Takes precedence over everything else. |
  | `no_positive_control` | No ground-truth key was available (e.g. the dump is not part of a corpus with `meta.json`). MemDiver tested only the negatives. |
  | `discriminates` | The real key was accepted **and** at least one negative was cleanly rejected. |
  | `inconclusive` | The real key was accepted, but no negative was cleanly rejected. |
  | `never_accepts` | The oracle rejected its own known-good key. |

  The response never echoes sample bytes, because the positive control is
  the run's master key.

The bundled examples and their config auto-fill are described in
[](examples.md#using-the-examples-from-the-web-ui).
