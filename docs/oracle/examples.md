# Oracle Examples

These examples implement the two [oracle interfaces](interface.md). Copy an
example into your project's `oracles/` directory, edit the marked constants,
and pass its path to the brute-force or N-sweep command.

## `generic_aes_gcm.py` — stateless AES-GCM

```{literalinclude} examples/generic_aes_gcm.py
:language: python
:linenos:
```

## `gocryptfs.py` — stateful factory, HKDF-SHA256 + per-block AEAD

```{literalinclude} examples/gocryptfs.py
:language: python
:linenos:
```

## `tls13_stub.py` — TLS 1.3 traffic-secret verification

Despite its historical file name, this is a complete example. It verifies a
32- or 48-byte traffic secret against one captured TLS 1.3 record (5-byte
header included). It derives the write key and IV with HKDF-Expand-Label,
builds the per-record nonce as `iv XOR seq` (TLS 1.3 has no explicit nonce)
and authenticates the record header as AAD. Config keys: `encrypted_record`,
`aead`, `hash_algo`, `seq` and `seq_window`.

```{literalinclude} examples/tls13_stub.py
:language: python
:linenos:
```

## Using the examples from the web UI

The pipeline wizard's Oracle stage lists every `*.py` in `docs/oracle/examples/`
through `GET /api/oracles/examples`. It skips files that start with `_`. Each
entry carries the file's `sha256`, detected `shape`, a one-line `summary` and its
first lines. When a sibling `<name>.toml` exists, the entry also carries a
`config_template` the UI prefills its config form from. It also carries
`config_placeholders`, which names the template keys that are questions rather
than answers.

Picking an example calls `POST /api/oracles/examples/{filename}/load`. This
copies the file into the enabled oracle directory and registers it through the
**same** path as an upload (mode `0o600`, `__pycache__` purge, sandboxed load
probe, shape detection). Shipping a file in the repo is not a trust decision.
Like an upload, it needs an enabled oracle directory. See
[Running oracles from the web UI](interface.md#running-oracles-from-the-web-ui).

### Config auto-fill (`[memdiver]` table)

An example's `.toml` may contain a reserved `[memdiver]` table. It is MemDiver's
own automation metadata: it is stripped before the config reaches
`build_oracle()`, so an oracle never sees it. `gocryptfs.toml` uses it like this:

```toml
[memdiver]
requires_cipher = "aes"

[memdiver.autofill.sample_ciphertext]
strategy = "vault_content_file"
exclude = ["gocryptfs.conf", "gocryptfs.diriv"]
```

`POST /api/oracles/examples/{filename}/suggest-config` (body
`{"source_paths": [...]}`, the dumps already selected in the wizard) turns that
into a suggestion (`app/oracle_autoconfig.py`):

- Only the **first** selected dump matters — it is the reference the sweep
  verifies against. MemDiver looks up its run's `meta.json`
  (`core/dataset_metadata.py`). A selection spanning several runs adds a warning.
- `vault_content_file` (the only strategy implemented) fills the key with the
  encrypted file in the run's declared `vault_cipher_dir`, skipping the
  `exclude` names. It fills only when exactly one candidate file remains.
  Otherwise the field stays empty and a warning names the directory.
- If the run's `cipher` does not match `requires_cipher` (for gocryptfs: an
  `xchacha` run against the AES-only oracle), nothing is prefilled.
  `blocked_reason` says why: such a run can never produce a hit.
- A dump outside any corpus is a 200 with an empty `config` — fill the field by
  hand. Only an unknown example filename is an error (404).
