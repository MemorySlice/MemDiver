# Key-log export

Export recovered TLS secrets in the NSS key-log format. Wireshark or tshark
can use this log to decrypt the corresponding TLS session.

Each key-log line is one secret:

```
<LABEL> <client_random-hex> <secret-hex>
```

## The composer (web UI)

The key-log composer lives in the workspace **Verify key** panel, below the
verification form.

1. Click **Add entry** for each secret you want in the log.
2. Fill the three fields per row:
   - **Secret type** — pick a canonical NSS label from the dropdown (see below).
   - **Client random** — the 64-hex-char TLS `client_random` for the session.
   - **Secret** — the recovered secret, as hex.
3. Click **Export key log** to download `memdiver.keylog`.

Rows that are incomplete or invalid are skipped on export, and the composer tells
you how many were skipped so a missing secret is never silent.

:::{admonition} Where does `client_random` come from?
:class: important

The `client_random` is a TLS handshake value. Use the value from the same
session as the recovered secret. The packet capture provides this value
even if the process dump does not contain it.

The composer bridges this: if you have **armed a pcap** in the pipeline oracle
stage (see [](../oracle/pcap_oracle.md)), each row offers a *prefill from pcap
session* dropdown that fills in a real `client_random` for you. Otherwise, paste
it from the handshake (`inspect-pcap` prints it).
:::

## Canonical NSS labels

The `Secret type` must be a canonical NSS key-log label — the exporter validates
it (a non-canonical label is rejected rather than silently producing a key log
Wireshark refuses to load). The composer dropdown lists the TLS labels:

| TLS version | Labels |
|---|---|
| TLS 1.2 | `CLIENT_RANDOM` (the master secret) |
| TLS 1.3 | `CLIENT_HANDSHAKE_TRAFFIC_SECRET`, `SERVER_HANDSHAKE_TRAFFIC_SECRET`, `CLIENT_TRAFFIC_SECRET_0`, `SERVER_TRAFFIC_SECRET_0`, `EXPORTER_SECRET` |

(The backend additionally accepts SSH2 and raw-`AES256_KEY` labels for non-TLS
key logs. The composer focuses on the TLS set.)

## Loading it in Wireshark

- **Wireshark**: *Preferences → Protocols → TLS → (Pre)-Master-Secret log
  filename* → point it at the downloaded `memdiver.keylog`, then reopen the
  capture.
- **tshark**:

  ```bash
  tshark -r traffic.pcap -o tls.keylog_file:memdiver.keylog -Y http
  ```

A TLS 1.3 application-data record decrypts once the matching
`*_TRAFFIC_SECRET_0` line (plus its real `client_random`) is present.

## All four surfaces

Export is a single producer exposed everywhere:

| Surface | How |
|---|---|
| **Web** | Composer → `POST /api/analysis/export-keylog` |
| **CLI** | `memdiver export-keylog --secrets secrets.json -o session.keylog` |
| **MCP** | `export_keylog` tool |
| **Library** | `memdiver.services.keylog_result(secrets=[…], output_path=…)` |

The CLI reads a JSON file — a list of `{secret_type, client_random, secret}`
dicts (`client_random` and `secret` are hex):

```json
[
  {
    "secret_type": "CLIENT_TRAFFIC_SECRET_0",
    "client_random": "3923d14c…26bdd823",
    "secret": "a05312cb…3382c2c5"
  },
  {
    "secret_type": "SERVER_TRAFFIC_SECRET_0",
    "client_random": "3923d14c…26bdd823",
    "secret": "34733aa5…1521a43e"
  }
]
```

```bash
memdiver export-keylog --secrets secrets.json -o session.keylog
```

Omit `-o` to write the key log to stdout.

## Sources and further reading

- IETF RFC 9850 documents the TLS key-log fields and secret labels.
  [The SSLKEYLOGFILE Format for TLS](https://www.rfc-editor.org/info/rfc9850/)
- The Wireshark wiki explains where to load a TLS key log and how Wireshark
  uses it to decrypt matching sessions.
  [Wireshark TLS decryption](https://wiki.wireshark.org/TLS)
