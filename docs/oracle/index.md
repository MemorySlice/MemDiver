# Oracles

An oracle tests a candidate. It returns `True` when the candidate is the key that you look for.
In MemDiver, an oracle is a Python script with a `verify` function or a `build_oracle` factory.
The pipeline sends each candidate to the oracle and records the candidates that pass.
MemDiver also has a built-in oracle that checks a candidate against a captured TLS session (pcap).

| Page | What it covers |
|---|---|
| [Oracle interface](interface.md) | The two script shapes, the contract, the load-time sandbox, and how to run an oracle from the web UI. |
| [PCAP verification oracle](pcap_oracle.md) | The built-in oracle that derives TLS record keys and tests them against a capture. |
| [How a capture proves a key](how_verification_works.md) | Why a candidate that opens a captured TLS or WireGuard record is proof, and what the proof does not say. |
| [Oracle examples](examples.md) | Example scripts that you can copy and change, and how to load them in the web UI. |

```{toctree}
:maxdepth: 1

interface
pcap_oracle
how_verification_works
examples
```
