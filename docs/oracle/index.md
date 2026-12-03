# Oracles

An oracle checks a candidate against evidence. For example, a check can test
whether a key authenticates a message. Report which check passed and which
evidence it used. A check against a captured record can associate a candidate
with that traffic. Use the capture context to identify its session, direction,
or key-log label.

MemDiver has a built-in oracle for captured TLS traffic. You can also supply
a Python oracle with a `verify` function or a `build_oracle` factory. The
pipeline tests each selected candidate and records the candidates that pass.
See [What the result shows](../user_guide/keyfinders.md#what-the-result-shows)
for examples of finder results and verification.

If the run finds no match, check which candidate values it tested and which
evidence the oracle used. A packet capture can contain more records than the
oracle tests. See the [packet capture oracle](pcap_oracle.md) for the limits
and coverage fields.

| Page | What it covers |
|---|---|
| [Oracle interface](interface.md) | The two script shapes, the contract, the load-time sandbox, and how to run an oracle from the web UI. |
| [PCAP verification oracle](pcap_oracle.md) | The built-in oracle that derives TLS record keys and tests them against a capture. |
| [How a capture proves a key](how_verification_works.md) | How a TLS or WireGuard record check works and what a pass shows. |
| [Oracle examples](examples.md) | Example scripts that you can copy and change, and how to load them in the web UI. |

```{toctree}
:maxdepth: 1

interface
pcap_oracle
how_verification_works
examples
```
