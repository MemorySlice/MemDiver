# Algorithms

MemDiver registers **15 detection algorithms** in `algorithms.registry`: 8 generic algorithms and 7 key finders. One algorithm (`exact_match`) needs the known secret (`known_key`). The other 14 do not (`unknown_key`).

## Generic algorithms

| Algorithm | Mode | Purpose |
|---|---|---|
| [`exact_match`](exact_match) | `known_key` | Literal byte-search for known-secret sequences using `context.secrets`. |
| [`entropy_scan`](entropy_scan) | `unknown_key` | Sliding-window Shannon entropy above a threshold. |
| [`change_point`](change_point) | `unknown_key` | CUSUM-based entropy-plateau detection. |
| [`differential`](differential) | `unknown_key` | DPA-inspired cross-run byte variance. |
| [`constraint_validator`](constraint_validator) | `unknown_key` | TLS KDF relationship verification for candidates. |
| [`user_regex`](user_regex) | `unknown_key` | Custom regex patterns. |
| [`pattern_match`](pattern_match) | `unknown_key` | Structural matching from JSON pattern definitions. |
| [`structure_scan`](structure_scan) | `unknown_key` | Structure-library matches for key-sized high-entropy regions (shape fit × constraints) and magic-bearing headers. |

## Key finders

Each key finder has a reference page with the idea behind it, a figure, pseudo-code, a link to the real code and the research it builds on. See [Key finders](../user_guide/keyfinders.md) for how to use them.

| Algorithm | Mode | Purpose |
|---|---|---|
| [`aes_schedule`](aes_schedule) | `unknown_key` | AES-128/192/256 expanded key-schedule finder. |
| [`chacha_state`](chacha_state) | `unknown_key` | ChaCha20 key finder. The cipher state proves the key. |
| [`entropy_window`](entropy_window) | `unknown_key` | Key-sized high-entropy windows with window-aware thresholds. |
| [`openssh_shielded_key`](openssh_shielded_key) | `unknown_key` | OpenSSH shielded private-key finder (host and agent keys, proven by re-derivation). |
| [`pem_scan`](pem_scan) | `unknown_key` | PEM private-key block scanner with RSA and OpenSSH body verification. |
| [`rsa_der`](rsa_der) | `unknown_key` | DER PKCS#1 / PKCS#8 RSA private-key finder (verifies `n == p*q`). |
| [`rsa_factor`](rsa_factor) | `unknown_key` | RSA prime-factor finder: windows that divide public moduli (OpenSSL BIGNUM). |

## Contracts

All algorithms share the same interface from `algorithms.base`:

```python
class BaseAlgorithm:
    name: str
    description: str
    mode: str

    def run(self, dump_data: bytes, context: AnalysisContext) -> AlgorithmResult: ...
```

See [](../architecture/algorithms.md) for the registry internals and [](../contributing/adding_algorithms.md) for adding a new one.

```{toctree}
:hidden:

exact_match
entropy_scan
change_point
differential
constraint_validator
user_regex
pattern_match
structure_scan
aes_schedule
chacha_state
entropy_window
openssh_shielded_key
pem_scan
rsa_der
rsa_factor
```
