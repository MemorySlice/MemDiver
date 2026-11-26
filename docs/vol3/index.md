---
myst:
  html_meta:
    "description lang=en": "Volatility 3 plugin suite for secrets in memory: dm-crypt/LUKS, WireGuard, keyring, fscrypt, eCryptfs, SSH, a .msl layer and plugin synthesis."
---

# Volatility 3 plugins

Use these Volatility 3 plugins to inspect memory for cryptographic key
material and examine the evidence for each candidate. The synthesis workflow
uses findings from process captures to build a standalone plugin. These
pages document the MemDiver entry to the 2026 Volatility 3 Plugin Contest.

| Page | Read it for |
|---|---|
| [Overview](README.md) | Plugin list, installation, and examples using the repository samples |
| [Usage](USAGE.md) | one section per plugin: options, examples, output columns, exports |
| [Technical details](TECHNICAL_DETAILS.md) | Oracle types, structure walks, verification results, and limits |
| [Sibling processes](SIBLINGS.md) | the differential inside one image: frame classes, sibling groups, alignment, ranks, learning plugins from siblings, memory-only proof |
| [Plugin synthesis](SYNTHESIS.md) | recipe v2, locators, inlined oracles, the self-test, the nine format kinds |
| [The .msl layer](MSL_LAYER.md) | `vol -f capture.msl`, the slim reader, the `msl.*` plugins |
| [Validation](VALIDATION.md) | every claim ID, what it proves and on which data, `make validate`, the mount proof |
| [Compatibility](COMPATIBILITY.md) | Volatility versions, kernels, paging modes, platforms |
| [Upstream](UPSTREAM.md) | LA57 pull requests #1939 and #1991 and how the stacker relates to them |

```{toctree}
:maxdepth: 2
:hidden:

README
USAGE
TECHNICAL_DETAILS
SYNTHESIS
SIBLINGS
MSL_LAYER
VALIDATION
COMPATIBILITY
UPSTREAM
```
