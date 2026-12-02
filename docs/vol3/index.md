---
myst:
  html_meta:
    "description lang=en": "Volatility 3 plugin suite for secrets in memory: dm-crypt/LUKS, WireGuard, keyring, fscrypt, eCryptfs, SSH, a .msl layer and plugin synthesis."
---

# Volatility 3 plugins

Use these Volatility 3 plugins to inspect memory for cryptographic key
material and examine the evidence for each candidate. The synthesis workflow
uses findings from process captures to build a standalone plugin.

| Page | Read it for |
|---|---|
| [Overview](README.md) | Plugin list, installation, and examples using the repository samples |
| [Usage](USAGE.md) | how to load the plugins, then one page per plugin: options, examples, output columns, exports |
| [Technical details](TECHNICAL_DETAILS.md) | Oracle types, structure walks, verification results, and limits |
| [Sibling processes](SIBLINGS.md) | the differential inside one image: frame classes, sibling groups, alignment, ranks, learning plugins from siblings, memory-only proof |
| [Pointer paths](POINTER_PATHS.md) | how MemDiver learns a pointer path to a key, how many dumps you need, the oracle in every plugin |
| [Plugin synthesis](SYNTHESIS.md) | recipe v2, locators, inlined oracles, the self-test, the nine format kinds |
| [The .msl layer](MSL_LAYER.md) | `vol -f capture.msl`, the slim reader, the `msl.*` plugins |
| [Validation](VALIDATION.md) | what is checked, on which data and how, `make validate`, the mount proof |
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
POINTER_PATHS
MSL_LAYER
VALIDATION
COMPATIBILITY
UPSTREAM
```
