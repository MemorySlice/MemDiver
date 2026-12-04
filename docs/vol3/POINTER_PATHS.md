---
myst:
  html_meta:
    "description lang=en": "How MemDiver learns a pointer path from a module global to a key, how many dumps you need, and the oracle inside every synthesized Volatility 3 plugin."
---

# Pointer paths

A pointer path is a chain of pointers from a fixed place in a program to a key.
It starts at a slot in the data or BSS segment of a module. Each step reads a pointer and adds a fixed offset. The last step gives the address of the key.

An example from the OpenSSH session keys on capture v2b:

```text
sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x20 -> key+0x0
```

Read this page to understand how plugin synthesis learns such a path, how many dumps it needs, and how the plugin proves each key.
For the recipe format, see [Plugin synthesis](SYNTHESIS.md). For the comparison of processes inside one image, see [Sibling processes](SIBLINGS.md).

## Why pointer paths

A byte anchor finds a key by the static bytes around it. This works when the structure that holds the key looks the same in every capture.
It fails when the neighbour bytes change between captures. On v2b, the four OpenSSH sessions form two heap-layout families, and the byte anchors did not carry across them.

A heap object moves between runs, but the pointers that lead to it keep their shape.
A module global sits at the same offset in every process of the same build. The offsets inside each object also stay the same.
Thus one path that starts at a module global can reach the key in every process, whatever the heap addresses are.

The path also gives the key its role. Each learned path carries a label, for example `enc_c2s`.
The plugin shows the learned label in the key and location views. The label describes which structure led to the key.

## The graph MemDiver searches

MemDiver keeps no stored pointer graph. It builds an index of one dump, then searches that index backward from the key.
The learner does not yet support the MSL `POINTER_GRAPH` block ([type `0x1003`](../file_formats/msl_v1_1_0.md#pointer_graph-extension-segment-0x1003)).

The search works on one dump at a time, as the figure below shows:

1. MemDiver indexes every aligned 8-byte word in writable memory whose value points into private memory. Private memory is writable, unshared anonymous or heap memory that no module maps. Stacks are not included.
2. It finds every place where the key's bytes occur in writable memory.
3. From each place it searches backward, breadth-first, depth by depth. At each target it asks which slots hold a pointer into the same object.
4. A slot in a writable module segment is a root. The path ends there. Any other slot becomes the next target.

:::{figure} ../_static/figures/vol3/pointer_path_search.svg
:alt: A figure with a title that reads "One dump: the backward search from the key to a module root". On the left, a grey band for the sshd module (.data / .bss) holds a short row of 8-byte slots. One slot, sshd+0xe1f90, is a highlighted pointer word, and a note says the root is a module slot (module plus offset, plus build-id). A second band on the right shows the heap of the same dump. It holds four objects: A, B, C (newkeys) and D (key). Each object is a row of three words with the tags start, in use and end under it. A has a pointer word at +0x0, B at +0x158 and C at +0x20. D has key bytes at +0x0. Thin curved arrows run from left to right: from the root slot to the start of A (+0x0), from A to B (+0x158), from B to C (+0x20), and from C to D (key+0x0). A note on the +0x158 edge says the pointer value lies in [object start, target] and hop offset = target − value. Under the objects, a thick black arrow runs from right to left, starting at the key. It stops at four numbered badges: depth 1 is the pointer in C, depth 2 the pointer in B, depth 3 the pointer in A, and depth 4 the module slot, where the root is found. A label says the search starts at the key with a limit of depth 5. Three dead ends use dashed vermillion arrows with a cross. A box outside every allocator block points to B and is labelled "the allocator does not know this object: stop". A freed, dotted object points to C and is labelled "freed object between root and key: stop, only the key's own object may be freed". A separate chain of five pointer words numbered 5 to 1 leads to the key, and it ends with a cross and "depth 5 reached, no module root: stop". A note box lists three bounds: no stored graph, with every aligned 8-byte word in writable memory that points into private memory indexed, at most 16 referrers per target, closest pointer first, and with no allocator, a 64-byte window before the target. A result box reads sshd+0xe1f90 → +0x0 → +0x158 → +0x20 → key+0x0 at depth 4. A legend names the module root slot, pointer word, key bytes, in-use heap object, freed object, pointer, search step and dead end.
:name: fig-pointer-path-search
:width: 100%
:align: center

The backward search in one dump follows pointers from the key to a module root. It stops at objects the allocator does not know, at freed objects, and at depth 5.
:::

### Edges and hop offsets

An edge is a slot whose value lies between the start of the target's object and the target itself.
The hop offset is the target address minus the pointer value. A pointer to the start of an object and a key at offset 0x20 give the hop `+0x20`.

The allocator gives the start of each object. MemDiver uses the parsed allocator of the dump, for example glibc ptmalloc2, scudo, the Go runtime's `mspan` records or CPython.
For a Windows minidump `.msl`, the NT heap and the segment heap bound the objects only in the heap-bounded stage. See [Pointer paths and byte anchors](#pointer-paths-and-byte-anchors).
See [Heap analysis](../heap/index.md) for the allocators.

When no allocator bounds the dump, a pointer may enter at most 64 bytes before the target.
Outside the heap-bounded stage, a Windows minidump uses a window of 0x800 bytes.

### Which objects the search follows

- An intermediate object must be in use. A pointer through a freed object is a dead end.
- Only the key's own object may be freed (free, cached or quarantined). Freed objects often still hold key residue.
- A target that the allocator does not know is a dead end.

### Bounds

| Bound | Value |
|---|---|
| Depth (dereferences from the root to the key) | 5 (`DEFAULT_MAX_DEPTH`) |
| Referrers followed per target, closest pointer first | 16 |
| Partial paths kept per depth | 50,000 |
| Complete paths per dump, after which no deeper level is searched | 20,000 |

### Roots

A root ends a path. MemDiver knows three kinds of roots.

| Root | Where the path starts | Recorded |
|---|---|---|
| Module root | a slot in a writable segment (data or BSS) of a module | module basename, offset from the module base, GNU build-id when readable |
| Value root | a type tag near the referrer slot, in the same live object, that points into read-only module data (for example a Go type descriptor) | module, tag offset, slot offset from the tag, build-id |
| Thread root | a slot in a live thread stack, named by a frame record's return address or by its offset from the stack pointer | module and return offset of the frame, or the SP offset |

The value root and the thread root are fallbacks. [Plugin synthesis](SYNTHESIS.md#multi-key-locators-and-windows-precedence) describes them in detail.

## Learning across members

One dump gives many candidate paths. Most of them reach the key only by chance. Learning across several dumps removes them.

`learn_common_paths` keeps only the paths that occur in every learning source. Two paths are equal when these values are equal:

- the module basename
- the root offset
- the list of hop offsets
- the final offset into the key's object
- the key length

The sources must also agree on the build-id. At most one distinct build-id may occur among them. A source without a readable build-id does not count against the match.
MemDiver keeps at most 8 common paths, shortest first.

The figure below shows the intersection for three learners. Path P occurs in all three and is kept. Path Q occurs in learners 1 and 2 only, so learner 3 removes it.

:::{figure} ../_static/figures/vol3/pointer_path_learning.svg
:alt: A figure in two parts, with a legend below. The top part shows three grey bands, Learner 1, Learner 2 and Learner 3. Each band lists the sshd base address and a heap object address with ellipses, and the addresses differ in each learner because of ASLR. Each band also lists the candidate paths of that learner. Path P is sshd+0xe1f90 to +0x0 to +0x158 to +0x20 to key+0x0, with the same offsets in all three learners. Learner 1 also has the chance paths Q and R, learner 2 has Q, and learner 3 has S. Their offsets are not shown. An arrow from each band leads into a box named Intersection, with the text same signature in every learner. A table in the box shows which learners found each path. P is found in all three and is marked kept. Q is found in learners 1 and 2, R in learner 1 only, and S in learner 3 only. Q, R and S are marked dropped. A note in the box says the signature is module name, root offset, hops, final offset and key length. The note adds that at most one build-id is allowed, that up to 8 paths are kept with the shortest first, and that there is one path set per label. An arrow labelled kept path for enc_c2s leads down to a dashed band, Member 4: held out, not used for learning. This band shows the kept path P and a chain of pointer words. The first pointer word is at sshd+0xe1f90, and the next three are at +0x0, +0x158 and +0x20. They are read in three numbered steps: p = *(base + root), then p = *(p + hop) for each hop, then key = p + final. The chain ends at candidate key bytes. These go to an inlined oracle, and the oracle gives a box with Proven: oracle:<kind> and the label enc_c2s. A note on the walk says every pointer must land in anonymous memory, there are at most 16 hops, and a module copy with another build-id is skipped. A second note explains the | shorthand. The path sshd+0xe1f90 to +0x0 to +0x158|+0x160 to +0x20|+0x40 is four paths. These are enc_c2s with +0x158 and +0x20, enc_s2c with +0x160 and +0x20, mac_c2s with +0x158 and +0x40, and mac_s2c with +0x160 and +0x40. The legend marks pointer word, key bytes, kept path, dropped path, learner member, held-out member and oracle.
:name: fig-pointer-path-learning
:width: 100%
:align: center

MemDiver keeps the pointer paths found in every learner, then walks the kept path on a held-out member and proves the key with the oracle.
:::

### Each label has its own paths

Each key label has its own set of paths. A multi-key plugin puts the paths of all labels into one `pointer_path` locator.
For OpenSSH on v2b, each of the four session keys has one path from `sshd`. Pages often write them as one line, with `|` between alternative hops:

```text
sshd+0xe1f90 -> +0x0 -> +0x158|+0x160 -> +0x20|+0x40 -> key
```

This shorthand stands for four separate paths, one for each label:

| Label | Path |
|---|---|
| `enc_c2s` | `sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x20 -> key+0x0` |
| `enc_s2c` | `sshd+0xe1f90 -> +0x0 -> +0x160 -> +0x20 -> key+0x0` |
| `mac_c2s` | `sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x40 -> key+0x0` |
| `mac_s2c` | `sshd+0xe1f90 -> +0x0 -> +0x160 -> +0x40 -> key+0x0` |

Each label also has other common paths, for example one from `libwrap.so.0.7.6` (see [More members, more stable plugins](#more-members-more-stable-plugins)).
The hop `+0x158` or `+0x160` selects the direction (`newkeys` of each direction). The hop `+0x20` or `+0x40` selects the encryption key (`sshenc`) or the MAC key (`sshmac`).

## What the plugin does at run time

The synthesized plugin follows each learned path in the target process:

1. Find each mapping of the module, by basename. Skip a module copy whose build-id is readable and differs from the recorded build-id.
2. Read the pointer at the module base plus the root offset: `p = *(base + root_offset)`.
3. For each hop, read the next pointer: `p = *(p + hop)`.
4. Take the key at `p + final_offset`.

Every pointer must land in anonymous memory. Otherwise that path stops for this target. A path has at most 16 hops.
For a value root, the plugin first finds the tag in anonymous memory, at most 4,096 occurrences per module base, and starts from each.

The walk needs the target's mappings: a `.msl` slice, or a process layer from `--pid` or `--comm` on a full image.
The plugin records the target scope, label, and address for each key it reaches. The inlined oracle judges candidates within their target scope and role. See [The oracle inside every synthesized plugin](#the-oracle-inside-every-synthesized-plugin).

## The held-out proof

A path that all learners share can still be a coincidence of those learners. The held-out proof tests the plugin on a member it has never seen.

`memdiver.discover` holds out one member, learns on the others, and proves the held-out member with the new plugin. Synthesis does the same with `prove_pids` on process views.
The verdict carries `held_out`. It is true only when the proven process is not one of the learned ones.

On v2b, an OpenSSH plugin learned on three sessions proved all four labels on the fourth session. The same file proved the keys of all four v2c sessions, with other ASLR and five-level paging.
See [Learning plugins from siblings](SIBLINGS.md#learning-plugins-from-siblings) for the measured runs.

## Pointer paths and byte anchors

Synthesis can find a key by a byte anchor or by a pointer path. The figure below shows how it selects one.

:::{figure} ../_static/figures/vol3/locator_choice.svg
:alt: The figure has two stacked panels and a legend. The top panel, "One key: --locator auto (the default)", is a decision flow. It starts with learn a byte anchor (anchor_regex). An arrow labelled ok leads to the output plugin: anchor_regex + entropy. An arrow labelled recipe error leads to a diamond that asks whether there are at least 2 sources, each with a VMA listing. The answer no leads to a dashed stop box, stop with the anchor error. The answer yes leads to learn a common pointer path. An ok arrow from there leads to the output plugin: pointer_path + entropy, tagged with the info diagnostic pointer_path_chosen. A recipe error arrow from the pointer path step leads to a dashed stop box, stop with a combined error: anchor error + pointer_path fallback error. Two notes sit at the right. One lists which dumps each locator reads: anchor_regex reads any dump, pointer_path reads process views with a VMA listing (.mdview, .msl), and a raw dump gets the anchor only. The other lists the other values of --locator: anchor_regex means anchor only, and pointer_path means pointer path first, then the anchor if no common path exists, with the warning pointer_path_fallback. The bottom panel, "Several keys: discover and labelled routes", starts with two entries, labelled keys with --keys-file and discover with --synthesize-dir. A note says that --locator anchor_regex is refused here, and that pointer_path and auto run the same chain. Both entries lead into a dashed frame, "for each label: first stage with a common path wins". Inside it, five stages run left to right. They are the Windows heap-bounded path (only for Windows minidumps with a parsed heap, with module, value and thread roots), the module path (always tried, with a 0x800-byte window on Windows), the value path (always tried), the thread path (runs if a source has thread registers, and needs them in every source), and the byte anchor (last). A dashed arrow from the byte anchor leads to a stop box, anchor fails: label left out, with the tag no label left: stop. An arrow from the frame leads to the output one plugin with several locators. That plugin has pointer_path for every label with a path, one anchor_regex for each pattern, and an entropy fallback. A symbolic example note says label A uses a module path, label B a value path and label C a byte anchor. Below a line labelled "run the plugin with vol", candidates de-duplicated by key bytes lead to the inlined oracle, which judges each candidate and leads to Proven. A note says a prefilter or the oracle budget can skip a candidate, and that only the oracle decides. The legend names the five shapes: step, decision, plugin output, error or stop, and oracle.
:name: fig-locator-choice
:width: 100%
:align: center

How synthesis picks a locator, for one key with `--locator auto` and for several keys with a stage chain for each label.
:::

### One key

The `--locator` option of `memdiver vol3 synthesize` selects the builder. The default is `auto` on the command line, in the library, over REST, over MCP and in `memdiver.discover`.

| `--locator` | Behaviour |
|---|---|
| `auto` | Try the byte anchor first. If the anchor is refused, try the pointer path, but only with 2 or more sources that all have a VMA listing. If the pointer path also fails, the error names both reasons. Diagnostic `synth.vol3_plugin.pointer_path_chosen` |
| `pointer_path` | Try the pointer path first. If no path is common to all sources, use the anchor. Diagnostic `synth.vol3_plugin.pointer_path_fallback` |
| `anchor_regex` | Use the anchor only |

A single-key plugin carries two locators: `anchor_regex` or `pointer_path`, then the `entropy` fallback.
The one-key pointer path tries the Windows heap-bounded stages when they apply, then a module-rooted path, then a thread-rooted path. Outside the Windows heap-bounded stages, it does not try a value-rooted path.

### Several keys

With several labelled keys, synthesis learns each label on its own. Give the keys with `--keys-file`, or let `memdiver.discover` pass the keys it proved.
It tries these stages in order and keeps the first that gives a common path:

1. The Windows heap-bounded stages (module root, value root, thread root over the parsed heap blocks). They run only when every source is a Windows minidump `.msl` whose heap parses.
2. A module-rooted path. On Windows minidumps this is the 0x800-byte window path.
3. A value-rooted path.
4. A thread-rooted path. It runs only when a source carries thread registers. Every source must carry them, else the stage reports `thread.no_thread_context`. With Windows heap-bounded sources it runs after the window paths.
5. A byte anchor for that label.

A label with no locator is left out, and synthesis still emits the other labels. Synthesis fails only when no label is left.
With several keys, `--locator anchor_regex` is refused, and `auto` and `pointer_path` behave the same. A `memdiver.discover` run with one key, outside a Windows heap-bounded pairing, uses the one-key route.
One plugin can then carry all three locator kinds. These are one `pointer_path` locator for all pathed labels, an `anchor_regex` locator per distinct anchor, and the `entropy` fallback.
The plugin groups recovered values by scope, label, and key bytes. Separate locations retain their provenance and verification results. A cheap prefilter (entropy, key length) or the oracle budget can stop a candidate before the oracle. Only the oracle sets `oracle:<kind>`.

### Inputs

| Locator | Works on |
|---|---|
| Byte anchor | any dump, also a raw dump |
| Pointer path | process memory with a VMA listing: `.mdview` process views, native, maps-imported or image-extracted `.msl`, or a minidump `.msl` with a module list |

A raw dump has no VMA listing, so it cannot use a pointer path.

### Where the keys come from

The pointer path is the last step of a longer chain:

1. The differential compares the right bytes. Alignment and pointer propagation pair the bytes of each member (see [Alignment](SIBLINGS.md#alignment)).
2. `memdiver.discover` proves the keys of each member with an oracle.
3. Synthesis finds the key bytes again in each learning source and learns the locator.

Pointer propagation follows pointers forward from aligned slots. The learner searches backward from the key. Both use the same pointer and allocator model.

## How many dumps you need

| Use case | Minimum | Why, or what happens below it |
|---|---|---|
| Differential | 2 dumps | It compares bytes across dumps. One dump has nothing to compare |
| Variance filter of search-reduce | 3 dumps | With 2 dumps the variance is unreliable, so the reduction falls back to entropy only |
| `auto` pointer-path fallback | 2 sources | With one source, `auto` keeps the anchor error and does not try a pointer path |
| `memdiver.discover` with synthesis | 3 members with a proven key | 3 members: 2 learners with a proven key, plus 1 held-out member. With fewer than 2 learners, discover refuses with `discover.too_few_learners` |
| Explicit `--locator pointer_path` | 1 source | Accepted, but nothing removes the chance paths. Every path of that source survives, and the 8 shortest are kept. Not recommended |
| Byte anchor | 1 dump | One window makes every neighbour byte static. A high-entropy static run next to the key is refused, unless 2 captures with different keys agree on it. In practice, use 2 or more captures with different keys |
| Signature from a pipeline hunt, at 2 dumps | 3 or more dumps | At 2 dumps, some key bytes almost always fall below the variance threshold, so the preview reports `key_overlap` |

## More members, more stable plugins

The oracle alone decides whether a key is live. This does not depend on the number of learners.
The memory-only `derived-state` oracle proves any live AES key of the process, and an OpenSSH session holds more live AES keys than its session keys. The proof does not give the role.
The role (encryption or MAC, and the direction) comes from the label of the path.

### The mechanism

An extra learner removes paths that match only by chance, in a program whose sessions differ. This gives three effects:

- fewer coincidental candidates
- fewer keys with a wrong role label
- less oracle time

The held-out member then tests the plugin on data that the learners did not see.
This is the reason to use more members. It is a mechanism, not a measured result.

### What the OpenSSH captures show

The learners were the v2b OpenSSH sessions 11794, 11892 and 11848. The held-out session was 11948. The walk targets also included the four v2c sessions (five-level paging).

| Result | v2b and v2c OpenSSH |
|---|---|
| Paths per session | 4 per encryption label (2 key occurrences), 2 per MAC label (1 key occurrence) |
| Signatures | the same in all 4 v2b sessions and in all 4 v2c sessions |
| Common paths for 1, 2 or 3 learners (all 7 subsets) | the same set: 4 per encryption label, 2 per MAC label. The cap of 8 removes nothing |
| Walks on the held-out session, the other learners and v2c | every walk reaches the right key: 0 wrong role, 0 other key, 0 failed walks |
| `derived-state` oracle on each reached key | `oracle:derived-state` for every key |
| Cost | opening a view 0.5 to 4 s, indexing 0.01 s, one path search 0.4 to 3 ms |

On this data one learner already gives the final set, because the sessions share the same layout. Thus this data does not show the filtering effect.
It does show that the learned paths carry over to an unseen session and to another image with another paging mode.

The first `enc_c2s` path in rank order starts in `libwrap.so.0.7.6`, not in `sshd`:

```text
libwrap.so.0.7.6+0xb480 -> +0x0 -> +0x158 -> +0x20 -> key+0x0
sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x20 -> key+0x0
```

Both slots hold the same `struct ssh` pointer. The two paths have the same depth, so the module name decides the order. The other two `enc_c2s` paths have depth 5 and start at the same two roots.
No path had a build-id, because the ELF header page was not in the capture. Thus the build-id check did not run on this data.

On the dropbear v2b sessions (learners 11642, 11653 and 11664, held-out 11675), the encryption keys do not occur in writable memory, so no path exists.
Each MAC label has one depth-1 path, `dropbear+0x28a00 -> key+0x11e0` and `dropbear+0x28a00 -> key+0x23e8`. Every walk reaches the right key for every number of learners.
The oracle reports `unverified` (`no derived state resident`), because dropbear keeps no HMAC midstates.

### Reproduce the OpenSSH result

Set `MEMDIVER_SECRETS_CORPUS` to the directory that holds the v2b `.lime`, `.isf.json`, `.meta.json` and `.secrets.json` files.
The script writes one `<pid>.mdview` file per learner to the current directory.

```python
import itertools, json, os
from pathlib import Path
from memdiver.core.dump_source import open_dump
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.engine.pointer_alignment import member_from_source
from memdiver.engine.pointer_paths import learn_common_paths, paths_to_key

corpus = Path(os.environ["MEMDIVER_SECRETS_CORPUS"])
stem = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
meta = json.loads((corpus / f"{stem}.meta.json").read_text())
rows = {r["pid"]: r for r in json.loads((corpus / f"{stem}.secrets.json").read_text())["siblings"]}
isf = ProfileRef(str(corpus / f"{stem}.isf.json"), sha256=meta["isf_sha256"])
learners, found = (11794, 11892, 11848), {}
for pid in learners:
    view = ViewDescriptor(str(corpus / f"{stem}.lime"), meta["dump_sha256"], ViewKind.PROCESS,
                          pid=pid, profile=isf).write(Path(f"{pid}.mdview"))
    key = bytes.fromhex(rows[pid]["ssh"]["session_keys"]["c2s"]["enc_key_hex"])
    with open_dump(view) as source:
        found[pid] = paths_to_key(member_from_source(source), key)
for n in (1, 2, 3):
    for subset in itertools.combinations(learners, n):
        common = learn_common_paths([found[p] for p in subset], max_kept=10**6).paths
        kept = learn_common_paths([found[p] for p in subset]).paths
        print(n, subset, len(common), len(kept), common[0].describe() if common else None)
```

For each of the 7 subsets it prints `4 4` and the `libwrap.so.0.7.6+0xb480` path first.

## The oracle inside every synthesized plugin

A synthesized plugin carries the source of its oracle, inlined between two marker lines with a SHA-256 hash.
At load time the plugin hashes each block again and runs it only when the hash matches. See [Inlined, hash-checked oracles](SYNTHESIS.md#inlined-hash-checked-oracles).

The evidence sample is embedded in the plugin when it is 8 KiB or smaller, with its SHA-256. A memory-only oracle needs no sample.
The oracle is always on. The plugin has no option that turns it off.

The `Proven` column has these values:

| Value | Meaning |
|---|---|
| `oracle:<kind>` | the inlined oracle proved the key |
| `rejected` | the oracle, or a cheap prefilter, says it is not the key |
| `unverified` | not decided: no sample, no evidence either way, or the budget ran out |
| `error:<slug>` | the oracle could not decide, for example a bad sample |

By default the plugin prints only proven rows. When nothing is proven, it prints a short preview of up to 8 unproven rows.
`--show-unverified` prints every candidate, up to the row cap.

Related options of the plugin (see [Options of a synthesized plugin](plugins/synthesized.md#options-of-a-synthesized-plugin)):

| Option | Effect |
|---|---|
| `--oracle-sample PATH` | replaces the embedded sample with a packed sample, a raw file or a directory |
| `--oracle-param KEY=VALUE [KEY=VALUE ...]` | Put all overrides after one `--oracle-param` when you run the plugin with `vol`. |
| `--oracle-budget SECONDS` | bounds the oracle time per scan target. The default is 120 s, and 0 means no limit |

There is one exception. The pipeline's anchor plugin has no oracle inside, so every row is `unverified`.
`emit-plugin` writes this plugin. The pipeline's emit stage also writes it with the `auto` template, when the proven plugin is refused.
A pcap oracle and a script oracle that you supply cannot be inlined. With the default `auto` template, a run with such an oracle gets the anchor plugin.

## Limits

- **Build-id change.** A path records the build-id of its module. The plugin skips a module copy whose readable build-id differs. A new build of the program needs a new plugin.
- **No module root.** Some programs keep their keys only in heap objects that goroutine stacks reach, for example gocryptfs in Go. No module-rooted path reaches the gocryptfs keys. Value-rooted paths reach the content key and the EME key. The master key sits in a freed Go slot with no live referrer, so a labelled byte anchor finds it. See [Go runtime allocator](../heap/go_allocator.md).
- **Raw dumps.** A raw dump has no VMA listing, so the learner cannot use it. Use a process view or an `.msl` with mappings.
- **Depth limit.** The search stops after 5 dereferences. A key that is deeper has no pointer path.
- **Window paths.** Without an allocator, the 64-byte or 0x800-byte window can admit chance paths. More learners and the held-out proof reject them.

## Further reading

- Fellicious, Sentanoe, Mitrović, Reiser and Granitzer, "PointerKex: A Pointer-Based SSH Key Extraction Method", LOD 2024 proceedings (Springer, 2025), [doi:10.1007/978-3-031-82481-4_19](https://doi.org/10.1007/978-3-031-82481-4_19). It engineers features from the structures that heap pointers point to, and reports perfect precision and recall on OpenSSH.
- SmartKex, [arXiv:2209.05243](https://arxiv.org/abs/2209.05243). It finds SSH keys in heap dumps with machine learning.
- SSHkex, Sentanoe and Reiser, Forensic Science International: Digital Investigation 40 (2022), [doi:10.1016/j.fsidi.2022.301337](https://doi.org/10.1016/j.fsidi.2022.301337). It extracts keys by virtual machine introspection.
- Rascoussier, master's thesis "Predicting SSH keys in Open SSH Memory dumps", [arXiv:2404.16838](https://arxiv.org/abs/2404.16838).
- Fellicious, Reiser and Granitzer, "Bridging the Semantic Gap in Virtual Machine Introspection and Forensic Memory Analysis" (2025), [arXiv:2503.05482](https://arxiv.org/abs/2503.05482).

MemDiver differs from these methods in three ways. It needs no training data and no classifier.
It works for any program whose keys a module, a type tag or a thread stack reaches, not only for OpenSSH. A key is marked proven only when an oracle proves it.
