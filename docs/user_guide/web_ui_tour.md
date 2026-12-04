# Web UI tour

Use this tour to open a capture, inspect its bytes, and follow an analysis through to its results.

## Session landing

Open `http://127.0.0.1:8080`. Use **Load** or **Delete** on a saved session, or select **New Session** to open the wizard. If you discarded unsaved work, look for **Recovered work** at the top of the list. Deleting this entry removes the recovered copy.

```{figure} /_static/screenshots/01_landing.png
:alt: MemDiver landing page with controls to start a new session or continue a saved one
:align: center

Start from an example, open a capture, or resume a saved session.
```

## Starting a new session

**New Session** in the workspace toolbar (or `Ctrl+N`) resets the workspace. If the workspace has changes that were not saved yet, a **Start a new session?** dialog opens. It lists what is at stake (dumps loaded, analysis results, bookmarks) and offers:

- **Save and start new** — saves under the name in **Save as** (default: `<input folder>-YYYY-MM-DD-HHmm`) and then resets. Saving under an existing name replaces that session, so when the name matches a saved session the dialog warns *"A session named “…” already exists and will be overwritten."* The dialog fetches the saved-session list each time it opens. If that fetch fails, the dialog does not show the warning. The warning does not block saving.
- **Discard and start new** — keeps the discarded workspace as the **Recovered work** session on the landing page, then resets.
- **Cancel**.

A clean workspace resets without asking. Closing or reloading the browser tab with unsaved changes triggers the browser's own "leave this page?" confirmation.

## Wizard — select data

Type a path or click **Browse** to open the file-browser modal.

The browser opens in the folder you last picked from (falling back to your home directory). Click **☆ Favourite** in the path bar to save the current folder. The button then reads **Favourited**, and clicking it again removes it. Saved folders appear in the collapsible **Favourites** section — click one to jump there, or hover and press **✕** to remove it. Favourites and the last-browsed folder are stored per user on the server in `~/.memdiver/config.json` (or `$XDG_DATA_HOME/memdiver/config.json`), next to the upload and oracle directories. They therefore survive browser resets.

```{figure} /_static/screenshots/02_wizard_select_data.png
:alt: Wizard step one, showing path input and a file-browser modal
:align: center

Accepted input types: a single `.dump` or `.msl` file, a run directory (auto-detected), or a full dataset root.
```

### Memory image wizard and profile

Choose **Memory image** under **Treat as** to open a full capture such as LiME, ELF core, or raw RAM. Continue to **Kernel profile**.

1. If you have a matching Volatility intermediate symbol file (ISF), enter its path and select **Apply**. For Linux, **Find or build profile** can also look up a cached profile or build one with pakunoda.
2. Check the profile shown in **View**. Choose **Kernel view** to browse the Linux kernel with its symbols, or **Physical view** to read physical memory. Choose **Open image for Volatility 3** when using a Windows profile.
3. Open the selected view. MemDiver keeps the capture and profile together for subsequent process listings and plugin runs.

```{figure} /_static/screenshots/14_image_profile.png
:alt: The memory-image wizard View step with an applied Linux profile and the Open kernel view action
:align: center

The View step shows the applied profile before you open a kernel view.
```

### Profile in the image workspace

In the image workspace, select **Extract profile**. MemDiver builds the profile and applies it. It opens a profiled kernel view and makes that view the active one. The earlier view with no profile stays in the list of views.

The **ISF file** field and **Use** override the profile. The line **Profile in use** names the profile of the active view and where it came from.

When MemDiver can read the Linux kernel banner from the profiled view, it selects the banner bytes in **Memory (VAS)**. Click the banner in **Image** to return to the same bytes. **Scan banners** remains available when you need to search the capture.

```{figure} /_static/screenshots/15_image_kernel_banner.png
:alt: Linux kernel view with the identified version banner and banner bytes selected in the middle hex pane
:align: center

The Image panel identifies the Linux banner, and the hex view selects its captured bytes.
```

### Process inside the image

Open **Processes** to load the process inventory. The loading dialog offers **Continue in background**. To list processes only when requested, turn off **Automatically list memory image processes** in Settings and use **List processes**.

Click a process row to select its PID and locate the process record in hex. Right-click the row or use **Run Vol3 plugin** to open the picker for that PID. On Linux, **Open process view** opens a sub-view of the process's own address space. Use the breadcrumb to return to the kernel or physical view.

```{figure} /_static/screenshots/16_image_processes.png
:alt: Linux process inventory with a selected process and the corresponding kernel bytes in the hex view
:align: center

Select a process to locate its kernel record or open a view of its address space.
```

The list **Open process views** holds each process view that is open. Select **Switch** to change to one. Select **Close** to close one. The side rail keeps the image, **Processes**, vol3 and ISF entries.

The panel **Process in image** shows where the byte under the cursor is stored:

| Field | Meaning |
|---|---|
| Virtual address | The address in the process. |
| Physical address | The address in RAM. |
| Image offset | The position in the image file. |
| Page size | The size of the mapped page. |
| Page | Present and in the image, present but not in the image, or not present. A reason explains the last two. |

Select **Open physical view here** to open the physical view at this address. Select **Show in RAM Map** to see the page in the map. If you have no map yet, the button reads **Build RAM map**. When a profiled kernel view exists, the physical view keeps the **Processes** and vol3 tabs.

### Run a plugin for the selected PID

In the picker, choose a plugin that takes a PID. Check the populated argument, then run it. The bottom **Vol3 Results** pane shows the new run and keeps earlier runs available. Click a result row with a captured address to select its bytes. Drag a column divider or focus it and use the arrow keys to resize.

```{figure} /_static/screenshots/17_image_vol3_results.png
:alt: Linux Volatility plugin form scoped to a PID with the matching process row in the bottom results pane
:align: center

A PID-scoped `linux.pslist` run and its result. Selecting the result returns to the same process record.
```

See [](vol3.md#run-any-plugin-from-the-vol3-tab) for plugin options and runner behavior.

### Windows and other non-Linux images

MemDiver reads only Linux kernels itself. For a Windows or other non-Linux full image, the **View** step offers **Open image for Volatility 3**. It opens an image view.

The image view starts with an overview and runs plugins as `vol` subprocesses. On Windows, select a process or a plugin row with a mappable address to open the physical evidence in hex. The breadcrumb shows the physical view while Volatility retains the original profiled image as its target.

| Tab | What it does on an image view |
|---|---|
| **Processes** | Lists processes with the operating system's plugin, such as `windows.pslist`. Select a process record or use **Run plugin on this PID** to open the picker. |
| **Find siblings** | Groups processes by name within **Processes**. |
| **Vol3** | Runs any plugin of the OS family. See [](vol3.md#run-any-plugin-from-the-vol3-tab). |

On a Windows image, **Find and prove keys**, **Synthesize a plugin** and the held-out proof work as on a Linux image. The CLI equivalent of the wizard step is `memdiver image open --view image`.

```{figure} /_static/screenshots/18_image_windows_results.png
:alt: Windows Volatility result with the selected PID and its physical evidence open in the center hex view
:align: center

The Windows plugin runs against the profiled image, and its selected row opens the mapped physical bytes.
```

### Find and prove keys in sibling processes

**Find siblings** lists the groups of processes that have the same name. For each group, **Find and prove keys** runs the differential and checks every key-sized window with a memory-only oracle. It uses no ground truth.

The button compares only the session processes. These are the child and the standalone instances. The listener and the intermediate processes, such as OpenSSH monitors, are not compared. On a Windows image, all members are compared. The button is disabled, with a hint, when the group has fewer than two session processes.

The panel **Oracle and plugin options** sets these values:

| Field | Meaning |
|---|---|
| **Residue proof** | Use the residue proof for the keys. |
| **Oracle** and **Protocol** | The oracle kind and, for packet residue, the protocol. The default is automatic. |
| **Key length** | The key length in bytes. |
| **Top regions** | The number of regions to check. |
| **Synthesize a plugin** and **Plugin name** | Build a plugin from the proven keys. |
| **Held-out dump** | The dump that the plugin does not learn from. The default is the last dump. |

With synthesis, the plugin learns from all members but one. It must prove the keys of the held-out member. [Pointer paths](../vol3/POINTER_PATHS.md#learning-across-members) explains how it learns. The result shows the learned labels and whether the keys were proven on the held-out PID.

The dialog **Export as Volatility 3 plugin** accepts one key for each label. To give each dump its own key, enter one key for each dump, separated by commas, in the order of the dumps. The field **Prove on held-out captures (not learned from), one path per line** proves the plugin on other captures.

### Check a process-dump cohort

Before comparing a folder of process captures, review the preflight result.
The check compares the recorded OS and architecture and looks for captured
pages at matching region coordinates. It reports executable identity
separately. **Unverified** means the captured metadata could not confirm
a common executable hash. A successful alignment check does not establish
that every page or object has a counterpart in all captures.

## Wizard — analysis algorithms

```{figure} /_static/screenshots/03_wizard_analysis.png
:alt: Analysis step with Auto-Analyze and Inspect Only choices and the available algorithms
:align: center

Algorithms unavailable for the selected mode (verification vs exploration) are dimmed. Defaults match the recommended set from [](../algorithms/index.md).
```

## Workspace — default layout

```{figure} /_static/screenshots/04_workspace_default.png
:alt: MemDiver workspace in the light theme, showing the sidebar, hex viewer, details and analysis panels
:align: center

The sidebar opens workspace tools, the center pane shows the bytes, and the bottom pane shows analysis controls and results. Available tabs depend on the input and the selected mode.
```

## Hex viewer with structure overlay

```{figure} /_static/screenshots/05_hex_with_overlay.png
:alt: Hex viewer with a TLS-13 structure overlay highlighting bytes by classification
:align: center

Structural fields are colored by class (`static`, `dynamic`, `key_material`); overlays drive the investigation panel on the right.
```

The toolbar's search box finds a byte sequence typed as hex, text, UTF-16LE text, base64, or a 32/64-bit integer, and previews the resolved bytes before searching. See [Byte search](../visualizations/hex.md#byte-search) for the accepted formats. With two or more dumps selected, the **Main view layout** switcher offers **Single**, **Side by side**, and **Overlay**.

## Entropy profile

```{figure} /_static/screenshots/06_entropy_tab.png
:alt: Entropy profile chart with Shannon entropy plotted against byte offset and high-entropy regions shaded
:align: center

Sliding-window Shannon entropy: a min–max band per pixel column over every window position, with the maximum drawn as a line so a single key-sized spike stays visible. Shaded regions reach the threshold (default 4.5 bits/byte at the 32-byte window; a 32-byte window can reach at most log2(32) = 5.0, marked as a dashed line). Large dumps show a sampled preview first and refine to full resolution.
```

## Consensus view

```{figure} /_static/screenshots/07_consensus_tab.png
:alt: Live Consensus tab with several loaded dumps and a variance trend
:align: center

Live Consensus shows how variance changes as you add dumps. Use aligned consensus when addresses move between captures.
```

You can paint the same consensus vector onto the hex bytes. Switch the main view to **Overlay**. Then use the **Regions** tab to list runs by class, filter them to an exact key size (`16 B`, `24 B`, `32 B`, `48 B`) and sort **Longest first**. See [Hex overlay](../visualizations/consensus.md#hex-overlay).

## Pipeline — wizard

The **Key hunt runs** bottom tab opens the pipeline. The **New key hunt** form has four sections: **Recipe**, **Dumps**, **Oracle** and **Thresholds**. The **Run preview** panel next to the form shows the dumps, the oracle and the key sizes. After you start the run, the **Run** and **Results** steps follow.

- **Recipe**: select **Start blank** to use the store defaults. Select **Replicate gocryptfs IMF result** to use a preset that also turns on the N-sweep.
- **Dumps**: paste paths and select **Add paths**, or select **Browse folder…**. A pasted folder is scanned for the dumps in it. You must add at least one dump. Variance filtering needs three or more dumps to be useful. Dump 1 has the **reference** badge. Brute force verifies only the bytes of dump 1 against the oracle.
- **Oracle**: add and arm an oracle, or verify against a pcap. See [Oracle section](#oracle-section).
- **Thresholds**: set the **Reduction method** and the search-reduce and brute-force parameters. Two options are available: **Emit a Volatility 3 plugin from the best hit** and **Run the N-sweep harness and build the interactive report**. Select **Run pipeline** to start the job.

### Key material for encrypted dumps

The **Dumps** section has the **Encrypted .msl dumps** panel with the **Key material** fields. Use it only when the selected `.msl` dumps are encrypted.

| Field | Content |
|---|---|
| **Key file (32-byte raw content key)** | A file with the raw content key |
| **Recipient private key file (X25519 / ML-KEM / hybrid)** | The private key of the recipient |
| **Passphrase** | The passphrase of the container |

One input is enough. The container header selects the input that applies. The values stay in the browser tab only. The browser does not save them, and the run results do not show them. The **Automatic** reduction method also needs this key material to read an encrypted dump.

### Oracle section

The **Oracle** section has two tabs: **Upload** and **Examples**. To add a built-in format oracle, do these steps:

1. Select the **Upload** tab.
2. In **Add a built-in format oracle**, select the **Format**.
3. In **Sample path (e.g. a vault or cipher directory)**, type the path of the sample.
4. Select **Add format oracle**. The server adds the oracle unarmed. No code is uploaded.
5. Select **Arm oracle** to confirm the sha256 and mark the oracle as safe to run.

The run accepts only an armed oracle. On the **Upload** tab, you can also upload a `.py` oracle and arm it with the same **Arm oracle** button. On the **Examples** tab, select **Use this example**. An example that needs a configuration asks for it and then shows **Load + arm**. To verify against a pcap, open **Or skip the BYO oracle — verify against a pcap instead**.

**Oracle samples for the other dumps (optional)** shows when the oracle is a built-in format oracle and you added two or more dumps. Each run of a program holds its own key. The sample of the armed oracle covers dump 1. Type one **Sample for <dump>** for each other dump, for example the encrypted file of its own vault. The emit stage then proves the key of each dump with the format oracle. A blank field tells the emit stage to prove that key from memory.

The web UI sends the samples as `oracle_samples`, one path or `null` for each dump. The CLI equivalent is a repeated `pipeline run --oracle-sample`. A different oracle clears all samples. When you remove a dump, its sample goes away and the other samples stay with their dumps.

A smoke test (below) checks the oracle before you continue.

### Reduction method

The **Reduction method** picker on the **Thresholds** step has five options:

| Option | Use |
|---|---|
| **Automatic (recommended)** | The server examines the dumps and selects the method |
| **Positional consensus** | Compares the same byte position across dumps. Use it when the layout does not change between runs. |
| **Android Scudo (cold boots)** | Pairs Scudo heap chunks by signature and content |
| **Windows heap (processes)** | Pairs Windows heap blocks by signature and content |
| **Go heap (processes)** | Pairs Go heap slots by span, anchor label and block signature |

Below the picker, a notice names the method that **Automatic** selects for the dumps, and the reason. The notice reads **Automatic will use: …**, or **For these dumps the automatic method would use: …** when you select a different method. The notice never changes your selection. A plugin, the N-sweep, a region filter or a changed search-reduce setting makes **Automatic** select **Positional consensus**.

## Pipeline — oracle smoke test

```{figure} /_static/screenshots/08_pipeline_oracle.png
:alt: Oracle section in the New key hunt form, showing options for adding a verification oracle
:align: center

Upload a bring-your-own decryption oracle (Python module matching the [oracle interface](../oracle/interface.md)), arm it, and smoke-test it before committing to a full sweep.

The smoke test (**Test on 16 samples**) is a *discrimination* test, not a pass count. The server feeds the oracle one candidate it must accept — the master key the run's `meta.json` records — and fifteen it must reject, read at random offsets from the dump itself. The verdict is shown as a sentence. The API returns its id (`discriminates`, `accepts_noise`, `never_accepts`, `no_positive_control`, `inconclusive`). A green **discriminates** verdict means both halves held, and only then does **Continue to Thresholds →** appear. **accepts_noise** means the oracle accepted arbitrary memory and would flood a real sweep with false positives. **never_accepts** means it rejected its own known-good key, so the oracle or its config is wrong. When the dump has no `meta.json` there is no ground truth to test against, and the verdict says **no_positive_control** ("Half-tested") rather than pretending to a result. **inconclusive** means the run did not produce enough clean signal to judge the oracle. Check the listed errors.

The positive control uses the dataset's recorded answer key, so it proves the oracle works. It is not itself a finding.
```

## Pipeline — run dashboard

```{figure} /_static/screenshots/09_pipeline_run.png
:alt: Key hunt Run step with verification progress, stage timings, and the reduction funnel
:align: center

Stages: `consensus` → `search_reduce` → `brute_force`, then the optional `escalate`, `nsweep`, and `emit_plugin`. Candidates are reduced in `rank` order. Escalation is on by default. It runs when brute force verifies no key, or fewer distinct keys than the expected minimum. Every additional key it verifies is merged into `escalate/hits.json`, the run's final hit set. The **Reduction funnel** shows candidates surviving each step it reports (Raw → Variance → Aligned → Entropy → Candidates → Verified). The heap gate and the class gate also run between Variance and Aligned (see the [pipeline figure](../architecture/engine.md#pipelines)), but the chart has no bar for them, and the Variance count is taken before the heap gate. The live log streams oracle hits, and **Verified hits** rows offer **Open in hex**.
```

### Android Scudo heaps across cold boots

After an Android cold boot Scudo has placed every heap chunk somewhere else, so the positional consensus compares unrelated bytes. Pick the **Android Scudo (cold boots)** recipe, or set **Reduction method** on the Thresholds step, to run the same chunk-consensus reduction as the [CLI](../heap/scudo_allocator.md#cli-collect-session). It needs `.msl` dumps from at least two runs, and dump 1 is the reference, so the oracle or capture must belong to that run.

- **Allocator**: *Detect on dump 1* refuses a dump whose heap is not recognised as Scudo. *Force Scudo* skips that check.
- **Key sizes**: the window sizes brute-force tries, for example `48` for a SHA-384 TLS 1.3 traffic secret. The reduction also cuts the kept blocks down to the windows of these sizes that can hold a new key. This window refinement keeps only windows whose 8-byte words no other run holds and whose entropy is high enough. It is always on in the web UI. It adds a small probability of missing a key: about 1.4e-4 for a 32-byte key and 9e-6 for a 48-byte key. The CLI can turn it off with `search-reduce --no-window-refine`.
- **Scudo chunk verdicts** replaces the funnel: every chunk of the reference gets one verdict and counts as kept, dropped or *not judged*. A chunk whose signature is absent from another run was never compared, so it is not judged rather than ruled out. Warnings about the scan appear below the table.

- **Volatility 3 plugin**: *Emit a Volatility 3 plugin from the best hit* writes the [Scudo block plugin](../heap/scudo_allocator.md#volatility-3-plugin). The run then tests the plugin on every dump with the oracle of that dump.
- **Capture of each dump**: this list shows only on a run with a capture. *Choose capture…* opens the file dialog, and you can also drop a file on the row. The file uploads like the capture on the Oracle step. Dump 1 uses the capture from the Oracle step until you choose another one. With no capture chosen, each other dump uses the capture with the same name next to it. After you choose one capture, a dump without a capture is not tested.

The N-sweep, escalation and Refine need the positional consensus, because this method compares whole chunks across runs instead of byte positions. See also [Scudo allocator](../heap/scudo_allocator.md).

### Windows heap across processes

Separate Windows processes place their heap blocks at different addresses, so the positional consensus does not line up across them. **Automatic (recommended)** selects **Windows heap** when every dump is a Windows `.msl` with a parsed heap. You can also select **Windows heap (processes)** yourself.

The method pairs segment-heap and NT-heap blocks by signature and content. It needs `.msl` dumps from at least two processes, and dump 1 is the reference. **Windows heap block verdicts** replaces the funnel. Heap areas that the parser cannot decode show as not judged, with a reason.

As with Scudo, the method stops at brute-force: no plugin generation, N-sweep, escalation or Refine. A positional run on such dumps can drop their heaps. The run verdict summary then shows this warning:

*Heap and private memory from separate processes is not at the same addresses, so it can't be compared: …% of captured bytes were dropped. Keys stored on the heap will not be found by the differential search.* (`alignment.private_memory_not_comparable`)

A remedy follows that fits how the method was chosen:

- **Positional** chosen by hand: the remedy points to **Automatic** or **Windows heap**.
- **Automatic** held to positional by an option such as an N-sweep: the remedy names the options to clear.
- **Automatic** with no heap method for the dumps: the remedy gives the reason and points to a known-key (anchor/keylog) route.

See [Windows heap consensus](../heap/windows_nt_heap.md#windows-heap-consensus-windows_heap-method). See also [Windows NT heap](../heap/windows_nt_heap.md).

### Go heap slots across processes

Separately started Go processes do not place heap objects at the same addresses either. **Go heap (processes)** under **Reduction method** pairs Go heap slots, live and freed, by span, then by anchor label and block signature. `auto` selects it when dump 1 has a validated Go heap with readable Go runtime metadata. Every other dump must be a native `.msl` of the same OS with a Go arena mapping. It needs `.msl` dumps from at least two processes, and dump 1 is the reference. Like the other heap methods, it stops at brute-force: no plugin generation, N-sweep, region filter, search-reduce settings or escalation.

See [Go heap consensus](../heap/go_allocator.md#go-heap-consensus-go_heap-method) and [Go runtime allocator](../heap/go_allocator.md).

**Automatic** also selects **Android Scudo** when two conditions are true. Every dump is a readable `.msl` of one OS that names a writable `[anon:scudo:primary*]` mapping. The heap of dump 1 is detected as Scudo. See [Choose a heap method](../heap/index.md#choose-a-heap-method). Select **Android Scudo (cold boots)** (or use its recipe) to force it. Select **Positional consensus** to keep such dumps on the positional method.

## Pipeline — results

```{figure} /_static/screenshots/10_pipeline_results.png
:alt: Key hunt results in the Localize phase with a survivor curve from the N-sweep
:align: center

The survivor curve shows how candidate counts change as the N-sweep includes more captures.
```

The results have three phases: **Localize**, **Signature** and **Plugin**. For a full memory image, the **Plugin** phase is labelled **Volatility 3 plugin**.

### Plugin phase

The **Plugin** phase shows the form of the **Export as Volatility 3 plugin** dialog in the page. The form shows when the selected hit is verified and no heap method ran. The form is pre-filled from the run:

| Field | Pre-filled value |
|---|---|
| **Dump n path** | The dumps of the run |
| **Dump n key (hex)** | One key for each dump, or the key of the selected hit for dump 1 only |
| **Case (existing case directory or name)** | The case of the current memory image, if there is one |

The form gets one key for each dump when the emitted plugin proved the keys of two or more dumps. Its key for dump 1 must also be the key of the selected hit. The form then shows *Each dump's own proven key is filled in (one key per dump).* Each run of a program holds its own session key, so the plugin must find a different key in each dump. The **Oracle samples for the other dumps** field helps the emit stage to prove these keys.

Select **Synthesize** to build the plugin and verify it against the dumps. Then review **Proof and registration** and select **Register proven plugin**. Below the form, the **Plugin**, **Report** and **Raw** tabs show the run artifacts.

### Return to a finding

Select **Copy finding reference** where the finding has a saved location.
In the receiving workspace, select **Open finding reference** and paste the
reference. MemDiver opens the source view and selects the saved range in
the hex viewer. The receiving workspace must be able to access the source.
For an image-derived finding, the original process view must match the
image and PID recorded during extraction.

Use **Hunt runs for this capture selection** to find previous runs for the
selected captures. In the results, select a finding in **Localize** to
preview its signature. **Download masked pattern** exports the anchor bytes
and wildcards with the finding bytes masked.

## Heap mode

The mode banner offers a third mode, **Heap**, next to verification and
exploration. Heap mode is exploration plus allocator-aware panels:

- The **Heap** side tab opens on entering the mode. It shows the detected
  allocator with its confidence and evidence, a *Partial* or *Heuristic* tag
  when the parser covers only part of the allocator, the platform and version
  hint, the heap regions (click one to jump there) and the chunk counts by
  state.
- The **Heap** bottom tab holds the chunk table (filter by state, size and
  address range. Click a row to go to the chunk.), a size histogram, the
  free-list tree and a chunk inspector with the header fields and neighbouring
  chunks.
- The hex viewer paints a **heap layer**: every byte is colored by its role
  (chunk header, user data, free-list link, freed data, allocator metadata, top
  chunk, slack), and a tick marks each chunk start. The heap legend explains the
  colors. The **Heap layer** toolbar button hides the layer while you stay in
  the mode.

Allocators, roles and limitations are covered in
[Heap analysis](../heap/index.md).

## Theme triptych

```{figure} /_static/screenshots/11_theme_triptych.png
:alt: Three workspace panels side by side in light, dark, and dark-plus-high-contrast themes
:align: center

The same workspace in light, dark, and dark with high contrast.
```

## Keyboard shortcuts

| Shortcut | Action |
|---|---|
| `Ctrl+N` | New session |
| `Ctrl+S` | Save the workspace as the session `autosave` |
| `Ctrl+G` | Go to offset |
| `Ctrl+B` | Toggle sidebar |
| `Arrow`, `Shift+Arrow` | Hex navigation / selection |
| `PageUp`, `PageDown` | Page-wise scrolling |
| `Home`, `End` | Start / end of the row. With `Ctrl`: start / end of the file |
| `n`, `p` | Jump to the next / previous region of the class chosen in the **Regions** panel |
| `Tab` | Move focus from the hex to the ASCII column (a second `Tab` leaves the grid) |
| `Esc` | Clear selection / back in wizard |

On macOS, `⌘` works wherever `Ctrl` is listed.

## Guided tours

The first time you reach the workspace a short layout tour runs, followed by a structure-overlay tour. The **Key hunt runs** tab has its own tour the first time it opens. Dismissed or finished tours are remembered in the browser. Replay one from **Settings** → **Run onboarding tour**.
