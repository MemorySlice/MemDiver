---
myst:
  html_meta:
    "description lang=en": "Five-minute path from a full memory image to Volatility 3 rows and a process .msl, via web, CLI or MCP."
---

# Memory images in five minutes

MemDiver opens a **full physical memory image** (LiME, AVML, raw), resolves a
kernel profile for it, runs Volatility 3 plugins over it and lets you pull a
single process out as an `.msl` capture for the key-finding workflow. This page
is the short path. The details live in [Volatility 3 inside MemDiver](../user_guide/vol3.md)
and [The ISF workbench](../user_guide/isf_workbench.md).

## Install

Image support is an optional extra. It adds Volatility 3 and
[pakunoda](https://github.com/monkeywave/pakunoda), a third-party open-source
project (not part of MemDiver) that reconstructs a kernel profile (an ISF)
straight from the image.

```bash
pip install "memdiver[image]"
```

If the extra is missing, the command stops with an error that names it. It
never returns an empty result.

## The path

Every step exists in the web UI, the CLI and MCP. The CLI form is shown here.
Every command prints a JSON payload, or writes it with `-o FILE`.

The figure shows the whole path. The numbered badges match the numbered
steps below.

:::{figure} ../_static/figures/image/image_to_msl.svg
:alt: Flow diagram in three bands, from a full RAM image to Volatility 3 rows and a process .msl. Left band, find a kernel profile (ISF). At its top sits the case directory (step 1), made with case init demo: views, .msl files and plugin tables are written there. Below it, the full RAM image (LiME, AVML, raw) goes to image probe (step 2), which reports size, layers, profile status and, with --banners, the kernel banners. image profile (step 3) runs the profile chain from top to bottom and stops at the first hit. First explicit: --isf FILE, or a selected --draft. On a miss, the cache: an earlier result for this image, keyed by its sha256. On a miss, pakunoda, a third-party tool that builds an ISF from the image, skipped with --no-pakunoda. On a miss, the Volatility 3 symbol directories, matched by the Linux banner. Every hit goes to the kernel profile, an .isf.json file whose result names its origin. If nothing is found, two dashed fallback routes lead down. One goes to the ISF workbench (isf draft create, then isf try, then isf draft export), whose result re-enters the chain at the top as --draft or --isf. The other goes to --no-profile, a page-table walk on x86_64 or aarch64 that opens a kernel view without any ISF. Middle band, open a view: image open writes an .mdview file. The physical view takes physical offsets straight from the image and needs no profile. The kernel view (step 4) uses the kernel profile or the --no-profile walk and lists processes with image processes. Picking a pid opens the process view, --pid N, over one process's virtual addresses; image translate maps a virtual address to a physical one. Right band, use the view. vol3 run (step 5) runs a plugin on a kernel or process view and writes a case table named vol3__<os>_<plugin>, read with case query (step 6). image extract (step 7) turns a process view into an .msl capture in which pages that were never captured stay marked; any MemDiver method (heap, keyfinders, locate-key) then works on it. image siblings and image sibling-diff (step 8) read the image directly, with --isf or the cached profile, and compare processes of one program. A legend names the shapes: outside MemDiver, MemDiver step, file on disk, fallback route, and numbered step.
:width: 100%
:align: center

From a RAM image to a kernel profile, a view, plugin tables and a per-process `.msl`.
:::

1. **Create a case.** A case directory holds everything you derive: views,
   extracted `.msl` files, annotations, ISF drafts, plugins and a table for
   every plugin run. A bare name files under `~/.memdiver/cases/<name>`.

   ```bash
   memdiver case init demo
   ```

2. **Look at the image.** `probe` reports size, layers, profile status and,
   with `--banners`, the Linux kernel banners. It never hashes the image, so
   the profile status reads `unknown` until a later step hashes it.

   ```bash
   memdiver image probe memory.lime --banners
   ```

3. **Resolve the profile.** The chain is explicit ISF, then cache, then
   pakunoda, then Volatility 3's own symbol directories. The first run on a
   large image is slow (about 15 s in the reference run, because pakunoda maps
   the whole image). The result is cached, and the second call returns at once.

   ```bash
   memdiver image profile memory.lime
   ```

   `image open` in the next step also builds a missing profile with
   pakunoda. Add `--no-pakunoda` to stop that build.

4. **Open a kernel view.** This writes a `.mdview` descriptor under
   `<case>/views/`. Use `--view physical` for raw physical space and
   `--view process --pid N` for one process.

   ```bash
   memdiver image open memory.lime --view kernel --case demo
   memdiver image processes demo/views/<name>.mdview
   ```

   `image open` prints the exact path of the `.mdview` it wrote. Use that path.
   If no profile is cached, `image open` builds one with pakunoda first.
   Add `--no-pakunoda` to use only `--isf` or the cache. The MCP tool
   `image_open_view` has the same switch as `build_profile`.

   To see where a virtual address lives in the image, translate it:

   ```bash
   memdiver image translate <process.mdview> 0x55d0c0de0000 --len 16
   ```

   The result gives the physical address, the page size, the image file
   offset, and whether the page is present and captured. Use `--offset N
   --coordinate va` (or `vas`) in place of the address to start from a
   position in the hex view. The same capability is
   `GET /api/image/translate` and the MCP tool `image_translate`.

5. **Run a plugin.** The rows land in a case table named
   `vol3__<os>_<plugin>`.

   ```bash
   memdiver vol3 run --view <kernel.mdview> --plugin linux.pslist --case demo
   ```

6. **Query the rows.** `case schema` lists tables and columns. `case query`
   runs one read-only `SELECT`. Bind values with `--param`, never by string
   formatting.

   ```bash
   memdiver case schema --case demo
   memdiver case query --case demo --sql "SELECT * FROM vol3__linux_pslist LIMIT 20"
   ```

   Suppose you are examining an SSH session. Match the process ID (PID) in
   your case notes to the process table. The AlmaLinux 9 reference run lists
   `COMM=sshd` and `PID=22176` for the process used below. Use the PID from
   your image.

7. **Extract a process.** Open its process view, then write an `.msl`.

   ```bash
   memdiver image open memory.lime --view process --pid 22176 --case demo
   memdiver image extract <process.mdview> --out sshd.msl
   ```

   The process `.mdview` identifies the source image, its hash, and the process.
   MemDiver reads the source image when you use this view. The `.msl` file
   stores the captured bytes and page states for that process. Keep the
   source image for work on the kernel or other processes.

   Use the [key finders](../user_guide/keyfinders.md) to examine the slice.
   See [Follow an address](../vol3/MSL_LAYER.md#follow-an-address) for the
   relation between a virtual address and its location in the source image.

8. **Find sibling instances.** One image often holds several processes of
   one binary (SSH sessions, encrypted-filesystem daemons, forked workers).
   They can stand in for the N captures of a differential.

   ```bash
   memdiver image siblings memory.lime --comm dropbear
   ```

   Members are grouped by ELF build-id (fallback: executable path, then
   `comm`), one group per process family. Within a group, a pair is the
   same exec (`forked`) when `mm->exe_file` is shared or an `anon_vma` root
   is shared. `AT_RANDOM` only confirms (Go zeroes it). Evidence that
   disagrees gives `conflict`. `independent` needs the absence of any
   evidence. `ppid` and the address-space layout are diagnostics, not the
   rule. Single-member groups are listed too, as `single` (`--min-members`
   defaults to 1). The listener is listed but
   not analysed unless you pass `--include-parent`. Each analysed member
   gets frame accounting within its group: `rss`, `private_dirty`,
   `shared_lineage` and so on, in bytes. `--open-views --case demo` also
   writes one process `.mdview` per member. The same capability is
   `GET /api/image/siblings` and the MCP tool `image_siblings`.

   The differential over one group is one more call:

   ```bash
   memdiver image sibling-diff memory.lime --comm dropbear
   ```

   It aligns the members `module_relative` for every group shape. The result
   reports the shape and a reason in `regime`. `--align-by virtual_address`
   compares raw addresses instead. The command compares the frames private to one member with pointer
   propagation and returns the top candidates with every member's VA, share
   class and a taxonomy label (`session_secret_candidate`, `group_tier`), plus
   the `per_process_long_term` regions. `--pids` or `--group` select a group
   when the `comm` is ambiguous. The same capability is
   `POST /api/image/sibling-diff` (a job) and the MCP tool `image_sibling_diff`.

:::{note}
`vol3 run` blocks until the plugin finishes. Check `truncated` and
`stop_reason` in its result. The defaults are a 100,000-row cap and a
300 s timeout (`--limit`, `--timeout`). A truncated run is not the complete
result.
:::

## Record a finding

Keep the source image hash, process ID, and virtual address with each
observation. Record the tool result and the coverage of the range you
examined. This example shows what to record in a case note:

| Item | Example case note |
|---|---|
| Source and process | `memory.lime`, SHA-256 from the process `.mdview`, PID `22176` (`sshd`). |
| Location | The process virtual address and length from the hit. Record the image file offset if the translation gives one. |
| Result | The finder reports a candidate in `sshd.msl`. The candidate still needs verification. |
| Coverage | The reference extraction captured 7,823,360 bytes. It recorded 13,193,216 bytes as failed reads and 626,688 bytes as not resident. Record scan coverage separately for the range that the finder examined. |

For an example without key recovery, see
[Investigate changed code](../vol3/plugins/memdiver_page_sharing.md#investigate-changed-code).
It compares a process's executable page with the file page in the image.

## Compare processes from an image folder

Select a folder of memory images in the import wizard. To extract captures
for comparison or a Key Hunt, enter the kernel profile (ISF), the target
process name, and the executable path inside the image. Select
**Check captures**. Review matching PIDs, kernel profiles, and captured page
counts before selecting images. Check ambiguous target matches and exclude
images that cannot supply the target or have an incompatible profile.

To prepare a Key Hunt, select at least two checked images. Each must have
one matching PID and captured pages. Use the same profile for the selected
images. Extract the matching processes. If extraction fails for an image,
use its retry action and check the result.

During the hunt, open **Image contributions** to see the PID and captured
byte count for each input. The list shows whether MemDiver extracted or
reused a process capture. For an excluded image, it gives the reason.

In the kernel workspace, open **Process cross-check** to compare the PIDs
reported by the available Volatility process sources. If a source is
incomplete, a missing PID is marked unknown for that source. Review the
source status before interpreting disagreements.

## Windows and other full images

MemDiver pages only Linux kernels itself. For a Windows image, select **Open image for Volatility 3** in the wizard. In the CLI, run `memdiver image open --view image`. You need the ISF profile of the Windows kernel.

The image opens in the Volatility workspace. Use **Processes** to list
processes with `windows.pslist`. Selecting a process or a result with a
mappable address opens its captured bytes in the physical hex view.
Plugins that write files show download links in their results.
See the [Windows walkthrough](../user_guide/web_ui_tour.md#windows-and-other-non-linux-images).

## Three ways to drive it

**Web.** Start the server with `memdiver web`. Choose **Memory image** in the
wizard. Apply a matching ISF or find or build one for Linux, then open the
view. Open **Processes** to list processes. On Linux, **Open process view**
and **Extract to .msl** act on a row. Use **Run Vol3 plugin** on a process to
open the picker with its PID selected. Follow the
[illustrated walkthrough](../user_guide/web_ui_tour.md#memory-image-wizard-and-profile).

**CLI.** The commands above: `memdiver image …`, `memdiver vol3 …`,
`memdiver case …`.

**MCP.** Fetch the prompt `vol3_inside_memdiver` (arguments `image_path` and
`case`). It renders a numbered playbook that names the exact tools:
`case_init`, `image_probe`, `image_profile`, `image_open_view`,
`image_processes`, `vol3_run`, `case_query`, `image_extract_process`. The
prompt `memdiver_start` lists all playbooks.

## Traps worth knowing up front

- **Zero rows is not "no processes".** On a 5-level-paging (LA57) kernel,
  stock Volatility 3 stacks a 4-level layer and returns an empty process list
  with no error. MemDiver detects the paging depth itself and treats zero tasks
  as an error. If a different tool shows an empty list, suspect the paging
  depth.
- **No profile found?** Do not guess one. Use the
  [ISF workbench](../user_guide/isf_workbench.md), or open a profile-less
  kernel view (`image open --no-profile`).
- **Sandbox.** If `MEMDIVER_ALLOWED_ROOTS` is set, every path must lie inside
  those roots. Outputs must lie inside MemDiver home.

## Explore a full image with RAM Map

Open a physical or profiled kernel image view in the web workspace and choose
**Open RAM Map** in the Image panel. Capture coverage appears first. Choose
**Build mapping index** on a profiled Linux view to add process attribution.
The index is stored with the case and reused for the same image, profile, and
paging parameters.

- Select a cell to see its physical range and coverage, then zoom to frames.
  Process rows count observed captured mappings. Shared frames can appear in
  several rows. Hatched cells have incomplete capture coverage.
- At page level, inspect observed aliases and jump to physical or process
  hex. **Check allocator, cache and entropy** looks for independent evidence
  about the selected frame where supported by the kernel profile. Save a
  physical range bookmark to return to it in the same browser. Use **Show case
  annotations** to see matching notes and jump to the annotated bytes.
- Locate a result from the latest image-backed YARA or Key Hunt scan. A match
  can resolve to several physical fragments. Oracle status is shown only
  for an exact matching candidate that was submitted to the oracle. Use **Show
  findings on map** to place the latest scan on its own track. Select a region
  or process cell to see the findings associated with that selection.
- Use **Mapping relationships** to measure actual shared frames between two
  address spaces or project a virtual range in virtual address order. Pin those
  fragments to keep them visible while inspecting the range in process hex. Similar
  colors on two rows alone only indicate similar densities.
- Use **Compare two captures** to compare physical ranges, explicitly matched
  process ranges, or exact artifact bytes at two candidate addresses. Review
  mapping observations, capture gaps, and allocator evidence independently.

## Sources and further reading

- LiME defines the header that marks the physical address range in each
  section of a LiME image.
  [LiME source: lime.h](https://github.com/jtsylve/LiME/blob/master/src/lime.h)
- Microsoft's AVML source shows how it writes snapshots in the LiME and
  compressed AVML formats.
  [AVML source: snapshot.rs](https://github.com/microsoft/avml/blob/main/src/snapshot.rs)
