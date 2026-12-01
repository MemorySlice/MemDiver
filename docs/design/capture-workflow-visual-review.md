# MemDiver visual review

The reference page numbers come from the 98-page **MemDiver UI redesign -
all screens.pdf** in `memdiver-ui-redesign 3/pdf`. The board page numbers
come from the numbered PDFs in the same folder.

Each reference page has a Chromium capture. The workspace captures use
a 1440 × 1104 viewport. Deterministic fixtures reproduce rare or transient
states. Pages 45, 46, and 51 combine component captures to match the
comparison boards. The capture and proof checks used the supplied corpus.

The table records the observed state and remaining differences for each
page. Open the screenshot in the fifth column to inspect the result.

| Reference page | Board | Board page | State | App screenshot | Disposition |
| ---: | --- | ---: | --- | --- | --- |
| 1 | 0 · Start page | 1 | Light | [App screenshot](capture-workflow-review/page-001.png) | Session names and source paths are visible, and search and sort controls have matching dimensions. Fixture rows, chips, and recovery styling still differ. Session rows use centered icons and controls, and search uses the reference width. |
| 2 | 0 · Start page | 2 | Dark | [App screenshot](capture-workflow-review/page-002.png) | Captured in dark theme. Session metadata, row grouping, and recovery styling still differ. Session rows use centered icons and controls in dark theme. |
| 3 | 0 · Start page | 3 | High contrast | [App screenshot](capture-workflow-review/page-003.png) | Captured in light high contrast. Border and spacing differences remain. Session rows use centered icons and controls in high contrast. |
| 4 | 0 · Start page | 4 | Filtered to process dumps | [App screenshot](capture-workflow-review/page-004.png) | Filter shows four process dumps and hides the recovery banner. Row spacing and fixture metadata differ. Filtered rows use the same spacing as the unfiltered list. |
| 5 | 0 · Start page | 5 | Session actions menu open (missing file row) | [App screenshot](capture-workflow-review/page-005.png) | The missing-file menu shows Open, Rename, Duplicate, Show in Finder, and Delete. Open and Finder are disabled for the missing path. Menu styling and position differ. The actions menu anchors to the denser session row. |
| 6 | 1 · New session wizard | 1 | Process dump · step 1 Data | [App screenshot](capture-workflow-review/page-006.png) | Outlined Browse and the detected format and size are visible. The mockup has a richer summary and an expanded reference input. The wizard uses the reference 960 px frame and reduced step-header spacing. |
| 7 | 1 · New session wizard | 2 | Process dump · step 2 Regions · where secrets live | [App screenshot](capture-workflow-review/page-007.png) | Preset is selected. The region rows, materialization controls, and footer remain taller than the mockup. |
| 8 | 1 · New session wizard | 3 | Process dump · step 2 Regions · everything | [App screenshot](capture-workflow-review/page-008.png) | Everything selects the captured fixture regions. The reference folds more controls into Advanced. |
| 9 | 1 · New session wizard | 4 | Process dump · step 3 Analysis · Verification | [App screenshot](capture-workflow-review/page-009.png) | Verification and the two goal cards are visible. The mode controls and algorithm rows differ in density. |
| 10 | 1 · New session wizard | 5 | Process dump · step 3 Analysis · Exploration | [App screenshot](capture-workflow-review/page-010.png) | Exploration and ready versus unavailable algorithm groups are supported. This fixture and the reference differ in the unavailable rows and mode controls. |
| 11 | 1 · New session wizard | 6 | Process dump · step 3 Analysis · Heap | [App screenshot](capture-workflow-review/page-011.png) | Heap mode and its working allocator selection are visible. Selector placement and mode-card design differ. |
| 12 | 1 · New session wizard | 7 | Process dump · step 3 Analysis · inspect only | [App screenshot](capture-workflow-review/page-012.png) | Inspect only is selected and both analysis goals are separate cards. Mode controls and footer spacing differ. |
| 13 | 1 · New session wizard | 8 | Memory image · step 1 Data | [App screenshot](capture-workflow-review/page-013.png) | Memory image summary includes format, size, banner status, and hash. Fact order and reference-input placement differ. |
| 14 | 1 · New session wizard | 9 | Memory image · step 2 Kernel profile | [App screenshot](capture-workflow-review/page-014.png) | Profile probe and explicit lookup appear with a checklist when source attempts are reported. The success fixture lacks the richer attempt sequence from the reference. |
| 15 | 1 · New session wizard | 10 | Memory image · step 3 View · kernel view | [App screenshot](capture-workflow-review/page-015.png) | The independent probe card is out of the View step. The primary action remains above the common footer and View card styling differs. |
| 16 | 1 · New session wizard | 11 | Memory image · step 3 View · page-table walk | [App screenshot](capture-workflow-review/page-016.png) | Page-table walk is selected and exposes Advanced paging settings. View card and footer placement still differ. |
| 17 | 1 · New session wizard | 12 | Dark · memory image · step 1 Data | [App screenshot](capture-workflow-review/page-017.png) | Captured in dark theme with image banner and hash fields. The fact grid and reference-input placement still differ. The dark wizard uses the same 960 px frame and step-header spacing. |
| 18 | 1 · New session wizard | 13 | Dark · process dump · step 2 Regions | [App screenshot](capture-workflow-review/page-018.png) | Captured in dark theme. Preset, region rows, and summary layout differ. |
| 19 | 1 · New session wizard | 14 | Dark · process dump · step 3 Analysis · Heap | [App screenshot](capture-workflow-review/page-019.png) | Captured in dark Heap mode with allocator selection. Mode and algorithm control spacing differ. |
| 20 | 1 · New session wizard | 15 | Folder of captures · step 1 Data | [App screenshot](capture-workflow-review/page-020.png) | The detected capture-folder count is visible. The reference shows additional inventory facts and format choices on this step. |
| 21 | 1 · New session wizard | 16 | Folder of captures · step 2 Captures: do the runs line up? | [App screenshot](capture-workflow-review/page-021.png) | The selected process captures and preflight are available. The checklist and inventory ordering differ. |
| 22 | 1 · New session wizard | 17 | Folder of captures · step 3 Goal: Key hunt, review settings first | [App screenshot](capture-workflow-review/page-022.png) | Review first displays recipe and oracle selectors. Default selection, settings layout, and goal cards differ. |
| 23 | 1 · New session wizard | 18 | Folder of captures · step 3 Goal: Key hunt, start right away | [App screenshot](capture-workflow-review/page-023.png) | Start right away has an armed oracle and a recipe selector. Card spacing and default recipe differ. |
| 24 | 1 · New session wizard | 19 | Folder of captures · step 3 Goal: compare runs | [App screenshot](capture-workflow-review/page-024.png) | Compare runs is selected. The goal cards and comparison summary differ from the reference. |
| 25 | 1 · New session wizard | 20 | Dark · folder of captures · step 3 Goal | [App screenshot](capture-workflow-review/page-025.png) | Captured in dark theme with Review first, recipe, and oracle controls. Goal styling and spacing differ. |
| 26 | 1 · New session wizard | 21 | Folder of memory images · step 1 Data | [App screenshot](capture-workflow-review/page-026.png) | The detected image-folder count is visible. The reference shows richer cohort facts in this step. |
| 27 | 1 · New session wizard | 22 | Folder of memory images · step 2 Captures: images and process | [App screenshot](capture-workflow-review/page-027.png) | Preflight shows target and profile inputs, per-image PID, and page availability. Checklist and inventory grouping differ. |
| 28 | 1 · New session wizard | 23 | Folder of memory images · step 3 Goal | [App screenshot](capture-workflow-review/page-028.png) | Goals are available after preflight. Current workflow still emphasizes extraction and lacks the reference goal cards and selectors here. |
| 29 | 2 · Error modal | 1 | No kernel profile for this image | [App screenshot](capture-workflow-review/page-029.png) | The error modal shows actual attempted providers, fallbacks, and technical details. Reference provider grouping and header treatment differ. The error dialog is top-aligned in the reference 820 px frame. |
| 30 | 3 · Workspace · Verification | 1 | Default: kernel view, search hit on linux_banner | [App screenshot](capture-workflow-review/page-030.png) | Kernel view shows the selected banner hit, Processes, and mapped address band. Rail and inspector placement differ. |
| 31 | 3 · Workspace · Verification | 2 | All PID plugins shown, psscan notice dismissed | [App screenshot](capture-workflow-review/page-031.png) | Processes and Volatility are separate tools. The dismissed scan-only notice and PID filter state are visible. Catalog grouping differs. |
| 32 | 3 · Workspace · Verification | 3 | Address band in linear scale | [App screenshot](capture-workflow-review/page-032.png) | Linear scale expands gaps and retains the banner hit. The app shows mapping totals. Inspector arrangement differs. |
| 33 | 3b · Vol3 plugins | 1 | linux.proc.Maps for PID 813, run options open | [App screenshot](capture-workflow-review/page-033.png) | Captured with a tighter Volatility filter and action toolbar. Reference row colors and panel proportions differ. |
| 34 | 3b · Vol3 plugins | 2 | Process cross-check (pslist, pstree, psscan, pidhashtable) | [App screenshot](capture-workflow-review/page-034.png) | Recaptured the four-source comparison with the condensed toolbar, search, rerun, CSV export, and the Processes pane. |
| 35 | 3b · Vol3 plugins | 3 | Process cross-check · only disagreements | [App screenshot](capture-workflow-review/page-035.png) | Captured with Only disagreements active. Filters and export share the condensed toolbar. |
| 36 | 3b · Vol3 plugins | 4 | linux.psscan results | [App screenshot](capture-workflow-review/page-036.png) | Recaptured the scan-only process in psscan Results with tighter result controls. Reference row treatment differs. |
| 37 | 3b · Vol3 plugins | 5 | linux.sockstat results | [App screenshot](capture-workflow-review/page-037.png) | Recaptured socket rows with the tighter Volatility panel controls. The reference includes protocol and process summary cards. |
| 38 | 3b · Vol3 plugins | 6 | Catalog filtered to plugins that take a PID | [App screenshot](capture-workflow-review/page-038.png) | Recaptured PID-only catalog filtering with condensed controls. Badges and grouping differ. |
| 39 | 4 · Consensus layout · Exploration | 1 | With lanes A–D, switch notice shown | [App screenshot](capture-workflow-review/page-039.png) | Captured with compact lanes, Dumps open, and Differences docked above the inspector. The grid fits at 1440 px. |
| 40 | 4 · Consensus layout · Exploration | 2 | Consensus only | [App screenshot](capture-workflow-review/page-040.png) | Captured with Consensus-only active. The selected-difference card can show the classified extent and per-dump sample when a difference is selected. |
| 41 | 4 · Consensus layout · Exploration | 3 | Highlight key candidates only | [App screenshot](capture-workflow-review/page-041.png) | Captured with the key-candidate filter active and other highlights muted. The grid fits without horizontal scrolling. |
| 42 | 4 · Consensus layout · Exploration | 4 | Region: anon shared zone | [App screenshot](capture-workflow-review/page-042.png) | Recaptured the named shared mapping, classified span, variance and per-dump coverage. Chromium verified byte-free evidence copy and the prefilled Verify Key length. The app uses one verification action and an evidence-based explanation. |
| 43 | 4b · Workspace · Heap mode | 1 | Heap layer on | [App screenshot](capture-workflow-review/page-043.png) | Populated Heap fixture shows chunk colors, histogram, and the selected chunk inspector. Panels and chart layout differ. |
| 44 | 4b · Workspace · Heap mode | 2 | Heap layer off | [App screenshot](capture-workflow-review/page-044.png) | The Heap layer is off and the populated table, histogram, and inspector remain visible. Reference density differs. |
| 45 | 5 · Address-space band | 1 | Variants, light and dark | [App screenshot](capture-workflow-review/page-045.png) | Rebuilt the six mapped-only variants in both themes with deterministic kernel, process, and MSL virtual mapping categories. |
| 46 | 5 · Address-space band | 2 | Variants in linear scale | [App screenshot](capture-workflow-review/page-046.png) | Rebuilt all six linear variants with categorized mappings and striped gaps. Fixture categories are backed by preview and page-state data. |
| 47 | 5 · Address-space band | 3 | Component · kernel view with tooltip | [App screenshot](capture-workflow-review/page-047.png) | Recaptured the kernel tooltip and legend using six mapping categories supplied by the fixture. |
| 48 | 5 · Address-space band | 4 | Component · process view | [App screenshot](capture-workflow-review/page-048.png) | Recaptured the process band using named process mappings and seven legend categories from the fixture. |
| 49 | 5 · Address-space band | 5 | Component · dump view, compact | [App screenshot](capture-workflow-review/page-049.png) | Recaptured the compact MSL virtual view with classified captured regions. The raw container view shows Data when virtual mappings cannot be assigned to file offsets. |
| 50 | 5 · Address-space band | 6 | Component · kernel view, dark | [App screenshot](capture-workflow-review/page-050.png) | Recaptured the dark kernel band using categorized mapped and unavailable ranges and the separate overlay controls. |
| 51 | 6 · Modes | 1 | Modes board | [App screenshot](capture-workflow-review/page-051.png) | Composite shows mode levels, grouped tabs and comparison tables. Undo and higher-mode prompt examples remain missing from the composite. |
| 52 | 6 · Modes | 2 | Mode switch · info open · Verification | [App screenshot](capture-workflow-review/page-052.png) | The comparison table includes algorithms, Dumps sidebar and hex viewer. Header and row density differ. |
| 53 | 6 · Modes | 3 | Mode switch · info open · Exploration | [App screenshot](capture-workflow-review/page-053.png) | Exploration is selected and the expanded comparison table is open. Board isolation and spacing differ. |
| 54 | 6 · Modes | 4 | Mode switch · info open · Heap | [App screenshot](capture-workflow-review/page-054.png) | Heap is selected and the expanded comparison table is open. The reference isolates the mode switch and dialog. |
| 55 | 6 · Modes | 5 | Mode switch · info open · Heap · dark | [App screenshot](capture-workflow-review/page-055.png) | The expanded comparison table renders in dark theme. Table density and backdrop differ. |
| 56 | 6 · Modes | 6 | Bottom tabs · Verification | [App screenshot](capture-workflow-review/page-056.png) | The Verify tab group includes the Exploration panel count. Tab density and grouping differ. |
| 57 | 6 · Modes | 7 | Bottom tabs · Exploration, new tabs marked | [App screenshot](capture-workflow-review/page-057.png) | New Explore tabs show unread dots after switching. Order and spacing differ. |
| 58 | 6 · Modes | 8 | Bottom tabs · Heap, new tab marked | [App screenshot](capture-workflow-review/page-058.png) | The Heap tab is active and its marker is cleared. Marker styling and group spacing differ. |
| 59 | 6 · Modes | 9 | Bottom tabs · Heap · dark | [App screenshot](capture-workflow-review/page-059.png) | Heap and Explore groups render in dark theme. Underline and label spacing differ. |
| 60 | 7 · Key hunt from process dumps | 1 | New hunt · no floor, ranked by variance | [App screenshot](capture-workflow-review/page-060.png) | Captured with floor-free ranking by mean region variance, three captures and the fixture oracle selected. Setup density and scroll position differ. |
| 61 | 7 · Key hunt from process dumps | 2 | New hunt · fixed floor, search settings open | [App screenshot](capture-workflow-review/page-061.png) | Fixed-floor search settings can be edited on the same setup page as the recipe, captures and oracle. The right-hand run preview reflects the selected settings. |
| 62 | 7 · Key hunt from process dumps | 3 | Running · Localize | [App screenshot](capture-workflow-review/page-062.png) | Localize groups progress, stage timing, evidence, and run details. The reference has a separate multi-stage lane and different proportions. |
| 63 | 7 · Key hunt from process dumps | 4 | Results · verdict, proven keys in VA, reduction, N-sweep | [App screenshot](capture-workflow-review/page-063.png) | The verdict, findings, masked preview, and reduction use distinct sections. Panel proportions and density still differ. |
| 64 | 7 · Key hunt from process dumps | 5 | Results · what the verdicts mean, key 2 selected | [App screenshot](capture-workflow-review/page-064.png) | Captured with the second finding selected and verdict glossary expanded. The reference uses a different column split. |
| 65 | 7 · Key hunt from process dumps | 6 | Signature · pattern, φ_anchor 2,000 | [App screenshot](capture-workflow-review/page-065.png) | Captured with a separate masked-pattern export. Chromium checked that the download uses wildcards for every finding byte. Phase width and grid density differ. |
| 66 | 7 · Key hunt from process dumps | 7 | Signature · variance view | [App screenshot](capture-workflow-review/page-066.png) | Variance is selected and masked cells stay masked. Relative row coordinates are present. Grid typography and density still differ. |
| 67 | 7 · Key hunt from process dumps | 8 | Signature · φ_anchor too high (2,600): key bytes would leak | [App screenshot](capture-workflow-review/page-067.png) | At 2,600 the warning has its own bordered panel, testing is disabled, and bytes remain masked. Warning copy and panel placement still differ. |
| 68 | 7 · Key hunt from process dumps | 9 | Signature · after folding in 5 more runs | [App screenshot](capture-workflow-review/page-068.png) | Five additional captures are reflected in the nine-capture preview, with before and after counts in Refine. The side-by-side layout depends on available panel width. |
| 69 | 7 · Key hunt from process dumps | 10 | Plugin · no Vol3 in a dump session: export, or save to the plugin library | [App screenshot](capture-workflow-review/page-069.png) | The Plugin phase shows proof and version history inline. Archived versions are marked distinctly and remain outside the executable catalog. |
| 70 | 7 · Key hunt from process dumps | 11 | Plugin · saved to the plugin library | [App screenshot](capture-workflow-review/page-070.png) | Captured with active and archived versions and a registered-source editor shortcut. Chromium opened the expected version from the proof result. |
| 71 | 7 · Key hunt from process dumps | 12 | Show in hex view · Key 1 with signature overlay | [App screenshot](capture-workflow-review/page-071.png) | The first finding jumps to its offset and opens the neighborhood inspector. The reference uses a denser signature palette and sidebar. |
| 72 | 7 · Key hunt from process dumps | 13 | Show in hex view · Key 2, file offsets | [App screenshot](capture-workflow-review/page-072.png) | The second finding jumps to its own offset with the neighborhood inspector open. The reference also shows relative signature coordinates. |
| 73 | 7 · Key hunt from process dumps | 14 | Show in hex view · overlay off | [App screenshot](capture-workflow-review/page-073.png) | Clear removes the neighborhood overlay while preserving the finding view. The reference retains its context card and key selection. |
| 74 | 7 · Key hunt from process dumps | 15 | Dark · results | [App screenshot](capture-workflow-review/page-074.png) | Captured with grouped dark Localize results, including the masked preview and first proof. Reference proportions differ. |
| 75 | 7 · Key hunt from process dumps | 16 | Dark · signature | [App screenshot](capture-workflow-review/page-075.png) | Dark Signature shows masked bytes and a separate export section. Phase width differs. |
| 76 | 7 · Key hunt from process dumps | 17 | Dark · new hunt | [App screenshot](capture-workflow-review/page-076.png) | Captured in dark theme with floor-free region-variance ranking enabled. Setup proportions and density differ. |
| 77 | 7 · Key hunt from process dumps | 18 | Dark · show in hex view | [App screenshot](capture-workflow-review/page-077.png) | The finding and neighborhood overlay open in dark hex view. The reference adds a finding list and colors more categories of surrounding bytes. |
| 78 | 7b · Key hunt from memory images | 1 | New hunt · images and target process | [App screenshot](capture-workflow-review/page-078.png) | Captured with the four-stage extraction timeline and one row per image showing source size, PID, and readiness. |
| 79 | 7b · Key hunt from memory images | 2 | Running · Vol3 extraction first | [App screenshot](capture-workflow-review/page-079.png) | Recaptured during Verify with extraction complete, per-image extraction evidence retained, and verification counters replayed from the worker fixture. Active extraction with completed, running, and queued images was exercised separately. |
| 80 | 7b · Key hunt from memory images | 3 | Results · keys in gocryptfs (PID per image) | [App screenshot](capture-workflow-review/page-080.png) | Captured with the per-image PID table, masked finding preview, and first-proof card. The reference groups findings by image and uses different proportions. |
| 81 | 7b · Key hunt from memory images | 4 | Signature | [App screenshot](capture-workflow-review/page-081.png) | Captured with a masked Signature grid, anchor threshold, and separate pattern export. Additional reference match context remains open. |
| 82 | 7b · Key hunt from memory images | 5 | Volatility 3 plugin · tested with Vol3, not in the catalog yet | [App screenshot](capture-workflow-review/page-082.png) | The inline proof panel shows successful Memory Slice and full-image proof and prior archived versions. Registration remains available. |
| 83 | 7b · Key hunt from memory images | 6 | Volatility 3 plugin · added to the Vol3 catalog | [App screenshot](capture-workflow-review/page-083.png) | Captured with active and archived versions and a registered-source editor shortcut. Direct catalog navigation is available with an open profiled kernel view. |
| 84 | 7b · Key hunt from memory images | 7 | Show in hex view · gocryptfs PID 2211 in image_01 | [App screenshot](capture-workflow-review/page-084.png) | The first finding opens PID 2211’s original process view. The address switch preserves the finding context. The reference also has an image list and a signature stencil. |
| 85 | 7b · Key hunt from memory images | 8 | Show in hex view · physical addresses | [App screenshot](capture-workflow-review/page-085.png) | Physical selection opens the originating image at the translated address. The reference presents the same navigation alongside its per-image finding list and signature stencil. |
| 86 | 7b · Key hunt from memory images | 9 | Vol3 catalog · Your plugins: gocryptfs_masterkey | [App screenshot](capture-workflow-review/page-086.png) | Your plugins shows the registered source, version and proof run in the Volatility catalog. The selected source opens its arguments. The reference also includes a proof-count badge and target-PID guidance. |
| 87 | 7b · Key hunt from memory images | 10 | Dark · results | [App screenshot](capture-workflow-review/page-087.png) | Dark results show per-image PIDs and a masked finding preview. The reference groups findings by image and places the summary beside them. |
| 88 | 8 · Assistant | 1 | Dump workspace · assistant open (replaces the inspector) | [App screenshot](capture-workflow-review/page-088.png) | Captured with tighter Assistant spacing. The docked Assistant shows an editable finding-specific prompt, removable finding and view context, and the oracle status. Inspector width and panel density differ. |
| 89 | 8 · Assistant | 2 | Dump workspace · "Ask the assistant about it" opens the chat | [App screenshot](capture-workflow-review/page-089.png) | Captured with tighter Assistant spacing. The selected finding opens an editable draft targeting its capture and coordinates. The fixture shows a submitted question and pending write request. Transcript and approval layout differ. |
| 90 | 8 · Assistant | 3 | Key hunt · assistant open | [App screenshot](capture-workflow-review/page-090.png) | Captured with tighter Assistant spacing. Assistant beside Key Hunt offers finding evidence and neighborhood prompts. The reference arranges those prompts as cards. |
| 91 | 8 · Assistant | 4 | Memory image workspace · assistant open | [App screenshot](capture-workflow-review/page-091.png) | Captured with tighter Assistant spacing. Assistant beside the kernel-image view has a removable view chip and an image evidence prompt. The reference includes separate image and process chips. |
| 92 | 8 · Assistant | 5 | Panel · start: suggested playbooks | [App screenshot](capture-workflow-review/page-092.png) | Captured with tighter Assistant spacing. The start state has suggested playbooks and a removable view chip. Card styling and composer spacing differ. |
| 93 | 8 · Assistant | 6 | Panel · chat: evidence tags, | [App screenshot](capture-workflow-review/page-093.png) | Captured with tighter Assistant spacing. The transcript includes evidence tags, a tool result and a pending write request. The reference groups tool calls and uses a different approval layout. |
| 94 | 8 · Assistant | 7 | Panel · chat: write allowed once | [App screenshot](capture-workflow-review/page-094.png) | Captured with tighter Assistant spacing. The transcript shows the approved write, the saved case draft, and review and hex actions. The draft review reads the exact saved version. Card density and the reference’s editor shortcut placement differ. |
| 95 | 8 · Assistant | 8 | Panel · start in a memory-image | [App screenshot](capture-workflow-review/page-095.png) | Captured with tighter Assistant spacing. Image workspace Assistant shows suggested playbooks, view context, and an image evidence prompt. The reference uses distinct image playbook cards. |
| 96 | 8 · Assistant | 9 | Panel · not set up yet | [App screenshot](capture-workflow-review/page-096.png) | Captured with tighter Assistant spacing. Unavailable provider setup now has steps for agent support, model credentials and restart, with status retry. The reference also has copy buttons and a local-model shortcut. |
| 97 | 8 · Assistant | 10 | Dark · panel chat | [App screenshot](capture-workflow-review/page-097.png) | Captured with tighter Assistant spacing. The evidence transcript and pending request render in dark mode. Grouping and composer layout differ. |
| 98 | 8 · Assistant | 11 | Dark · dump workspace, assistant open | [App screenshot](capture-workflow-review/page-098.png) | Captured with tighter Assistant spacing. Dark docked Assistant shows selected finding context and editable prompts. The reference uses more compact playbook cards. |


## Follow-up verification

The production build and frontend suite passed (2,879 tests). Focused backend
checks passed for sessions, image extraction and staging, finding coordinates,
and plugin registration. Three real-worker image checks passed after rerunning
with the process permissions needed by the worker pool.

Independent review checked API behavior, browser workflows, and visual
evidence. The visual audit verified all 98 screenshot links and sampled every
board against the PDF. The Key Hunt setup capture was repeated with selected
captures and an oracle after the auditor found it was showing an empty form.
The catalog run now checks the selected source hash after the API audit found a
stale-selection race.

All seven Chromium workflow checks passed. The accessibility run passed 56 of
57 checks. The remaining Pipeline axe check passed on rerun after the detail
panel was made keyboard-focusable.

The subsequent Key Hunt and Assistant pass added floor-free region ranking,
workspace extraction, masked pattern export, registered-source shortcuts and
saved case-draft review. The production build passed, along with 2,884 frontend
tests and all seven Chromium workflow checks. The focused ranking backend
suite passed 85 tests with one skip. Chromium also verified the masked download
and the registered source loaded by the editor shortcut. Extraction progress
and the saved draft panel were recaptured with deterministic fixture responses.

The visual finishing pass refreshed 58 captures across onboarding, Volatility,
Consensus, address bands, extraction, and Assistant. Chromium measured the
Consensus grid at 504 px of content in a 504 px scroll area for all four
reference fixtures at 1440 px viewport width. It also checked that the
extraction timeline had four stages with Extract active. The production build
and all 2,886 frontend tests passed. All seven Chromium workflow checks passed.

The capture-detail pass refreshed 12 pages. Chromium validated the named
Consensus mapping, geometry, address-band categories, and per-image extraction
progress. The production build and all 2,887 frontend tests passed. The
focused extraction and image-preview backend checks also passed.

## Capture checks

The process corpus is `mempdumps/dataset_memory_slice/gocryptfs/dataset_gocryptfs`.
Discovery returned all 95 Memory Slice files. The preflight reported 96 shared
regions across the full cohort and 105 across
`run_0001/memslicer.msl` and `run_0002/memslicer.msl`.
These two runs record `/usr/bin/gocryptfs` and lack executable hashes.
The supplied process captures were read in place. An end-to-end hunt on
`run_0001/memslicer.msl`, `run_0002/memslicer.msl`, and
`run_0003/memslicer.msl` completed consensus, reduction, and oracle verification.
Two initial runs at variance floors 3000 and 250 returned no confirmed finding.
A floor-free run used a 4.0-bit/byte entropy threshold and stride 1, then confirmed
one finding after 11,495 candidates using the first run’s vault sample.
The finding resolved to `run_0001` at virtual address `0xc0000bc220`.

The memory-image check used
`ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime.xz` and
`ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic.lime.xz` from
`vol3contest/zenodo`, with the v2b ISF for both. Each image expanded to
4,294,409,312 bytes. Temporary staging held two images at most and checked
free space before each expansion. An initial attempt hit a permission error
writing the default ISF cache. The retry used temporary `XDG_DATA_HOME`.

| Image | Target PID | Captured bytes | Unreadable bytes | Nonresident bytes |
| --- | ---: | ---: | ---: | ---: |
| v2b | 11450 | 11,251,712 | 23,240,704 | 540,672 |
| v2d | 11725 | 11,149,312 | 23,293,952 | 581,632 |

Both images loaded the same profile and matched one `systemd-journal` process at
`/usr/lib/systemd/systemd-journald`. The preflight found multiple PIDs for
`sshd` at `/usr/sbin/sshd` and reported it as ambiguous.

The first pair was removed from temporary staging before testing
`ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic.lime.xz` with the
same profile and target. The field image matched PID 12854 and reported
11,227,136 captured bytes, 23,228,416 unreadable bytes, and 577,536
nonresident bytes. The batch extraction then completed for all three captures directly from
their compressed archives. After staging the field capture evicted v2b, its
saved process descriptor reopened the archive. The original and extracted
bytes matched at `0x7ad91fc37000` across 64 captured bytes. The run held at most
two staged images and left the source archives untouched.

## Plugin proof with real captures

A plugin synthesized using lab runs `run_0001` and `run_0002` passed
oracle verification on both dumps. Stock Volatility also ran it on the held-out
`ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime.xz` process view
for PID 11970. The field proof used a vault sample recovered from that image's
page cache and reported process scope and an oracle-confirmed match.

The independent Memory Slice control `run_0003` yielded two anchor hits.
Neither passed the lab oracle. The proof ran in temporary workspace storage
and the recorded evidence omits candidate key bytes. The field proof request
now accepts the recovered vault directory as an oracle sample.

A separate check on v2b PID 11970 translated a contiguous 32-byte process
range and confirmed that both views returned the same captured bytes. The
fixture browser review exercised the Virtual and Physical switches on the
original image finding.

## Accessibility

The first Chromium run passed 52 of 57 cases. Four axe cases flagged the
selected workspace tool's foreground color. The experiment focus-ring case
timed out during a development-server reload. After changing the selected
label to use the primary text color, all 10 targeted axe and focus-ring
cases passed. The browser checks do not establish visual parity with the
reference boards.
