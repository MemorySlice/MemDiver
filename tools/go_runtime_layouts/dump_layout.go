// Command dump_layout writes the runtime heap layout of a Go ELF binary as JSON.
// It reads struct layouts from DWARF and size-class tables from the ELF symbols.
// It uses GOROOT source for the 64-bit arena hint and some constants that DWARF
// can omit.
//
// Usage:
//
//	go run dump_layout.go [-goroot DIR] [-structs a,b] BINARY
//
// Use this tool to update the layouts for the MemDiver Go heap parser.
// The tool requires only the Go standard library. See README.md in this directory.
package main

import (
	"debug/buildinfo"
	"debug/dwarf"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// defaultStructs are the runtime types MemDiver's Go heap parser relies on.
var defaultStructs = []string{
	"runtime.mspan",
	"runtime.heapArena",
	"runtime.mheap",
	"runtime.gcBits",
	"runtime.mSpanStateBox",
	"runtime.spanClass",
	"runtime.mSpanList",
	"runtime.spanInlineMarkBits",
	// Runtime type metadata (moduledata, _type, itab, struct/pointer types):
	// the old runtime.* name up to the release that moved it to internal/abi.
	"runtime.moduledata",
	"runtime.bitvector",
	"runtime._type",
	"internal/abi.Type",
	"runtime.itab",
	"internal/abi.ITab",
	"runtime.structtype",
	"internal/abi.StructType",
	"runtime.structfield",
	"internal/abi.StructField",
	"runtime.ptrtype",
	"internal/abi.PtrType",
}

// tableSymbols maps a normalised table name to the symbols that held it
// across releases (runtime/sizeclasses.go up to 1.24, internal/runtime/gc
// from 1.25).
var tableSymbols = map[string][]string{
	"class_to_size":        {"runtime.class_to_size", "internal/runtime/gc.SizeClassToSize"},
	"class_to_allocnpages": {"runtime.class_to_allocnpages", "internal/runtime/gc.SizeClassToNPages"},
	"class_to_npages":      {"runtime.class_to_npages"},
}

// constantNames maps a normalised constant to its DWARF names by release.
var constantNames = map[string][]string{
	"page_size":                  {"runtime._PageSize", "runtime.pageSize", "internal/runtime/gc.PageSize"},
	"page_shift":                 {"runtime._PageShift", "runtime.pageShift", "internal/runtime/gc.PageShift"},
	"num_size_classes":           {"runtime._NumSizeClasses", "runtime.numSizeClasses", "internal/runtime/gc.NumSizeClasses"},
	"max_small_size":             {"runtime._MaxSmallSize", "runtime.maxSmallSize", "internal/runtime/gc.MaxSmallSize"},
	"heap_arena_bytes":           {"runtime.heapArenaBytes"},
	"log_heap_arena_bytes":       {"runtime.logHeapArenaBytes"},
	"pages_per_arena":            {"runtime.pagesPerArena"},
	"heap_addr_bits":             {"runtime.heapAddrBits"},
	"min_size_for_malloc_header": {"runtime.minSizeForMallocHeader", "internal/runtime/gc.MinSizeForMallocHeader"},
	"malloc_header_size":         {"runtime.mallocHeaderSize", "internal/runtime/gc.MallocHeaderSize"},
	"span_state_dead":            {"runtime.mSpanDead"},
	"span_state_in_use":          {"runtime.mSpanInUse"},
	"span_state_manual":          {"runtime.mSpanManual"},
}

// sourceConstants lists, per normalised constant, the Go source identifiers
// tried in GOROOT when DWARF carries no value (a plain `name = <int>` line).
var sourceConstants = map[string][]string{
	"page_shift":       {"_PageShift", "PageShift"},
	"num_size_classes": {"_NumSizeClasses", "NumSizeClasses"},
	"max_small_size":   {"_MaxSmallSize", "MaxSmallSize"},
}

// Field records one struct member. Offset and size are in bytes.
type Field struct {
	Name   string `json:"name"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	Type   string `json:"type"`
}

// Struct records a type layout and its total size in bytes.
type Struct struct {
	Size   int64   `json:"size"`
	Fields []Field `json:"fields"`
}

// ArenaHint is the 64-bit `mallocinit` hint rule for one GOOS/GOARCH:
// hint(i) = i<<Shift | Low, for i in 0..MaxIndex.
type ArenaHint struct {
	Shift    int    `json:"shift"`
	Low      uint64 `json:"low"`
	MaxIndex int    `json:"max_index"`
	Case     string `json:"case"`
}

// Layout records the runtime format for one Go version and target.
type Layout struct {
	GoVersion       string              `json:"go_version"`
	GoExperiment    string              `json:"goexperiment"`
	GOOS            string              `json:"goos"`
	GOARCH          string              `json:"goarch"`
	PtrSize         int                 `json:"ptr_size"`
	ByteOrder       string              `json:"byte_order"`
	Structs         map[string]*Struct  `json:"structs"`
	Tables          map[string][]uint64 `json:"tables"`
	TableSymbols    map[string]string   `json:"table_symbols"`
	Constants       map[string]int64    `json:"constants"`
	ConstantSources map[string]string   `json:"constant_sources"`
	ArenaHint       *ArenaHint          `json:"arena_hint"`
	Experiments     map[string]bool     `json:"experiments"`
	PclntabMagic    uint32              `json:"pclntab_magic"`
}

func main() {
	goroot := flag.String("goroot", "", "GOROOT of the toolchain that built BINARY (source fallbacks, arena hint)")
	structs := flag.String("structs", strings.Join(defaultStructs, ","), "comma-separated struct names")
	flag.Parse()
	if flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: dump_layout [-goroot DIR] [-structs a,b] BINARY")
		os.Exit(2)
	}
	layout, err := dump(flag.Arg(0), *goroot, strings.Split(*structs, ","))
	if err != nil {
		fmt.Fprintln(os.Stderr, "dump_layout:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(layout); err != nil {
		fmt.Fprintln(os.Stderr, "dump_layout:", err)
		os.Exit(1)
	}
}

func dump(path, goroot string, wanted []string) (*Layout, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d, err := f.DWARF()
	if err != nil {
		return nil, fmt.Errorf("no DWARF (built with -s -w?): %w", err)
	}
	layout := newLayout(f)
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("no Go build info: %w", err)
	}
	layout.GoVersion, layout.GoExperiment = info.GoVersion, buildSetting(info, "GOEXPERIMENT")
	index, err := indexDWARF(d, wanted)
	if err != nil {
		return nil, err
	}
	layout.Structs = index.structs
	layout.Constants, layout.ConstantSources = resolveConstants(index.constants, goroot)
	if layout.Tables, layout.TableSymbols, err = readTables(f, index.arrays); err != nil {
		return nil, err
	}
	layout.Experiments = experiments(index, baselineExperiments(goroot), layout.GoExperiment)
	if layout.PclntabMagic, err = pclntabMagic(f); err != nil {
		return nil, err
	}
	if goroot != "" {
		layout.ArenaHint, err = arenaHint(goroot, layout.GOOS, layout.GOARCH)
	}
	return layout, err
}

func newLayout(f *elf.File) *Layout {
	order := "little"
	if f.ByteOrder == binary.BigEndian {
		order = "big"
	}
	ptr := 8
	if f.Class == elf.ELFCLASS32 {
		ptr = 4
	}
	return &Layout{GOOS: elfGOOS(f), GOARCH: elfGOARCH(f.Machine), PtrSize: ptr, ByteOrder: order}
}

func elfGOOS(f *elf.File) string {
	if f.OSABI == elf.ELFOSABI_FREEBSD {
		return "freebsd"
	}
	return "linux"
}

func elfGOARCH(m elf.Machine) string {
	switch m {
	case elf.EM_X86_64:
		return "amd64"
	case elf.EM_AARCH64:
		return "arm64"
	case elf.EM_386:
		return "386"
	case elf.EM_ARM:
		return "arm"
	case elf.EM_RISCV:
		return "riscv64"
	case elf.EM_PPC64:
		return "ppc64le"
	case elf.EM_S390:
		return "s390x"
	}
	return strings.ToLower(m.String())
}

func buildSetting(info *buildinfo.BuildInfo, key string) string {
	for _, s := range info.Settings {
		if s.Key == key {
			return s.Value
		}
	}
	return ""
}

// -- DWARF -------------------------------------------------------------------

type dwarfIndex struct {
	structs   map[string]*Struct
	constants map[string]int64
	arrays    map[string]arrayType // variable name -> array element layout
}

type arrayType struct {
	count    int64
	elemSize int64
}

func indexDWARF(d *dwarf.Data, wanted []string) (*dwarfIndex, error) {
	want := map[string]bool{}
	for _, w := range wanted {
		want[strings.TrimSpace(w)] = true
	}
	idx := &dwarfIndex{structs: map[string]*Struct{}, constants: map[string]int64{}, arrays: map[string]arrayType{}}
	r := d.Reader()
	for {
		e, err := r.Next()
		if err != nil {
			return nil, err
		}
		if e == nil {
			return idx, nil
		}
		name, _ := e.Val(dwarf.AttrName).(string)
		if err := idx.visit(d, e, name, want); err != nil {
			return nil, err
		}
	}
}

func (idx *dwarfIndex) visit(d *dwarf.Data, e *dwarf.Entry, name string, want map[string]bool) error {
	switch e.Tag {
	case dwarf.TagStructType:
		if want[name] && idx.structs[name] == nil {
			return idx.addStruct(d, e, name)
		}
	case dwarf.TagConstant:
		if v, ok := constValue(e); ok {
			idx.constants[name] = v
		}
	case dwarf.TagVariable:
		if isTableSymbol(name) {
			idx.addArray(d, e, name)
		}
	}
	return nil
}

func (idx *dwarfIndex) addStruct(d *dwarf.Data, e *dwarf.Entry, name string) error {
	t, err := d.Type(e.Offset)
	if err != nil {
		return err
	}
	st, ok := t.(*dwarf.StructType)
	if !ok {
		return fmt.Errorf("%s: not a struct", name)
	}
	out := &Struct{Size: st.ByteSize, Fields: []Field{}}
	for _, f := range st.Field {
		out.Fields = append(out.Fields, Field{Name: f.Name, Offset: f.ByteOffset, Size: f.Type.Size(), Type: f.Type.String()})
	}
	idx.structs[name] = out
	return nil
}

func (idx *dwarfIndex) addArray(d *dwarf.Data, e *dwarf.Entry, name string) {
	off, ok := e.Val(dwarf.AttrType).(dwarf.Offset)
	if !ok {
		return
	}
	t, err := d.Type(off)
	if err != nil {
		return
	}
	if at, ok := t.(*dwarf.ArrayType); ok {
		idx.arrays[name] = arrayType{count: at.Count, elemSize: at.Type.Size()}
	}
}

func constValue(e *dwarf.Entry) (int64, bool) {
	switch v := e.Val(dwarf.AttrConstValue).(type) {
	case int64:
		return v, true
	case uint64:
		return int64(v), true
	}
	return 0, false
}

func isTableSymbol(name string) bool {
	for _, names := range tableSymbols {
		for _, n := range names {
			if n == name {
				return true
			}
		}
	}
	return false
}

// experiments reports the build features the heap layout depends on. Green
// tea and allocation headers are read off the binary itself (DWARF); the
// randomized heap base leaves no DWARF trace, so it is the toolchain's
// baseline (internal/buildcfg/exp.go) adjusted by the binary's recorded
// GOEXPERIMENT setting.
func experiments(idx *dwarfIndex, baseline map[string]bool, goexperiment string) map[string]bool {
	marks, ok := idx.structs["runtime.spanInlineMarkBits"]
	enabled := applyGoExperiment(baseline, goexperiment)
	return map[string]bool{
		// green tea GC reserves a non-empty spanInlineMarkBits per small span.
		"greenteagc": ok && marks.Size > 0,
		// allocation headers introduced minSizeForMallocHeader (Go 1.22).
		"allocheaders":       hasConstant(idx.constants, "min_size_for_malloc_header"),
		"randomizedheapbase": enabled["randomizedheapbase64"],
	}
}

var baselineFlag = regexp.MustCompile(`(?m)^\s*(\w+):\s*true,\s*$`)

// baselineExperiments are the experiments a toolchain enables by default
// (the literal `Name: true,` entries of buildcfg's baseline block).
func baselineExperiments(goroot string) map[string]bool {
	out := map[string]bool{}
	if goroot == "" {
		return out
	}
	src, err := os.ReadFile(filepath.Join(goroot, "src", "internal", "buildcfg", "exp.go"))
	if err != nil {
		return out
	}
	text := string(src)
	start := strings.Index(text, "baseline := goexperiment.Flags{")
	if start < 0 {
		return out
	}
	block := text[start:]
	if end := strings.Index(block, "\n\t}"); end > 0 {
		block = block[:end]
	}
	for _, m := range baselineFlag.FindAllStringSubmatch(block, -1) {
		out[strings.ToLower(m[1])] = true
	}
	return out
}

func applyGoExperiment(baseline map[string]bool, goexperiment string) map[string]bool {
	out := map[string]bool{}
	for k, v := range baseline {
		out[k] = v
	}
	for _, name := range strings.Split(goexperiment, ",") {
		name = strings.ToLower(strings.TrimSpace(name))
		if strings.HasPrefix(name, "no") {
			out[strings.TrimPrefix(name, "no")] = false
		} else if name != "" {
			out[name] = true
		}
	}
	return out
}

func hasConstant(consts map[string]int64, key string) bool {
	return firstPresent(consts, constantNames[key]) != ""
}

func firstPresent(consts map[string]int64, names []string) string {
	for _, n := range names {
		if _, ok := consts[n]; ok {
			return n
		}
	}
	return ""
}

// -- constants -----------------------------------------------------------------

func resolveConstants(dwarfConsts map[string]int64, goroot string) (map[string]int64, map[string]string) {
	values, sources := map[string]int64{}, map[string]string{}
	for key, names := range constantNames {
		if n := firstPresent(dwarfConsts, names); n != "" {
			values[key], sources[key] = dwarfConsts[n], "dwarf:"+n
		}
	}
	if goroot != "" {
		fillFromSource(values, sources, goroot)
	}
	derive(values, sources)
	return values, sources
}

func fillFromSource(values map[string]int64, sources map[string]string, goroot string) {
	files := sourceFiles(goroot)
	for key, idents := range sourceConstants {
		if _, ok := values[key]; ok {
			continue
		}
		for _, ident := range idents {
			if v, file, ok := sourceInt(files, ident); ok {
				values[key], sources[key] = v, "source:"+file+":"+ident
				break
			}
		}
	}
}

func derive(values map[string]int64, sources map[string]string) {
	if _, ok := values["page_size"]; !ok {
		if s, ok := values["page_shift"]; ok {
			values["page_size"], sources["page_size"] = 1<<s, "derived:1<<page_shift"
		}
	}
	if _, ok := values["heap_arena_bytes"]; !ok {
		if s, ok := values["log_heap_arena_bytes"]; ok {
			values["heap_arena_bytes"], sources["heap_arena_bytes"] = 1<<s, "derived:1<<log_heap_arena_bytes"
		}
	}
}

func sourceFiles(goroot string) []string {
	var out []string
	for _, rel := range []string{"src/runtime/sizeclasses.go", "src/internal/runtime/gc/sizeclasses.go", "src/runtime/malloc.go"} {
		p := filepath.Join(goroot, rel)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func sourceInt(files []string, ident string) (int64, string, bool) {
	re := regexp.MustCompile(`(?m)^\s*` + regexp.QuoteMeta(ident) + `\s*=\s*(\d+)\s*$`)
	for _, p := range files {
		src, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if m := re.FindSubmatch(src); m != nil {
			v, err := strconv.ParseInt(string(m[1]), 10, 64)
			if err == nil {
				return v, filepath.Base(p), true
			}
		}
	}
	return 0, "", false
}

// -- size-class tables ---------------------------------------------------------

func readTables(f *elf.File, arrays map[string]arrayType) (map[string][]uint64, map[string]string, error) {
	syms, err := f.Symbols()
	if err != nil {
		return nil, nil, fmt.Errorf("no symbol table: %w", err)
	}
	byName := map[string]elf.Symbol{}
	for _, s := range syms {
		byName[s.Name] = s
	}
	tables, used := map[string][]uint64{}, map[string]string{}
	for key, names := range tableSymbols {
		for _, n := range names {
			s, ok := byName[n]
			if !ok {
				continue
			}
			vals, err := readTable(f, s, arrays[n])
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", n, err)
			}
			tables[key], used[key] = vals, n
			break
		}
	}
	if _, ok := tables["class_to_size"]; !ok {
		return nil, nil, errors.New("size-class table symbol not found")
	}
	return tables, used, nil
}

func readTable(f *elf.File, s elf.Symbol, at arrayType) ([]uint64, error) {
	if int(s.Section) >= len(f.Sections) {
		return nil, errors.New("symbol has no section")
	}
	sec := f.Sections[s.Section]
	data, err := sec.Data()
	if err != nil {
		return nil, err
	}
	start := s.Value - sec.Addr
	if start+s.Size > uint64(len(data)) {
		return nil, errors.New("symbol outside its section data")
	}
	width := elemWidth(s, at)
	return decodeInts(data[start:start+s.Size], width, f.ByteOrder)
}

func elemWidth(s elf.Symbol, at arrayType) int {
	if at.elemSize > 0 {
		return int(at.elemSize)
	}
	if strings.HasSuffix(s.Name, "size") || strings.HasSuffix(s.Name, "Size") {
		return 2
	}
	return 1
}

func decodeInts(raw []byte, width int, order binary.ByteOrder) ([]uint64, error) {
	if width <= 0 || len(raw)%width != 0 {
		return nil, fmt.Errorf("table of %d bytes is not a multiple of %d", len(raw), width)
	}
	out := make([]uint64, 0, len(raw)/width)
	for i := 0; i < len(raw); i += width {
		out = append(out, readUint(raw[i:i+width], order))
	}
	return out, nil
}

func readUint(b []byte, order binary.ByteOrder) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(order.Uint16(b))
	case 4:
		return uint64(order.Uint32(b))
	}
	return order.Uint64(b)
}

// -- arena hint (runtime/malloc.go mallocinit) ---------------------------------

var (
	hintLoop = regexp.MustCompile(`for i := (0x[0-9a-fA-F]+|\d+); i >= 0; i--`)
	hintCase = regexp.MustCompile(`^\s*(case (.*)|default):\s*$`)
	hintExpr = regexp.MustCompile(`p = uintptr\(i\)<<(\d+) \| uintptrMask&\((0x[0-9a-fA-F]+)<<(\d+)\)`)
	condTerm = regexp.MustCompile(`^(GOARCH|GOOS) == "([^"]+)"$`)
)

func arenaHint(goroot, goos, goarch string) (*ArenaHint, error) {
	src, err := os.ReadFile(filepath.Join(goroot, "src", "runtime", "malloc.go"))
	if err != nil {
		return nil, err
	}
	text := string(src)
	loc := hintLoop.FindStringSubmatchIndex(text)
	if loc == nil {
		return nil, errors.New("malloc.go: arena hint loop not found")
	}
	maxIndex, _ := strconv.ParseInt(text[loc[2]:loc[3]], 0, 64)
	hint, err := matchHintCase(strings.Split(text[loc[1]:], "\n"), goos, goarch)
	if err != nil {
		return nil, err
	}
	hint.MaxIndex = int(maxIndex)
	return hint, nil
}

// matchHintCase walks the hint switch and returns the first case that holds
// for a default (non-race, no-experiment) build of goos/goarch.
func matchHintCase(lines []string, goos, goarch string) (*ArenaHint, error) {
	current, active := "", false
	for _, line := range lines {
		if m := hintCase.FindStringSubmatch(line); m != nil {
			current, active = strings.TrimSpace(m[1]), m[1] == "default" || evalCond(m[2], goos, goarch)
			continue
		}
		if !active {
			continue
		}
		if m := hintExpr.FindStringSubmatch(line); m != nil {
			return buildHint(m, current)
		}
		if strings.TrimSpace(line) == "}" && current == "default" {
			break
		}
	}
	return nil, fmt.Errorf("malloc.go: no arena hint case for %s/%s", goos, goarch)
}

func buildHint(m []string, current string) (*ArenaHint, error) {
	shift, err1 := strconv.Atoi(m[1])
	low, err2 := strconv.ParseUint(m[2], 0, 64)
	lowShift, err3 := strconv.Atoi(m[3])
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	return &ArenaHint{Shift: shift, Low: low << lowShift, Case: current}, nil
}

// evalCond evaluates a `case` condition made of GOARCH/GOOS equality terms
// joined by && and ||; any other term (raceenabled, vmaSize, experiments)
// is false in a default build.
func evalCond(cond, goos, goarch string) bool {
	for _, alt := range strings.Split(cond, "||") {
		if allTermsHold(strings.Split(alt, "&&"), goos, goarch) {
			return true
		}
	}
	return false
}

func allTermsHold(terms []string, goos, goarch string) bool {
	for _, term := range terms {
		m := condTerm.FindStringSubmatch(strings.TrimSpace(term))
		if m == nil {
			return false
		}
		if (m[1] == "GOARCH" && m[2] != goarch) || (m[1] == "GOOS" && m[2] != goos) {
			return false
		}
	}
	return true
}

// pclntabMagic is the version word at the start of .gopclntab (runtime.pcHeader.magic),
// which a symbol-free reader matches to find the module's pcHeader in memory.
func pclntabMagic(f *elf.File) (uint32, error) {
	sec := f.Section(".gopclntab")
	if sec == nil {
		return 0, fmt.Errorf("no .gopclntab section")
	}
	head := make([]byte, 4)
	if _, err := sec.ReadAt(head, 0); err != nil {
		return 0, fmt.Errorf(".gopclntab: %w", err)
	}
	return f.ByteOrder.Uint32(head), nil
}
