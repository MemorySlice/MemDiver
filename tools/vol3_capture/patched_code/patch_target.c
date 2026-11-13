/*
 * patch_target.c -- one binary, run three times, for the code-patch cases (capture v2d)
 *
 *   patch_target hook REPORT   patch its own .text: make the page holding
 *                              patch_me() writable (mprotect RW), overwrite the
 *                              first bytes of patch_me() with a branch to
 *                              hook_impl() (x86_64: 5-byte `jmp rel32`, aarch64:
 *                              4-byte `b imm26`), restore PROT_READ|PROT_EXEC
 *   patch_target idle REPORT   change nothing (the int3 case attaches
 *                              patch_tracer.c to this one; the control is left alone)
 *
 * Every mode touches both patch pages (so they are mapped and present), writes
 * a one-line JSON report to REPORT (atomically, via REPORT.tmp + rename), then
 * idles in pause() forever so it is alive at dump time. patch_me() and
 * bp_target() are never called. Each of patch_me(), bp_target() and
 * hook_impl() is page-aligned, so every patch site owns its page.
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define PAGE_SZ 4096UL
#define ORIG_LEN 16

volatile int memdiver_patch_sink;

__attribute__((noinline, used, aligned(4096))) int patch_me(int x)
{
    memdiver_patch_sink += x;
    return memdiver_patch_sink * 3 + 0x11;
}

__attribute__((noinline, used, aligned(4096))) int bp_target(int x)
{
    memdiver_patch_sink ^= x;
    return memdiver_patch_sink * 5 + 0x22;
}

__attribute__((noinline, used, aligned(4096))) int hook_impl(int x)
{
    memdiver_patch_sink -= x;
    return memdiver_patch_sink * 7 + 0x33;
}

static uintptr_t addr_of(int (*fn)(int))
{
    return (uintptr_t)fn;
}

static void hex_of(const unsigned char *buf, size_t len, char *out)
{
    size_t i;

    for (i = 0; i < len; i++)
        sprintf(out + 2 * i, "%02x", buf[i]);
    out[2 * len] = '\0';
}

static void read_bytes(uintptr_t addr, unsigned char *out, size_t len)
{
    const volatile unsigned char *p = (const volatile unsigned char *)addr;
    size_t i;

    for (i = 0; i < len; i++)
        out[i] = p[i];
}

/* Build the branch patch_me -> hook_impl; returns its length (0 = unsupported arch). */
static size_t build_patch(uintptr_t from, uintptr_t to, unsigned char *out)
{
#if defined(__x86_64__) || defined(__i386__)
    int32_t rel = (int32_t)((intptr_t)to - (intptr_t)(from + 5));

    out[0] = 0xe9;
    memcpy(out + 1, &rel, sizeof rel);
    return 5;
#elif defined(__aarch64__)
    uint32_t insn = 0x14000000u | ((uint32_t)(((intptr_t)to - (intptr_t)from) >> 2) & 0x03ffffffu);

    memcpy(out, &insn, sizeof insn);
    return 4;
#else
    (void)from;
    (void)to;
    (void)out;
    return 0;
#endif
}

static int apply_patch(uintptr_t site, const unsigned char *patch, size_t len)
{
    void *page = (void *)(site & ~(PAGE_SZ - 1));

    if (mprotect(page, PAGE_SZ, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect RW");
        return -1;
    }
    memcpy((void *)site, patch, len);
    __builtin___clear_cache((char *)site, (char *)site + len);
    if (mprotect(page, PAGE_SZ, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect RX");
        return -1;
    }
    return 0;
}

static void write_report(const char *path, const char *mode, const char *orig_hex,
                         const char *patch_hex, size_t patch_len)
{
    char tmp[4096];
    FILE *fh;

    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    fh = fopen(tmp, "w");
    if (fh == NULL) {
        perror(tmp);
        _exit(3);
    }
    fprintf(fh, "{\"pid\": %ld, \"mode\": \"%s\", \"page_size\": %ld, "
                "\"patch_me\": \"0x%lx\", \"bp_target\": \"0x%lx\", \"hook_impl\": \"0x%lx\", "
                "\"patch_me_orig_hex\": \"%s\", \"patched\": %s, \"patch_len\": %lu, "
                "\"patch_hex\": \"%s\"}\n",
            (long)getpid(), mode, sysconf(_SC_PAGESIZE),
            (unsigned long)addr_of(patch_me), (unsigned long)addr_of(bp_target),
            (unsigned long)addr_of(hook_impl), orig_hex, patch_len ? "true" : "false",
            (unsigned long)patch_len, patch_hex);
    if (fclose(fh) != 0 || rename(tmp, path) != 0) {
        perror(path);
        _exit(3);
    }
}

static int usage(void)
{
    fprintf(stderr, "usage: patch_target hook|idle REPORT\n");
    return 2;
}

int main(int argc, char **argv)
{
    unsigned char orig[ORIG_LEN], patch[8], scratch[ORIG_LEN];
    char orig_hex[2 * ORIG_LEN + 1], patch_hex[2 * sizeof patch + 1] = "";
    size_t patch_len = 0;
    int hook;

    if (argc != 3)
        return usage();
    hook = strcmp(argv[1], "hook") == 0;
    if (!hook && strcmp(argv[1], "idle") != 0)
        return usage();
    /* Touch both patch pages so they are mapped and present at dump time. */
    read_bytes(addr_of(patch_me), orig, ORIG_LEN);
    read_bytes(addr_of(bp_target), scratch, ORIG_LEN);
    hex_of(orig, ORIG_LEN, orig_hex);
    if (hook) {
        patch_len = build_patch(addr_of(patch_me), addr_of(hook_impl), patch);
        if (patch_len == 0) {
            fprintf(stderr, "patch_target: no branch encoding for this architecture\n");
            return 4;
        }
        if (apply_patch(addr_of(patch_me), patch, patch_len) != 0)
            return 5;
        hex_of(patch, patch_len, patch_hex);
    }
    write_report(argv[2], argv[1], orig_hex, patch_hex, patch_len);
    for (;;)
        pause();
}
