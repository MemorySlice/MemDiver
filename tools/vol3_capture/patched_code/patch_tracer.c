/*
 * patch_tracer.c -- plant a software breakpoint in another process (capture v2d, int3 case)
 *
 *   patch_tracer PID ADDR REPORT
 *
 * PTRACE_SEIZE + PTRACE_INTERRUPT the target, waitpid for the stop, read the
 * word at ADDR (PTRACE_PEEKTEXT), write it back with its lowest-addressed byte
 * set to 0xCC (PTRACE_POKETEXT; on a little-endian host that is the low byte),
 * PTRACE_CONT, write a one-line JSON report to REPORT (atomically), then stay
 * attached forever, blocked in waitpid(): any later stop of the target (a
 * signal) is continued with that signal, so the target keeps idling. The
 * tracer exits only when the target is gone. The breakpoint is never hit: the
 * target never calls the function at ADDR. POKETEXT on a private, read-only
 * file mapping makes the kernel break COW, so the target's page becomes an
 * anonymous copy that differs from the page cache in exactly one byte.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void write_report(const char *path, pid_t target, uintptr_t addr, unsigned long orig,
                         unsigned long patched)
{
    char tmp[4096];
    FILE *fh;

    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    fh = fopen(tmp, "w");
    if (fh == NULL) {
        perror(tmp);
        _exit(3);
    }
    fprintf(fh, "{\"tracer_pid\": %ld, \"target_pid\": %ld, \"breakpoint_va\": \"0x%lx\", "
                "\"original_word\": \"0x%016lx\", \"patched_word\": \"0x%016lx\", "
                "\"word_size\": %lu, \"patch_len\": 1, \"patch_hex\": \"cc\"}\n",
            (long)getpid(), (long)target, (unsigned long)addr, orig, patched,
            (unsigned long)sizeof(long));
    if (fclose(fh) != 0 || rename(tmp, path) != 0) {
        perror(path);
        _exit(3);
    }
}

static unsigned long with_int3(unsigned long word)
{
    unsigned char bytes[sizeof word];

    memcpy(bytes, &word, sizeof word);
    bytes[0] = 0xcc;   /* the byte at ADDR, whatever the endianness */
    memcpy(&word, bytes, sizeof word);
    return word;
}

/* Block in waitpid while the target lives; resume every stop, passing its signal on. */
static int stay_attached(pid_t target)
{
    int status, sig;

    for (;;) {
        if (waitpid(target, &status, __WALL) < 0) {
            if (errno == EINTR)
                continue;
            perror("waitpid");
            return 7;
        }
        if (WIFEXITED(status) || WIFSIGNALED(status))
            return 0;
        if (!WIFSTOPPED(status))
            continue;
        sig = WSTOPSIG(status);
        if ((status >> 16) == PTRACE_EVENT_STOP || sig == SIGTRAP)
            sig = 0;
        ptrace(PTRACE_CONT, target, NULL, (void *)(long)sig);
    }
}

int main(int argc, char **argv)
{
    pid_t target;
    uintptr_t addr;
    unsigned long orig, patched;
    int status;

    if (argc != 4) {
        fprintf(stderr, "usage: patch_tracer PID ADDR REPORT\n");
        return 2;
    }
    target = (pid_t)strtol(argv[1], NULL, 10);
    addr = (uintptr_t)strtoull(argv[2], NULL, 0);
    if (target <= 0 || addr == 0) {
        fprintf(stderr, "patch_tracer: bad PID or ADDR\n");
        return 2;
    }
    if (ptrace(PTRACE_SEIZE, target, NULL, NULL) != 0) {
        perror("PTRACE_SEIZE");
        return 4;
    }
    if (ptrace(PTRACE_INTERRUPT, target, NULL, NULL) != 0) {
        perror("PTRACE_INTERRUPT");
        return 4;
    }
    if (waitpid(target, &status, __WALL) != target || !WIFSTOPPED(status)) {
        perror("waitpid");
        return 4;
    }
    errno = 0;
    orig = (unsigned long)ptrace(PTRACE_PEEKTEXT, target, (void *)addr, NULL);
    if (errno != 0) {
        perror("PTRACE_PEEKTEXT");
        return 5;
    }
    patched = with_int3(orig);
    if (ptrace(PTRACE_POKETEXT, target, (void *)addr, (void *)patched) != 0) {
        perror("PTRACE_POKETEXT");
        return 5;
    }
    if (ptrace(PTRACE_CONT, target, NULL, NULL) != 0) {
        perror("PTRACE_CONT");
        return 6;
    }
    write_report(argv[3], target, addr, orig, patched);
    return stay_attached(target);
}
