/*
 * lineage_idle.c -- long-running helper for the lineage edge cases (capture v2c)
 *
 * Every process this binary leaves behind idles in pause() forever, so it is
 * alive at dump time. Forked children never exec: they keep the parent's
 * mm->exe_file, anon_vma root and AT_RANDOM bytes, which is exactly the
 * fork-lineage evidence the sibling grouping is meant to see.
 *
 *   lineage_idle idle   PIDFILE            one idle process (writes its pid)
 *   lineage_idle fork   N PREFIX           parent + N forked children, all idle
 *                                          (PREFIX.parent.pid, PREFIX.child<i>.pid)
 *   lineage_idle orphan N PREFIX           as fork, but the parent exits once all
 *                                          children wrote their pidfile, so the
 *                                          children are reparented
 *   lineage_idle daemon PIDFILE            fork once; the child writes PIDFILE and
 *                                          idles, the parent exits (daemon style)
 *
 * Each process also keeps a small heap marker "memdiver-lineage pid <pid>".
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static char *heap_marker;

static void write_pidfile(const char *path)
{
    char tmp[4096];
    FILE *fh;

    snprintf(tmp, sizeof tmp, "%s.tmp", path);
    fh = fopen(tmp, "w");
    if (fh == NULL || fprintf(fh, "%ld\n", (long)getpid()) < 0 || fclose(fh) != 0) {
        perror(tmp);
        _exit(3);
    }
    if (rename(tmp, path) != 0) {
        perror(path);
        _exit(3);
    }
}

static void idle_forever(void)
{
    heap_marker = malloc(64);
    if (heap_marker != NULL)
        snprintf(heap_marker, 64, "memdiver-lineage pid %ld", (long)getpid());
    for (;;)
        pause();
}

/* Fork one child that writes PIDFILE and idles. The parent learns the child is
 * ready when the pipe reaches EOF (the child closes its end after the write). */
static pid_t spawn_idle_child(const char *pidfile, int *ready_fd)
{
    int fds[2];
    pid_t pid;

    if (pipe(fds) != 0) {
        perror("pipe");
        exit(2);
    }
    pid = fork();
    if (pid < 0) {
        perror("fork");
        exit(2);
    }
    if (pid == 0) {
        close(fds[0]);
        write_pidfile(pidfile);
        close(fds[1]);
        idle_forever();
    }
    close(fds[1]);
    *ready_fd = fds[0];
    return pid;
}

static void wait_ready(int fd)
{
    char buf;
    ssize_t n;

    do {
        n = read(fd, &buf, 1);
    } while (n < 0 && errno == EINTR);
    close(fd);
}

static void fork_children(int n, const char *prefix)
{
    char path[4096];
    int i, fd;

    for (i = 1; i <= n; i++) {
        snprintf(path, sizeof path, "%s.child%d.pid", prefix, i);
        spawn_idle_child(path, &fd);
        wait_ready(fd);
    }
}

static int usage(void)
{
    fprintf(stderr, "usage: lineage_idle idle PIDFILE | fork N PREFIX | "
                    "orphan N PREFIX | daemon PIDFILE\n");
    return 2;
}

int main(int argc, char **argv)
{
    char path[4096];
    int n, fd;

    if (argc == 3 && strcmp(argv[1], "idle") == 0) {
        write_pidfile(argv[2]);
        idle_forever();
    }
    if (argc == 3 && strcmp(argv[1], "daemon") == 0) {
        spawn_idle_child(argv[2], &fd);
        wait_ready(fd);
        return 0;
    }
    if (argc == 4 && (strcmp(argv[1], "fork") == 0 || strcmp(argv[1], "orphan") == 0)) {
        n = atoi(argv[2]);
        if (n < 1 || n > 64)
            return usage();
        snprintf(path, sizeof path, "%s.parent.pid", argv[3]);
        write_pidfile(path);
        fork_children(n, argv[3]);
        if (strcmp(argv[1], "orphan") == 0)
            return 0;
        idle_forever();
    }
    return usage();
}
