/* LD_PRELOAD shim: a fake fanotify for binaries that cannot hold
 * CAP_SYS_ADMIN. fanotify_init returns an eventfd (never readable, so an
 * event loop blocks politely); fanotify_mark returns 0. Both record their
 * arguments to $FAKE_FANOTIFY_LOG so a harness can read which groups and
 * masks each binary asked for. FAKE_FANOTIFY=eperm reproduces the rootless
 * kernel; FAKE_FANOTIFY=einval reproduces the kernel's refusal of a single group.
 * Works for the C scanner and for the Rust crate (libc::fanotify_init goes
 * through the same PLT symbol). */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/fanotify.h>
#include <unistd.h>

static void note(const char *line) {
    const char *path = getenv("FAKE_FANOTIFY_LOG");
    if (!path) return;
    FILE *f = fopen(path, "a");
    if (!f) return;
    fputs(line, f);
    fputc('\n', f);
    fclose(f);
}

int fanotify_init(unsigned int flags, unsigned int event_f_flags) {
    char line[128];
    const char *mode = getenv("FAKE_FANOTIFY");
    snprintf(line, sizeof line, "init flags=0x%x event_f_flags=0x%x", flags, event_f_flags);
    note(line);
    if (mode && strcmp(mode, "eperm") == 0) { errno = EPERM; return -1; }
    if (mode && strcmp(mode, "einval") == 0) { errno = EINVAL; return -1; }
    const int directory = (flags & FAN_REPORT_DFID_NAME) == FAN_REPORT_DFID_NAME;
    const char *failed = getenv("FAKE_FANOTIFY_FAIL_GROUP");
    if (failed && strcmp(failed, directory ? "directory" : "content") == 0) {
        errno = EACCES;
        return -1;
    }
    /* Independent controller channels are opt-in. Retain the original C
     * fixture's single inherited descriptor when neither role is supplied. */
    const char *role_fd = getenv(directory ? "FAKE_FANOTIFY_DIRECTORY_FD"
                                          : "FAKE_FANOTIFY_CONTENT_FD");
    if (role_fd) {
        int fd = dup(atoi(role_fd));
        if (fd >= 0) {
            if (flags & FAN_NONBLOCK) fcntl(fd, F_SETFL, O_NONBLOCK);
            if (flags & FAN_CLOEXEC) fcntl(fd, F_SETFD, FD_CLOEXEC);
        }
        return fd;
    }
    /* The controller supplies actual fanotify metadata and reads permission
     * responses over this inherited socket. No scanner functions are replaced. */
    const char *inherited = getenv("FAKE_FANOTIFY_FD");
    if (inherited) return dup(atoi(inherited));
    return eventfd(0, EFD_CLOEXEC | ((flags & FAN_NONBLOCK) ? EFD_NONBLOCK : 0));
}

int fanotify_mark(int fd, unsigned int flags, uint64_t mask, int dirfd, const char *pathname) {
    char line[512];
    (void)fd; (void)dirfd;
    snprintf(line, sizeof line, "mark flags=0x%x mask=0x%llx path=%s", flags,
             (unsigned long long)mask, pathname ? pathname : "(null)");
    note(line);
    return 0;
}
