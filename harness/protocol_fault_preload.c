/* Test-only faults at libc/libcurl boundaries. No scanner symbol is replaced.
 * Arm only the thread returning from the fourth successful curl connection:
 * three startup PINGs precede the single scan worker. Each selected operation
 * fails once and writes a receipt using raw syscalls (safe even in malloc).
 * KIND:ORDINAL counts matching calls after arming, never startup allocations.
 * This fixture targets the coverage build's Linux/glibc ABI. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static _Thread_local int armed;
static _Atomic unsigned int connections;
static _Atomic unsigned int selected_calls;

static int inject(const char *kind)
{
    if (!armed) return 0;
    const char *selection = getenv("CLAMONACC_PROTOCOL_FAULT");
    size_t length = strlen(kind);
    if (!selection || strncmp(selection, kind, length) || selection[length] != ':')
        return 0;
    unsigned int ordinal = atomic_fetch_add(&selected_calls, 1) + 1;
    if (ordinal != strtoul(selection + length + 1, NULL, 10)) return 0;
    const char *path = getenv("CLAMONACC_PROTOCOL_FAULT_LOG");
    if (path) {
        int fd = syscall(SYS_openat, AT_FDCWD, path, O_WRONLY | O_CREAT | O_APPEND, 0600);
        if (fd >= 0) {
            syscall(SYS_write, fd, selection, strlen(selection));
            syscall(SYS_write, fd, "\n", 1);
            syscall(SYS_close, fd);
        }
    }
    return 1;
}

int curl_easy_perform(void *curl)
{
    int (*real_call)(void *) = dlsym(RTLD_NEXT, "curl_easy_perform");
    int result = real_call(curl);
    if (!result && atomic_fetch_add(&connections, 1) + 1 >= 4) armed = 1;
    return result;
}

/* __libc_malloc avoids recursive dlsym allocation during loader startup. */
extern void *__libc_malloc(size_t);
void *malloc(size_t length)
{
    if (inject("malloc")) {
        errno = ENOMEM;
        return NULL;
    }
    return __libc_malloc(length);
}

int fstat(int fd, struct stat *status)
{
    if (inject("fstat")) {
        errno = EBADF;
        return -1;
    }
    int (*real_call)(int, struct stat *) = dlsym(RTLD_NEXT, "fstat");
    return real_call(fd, status);
}

int open(const char *path, int flags, ...)
{
    if (inject("open")) {
        errno = EACCES;
        return -1;
    }
    mode_t mode = 0;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list args;
        va_start(args, flags);
        mode = va_arg(args, mode_t);
        va_end(args);
    }
    int (*real_call)(const char *, int, ...) = dlsym(RTLD_NEXT, "open");
    return real_call(path, flags, mode);
}

ssize_t read(int fd, void *buffer, size_t length)
{
    if (inject("read")) {
        errno = EIO;
        return -1;
    }
    if (inject("read-eof")) return 0;
    ssize_t (*real_call)(int, void *, size_t) = dlsym(RTLD_NEXT, "read");
    return real_call(fd, buffer, length);
}

int curl_easy_send(void *curl, const void *buffer, size_t length, size_t *sent)
{
    if (inject("curl-send")) {
        *sent = 0;
        errno = EPIPE;
        return 55; /* CURLE_SEND_ERROR */
    }
    int (*real_call)(void *, const void *, size_t, size_t *) =
        dlsym(RTLD_NEXT, "curl_easy_send");
    return real_call(curl, buffer, length, sent);
}

ssize_t send(int fd, const void *buffer, size_t length, int flags)
{
    if (inject("fd-send")) {
        errno = EPIPE;
        return -1;
    }
    ssize_t (*real_call)(int, const void *, size_t, int) = dlsym(RTLD_NEXT, "send");
    return real_call(fd, buffer, length, flags);
}

ssize_t sendmsg(int fd, const struct msghdr *message, int flags)
{
    if (inject("sendmsg")) {
        errno = EIO;
        return -1;
    }
    ssize_t (*real_call)(int, const struct msghdr *, int) = dlsym(RTLD_NEXT, "sendmsg");
    return real_call(fd, message, flags);
}
