/* Test-only: answer the scanner's read of /proc/sys/fs/inotify/max_user_watches
 * from the file named by $FAKE_MAX_USER_WATCHES. Every other path opens
 * normally, and no scanner function is replaced.
 *
 * Why a shim: a container often mounts /proc/sys read-only and refuses user and
 * mount namespaces, so no test can change the sysctl itself. The shim changes
 * only the text the kernel would report. inotif.c:150-161 reads at most 7 bytes
 * of that text and parses them with strtol. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

static const char *redirect(const char *path)
{
    const char *fake = getenv("FAKE_MAX_USER_WATCHES");
    if (fake && path && strcmp(path, "/proc/sys/fs/inotify/max_user_watches") == 0) return fake;
    return path;
}

#define FORWARD(name)                                                    \
    int name(const char *path, int flags, ...)                           \
    {                                                                    \
        mode_t mode = 0;                                                 \
        if (flags & (O_CREAT | O_TMPFILE)) {                             \
            va_list ap;                                                  \
            va_start(ap, flags);                                         \
            mode = va_arg(ap, mode_t);                                   \
            va_end(ap);                                                  \
        }                                                                \
        int (*real_call)(const char *, int, ...) = dlsym(RTLD_NEXT, #name); \
        return real_call(redirect(path), flags, mode);                   \
    }

FORWARD(open)
FORWARD(open64)
