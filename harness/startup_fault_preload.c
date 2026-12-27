/* Test-only failures at shared-library / OS boundaries. No scanner functions
 * are substituted. Each selected call fails once, recording proof of injection.
 * Thread ordinals count only the initial thread: queue-worker scheduling must
 * not change which main-thread startup operation fails. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static pthread_t initial_thread;

__attribute__((constructor)) static void remember_initial_thread(void)
{
    initial_thread = pthread_self();
}

static int fail_call(const char *kind, unsigned int *calls)
{
    const char *selection = getenv("CLAMONACC_STARTUP_FAULT");
    size_t length = strlen(kind);
    if (!selection || strncmp(selection, kind, length) || selection[length] != ':')
        return 0;
    if (!pthread_equal(initial_thread, pthread_self())) return 0;
    if (++*calls != strtoul(selection + length + 1, NULL, 10)) return 0;
    const char *path = getenv("CLAMONACC_STARTUP_FAULT_LOG");
    if (path) {
        FILE *log = fopen(path, "a");
        if (log) {
            fprintf(log, "%s:%u\n", kind, *calls);
            fclose(log);
        }
    }
    return 1;
}

/* libcurl's public ABI returns an enum (int); CURLE_FAILED_INIT is 2.
 * Avoid requiring its development headers just to drive a prebuilt scanner. */
int curl_global_init(long flags)
{
    static unsigned int calls;
    if (fail_call("curl-global", &calls)) return 2;
    int (*real_call)(long) = dlsym(RTLD_NEXT, "curl_global_init");
    return real_call(flags);
}

pid_t fork(void)
{
    static unsigned int calls;
    if (fail_call("fork", &calls)) {
        errno = EAGAIN;
        return -1;
    }
    pid_t (*real_call)(void) = dlsym(RTLD_NEXT, "fork");
    return real_call();
}

int pthread_attr_init(pthread_attr_t *attributes)
{
    static unsigned int calls;
    if (fail_call("thread-attr", &calls)) return ENOMEM;
    int (*real_call)(pthread_attr_t *) = dlsym(RTLD_NEXT, "pthread_attr_init");
    return real_call(attributes);
}

int pthread_create(pthread_t *thread, const pthread_attr_t *attributes,
                   void *(*entry)(void *), void *argument)
{
    static unsigned int calls;
    if (fail_call("thread-create", &calls)) return EAGAIN;
    int (*real_call)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *) =
        dlsym(RTLD_NEXT, "pthread_create");
    return real_call(thread, attributes, entry, argument);
}

int connect(int descriptor, const struct sockaddr *address, socklen_t length)
{
    static unsigned int calls;
    if (address && address->sa_family == AF_UNIX && fail_call("connect", &calls)) {
        errno = ECONNREFUSED;
        return -1;
    }
    int (*real_call)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "connect");
    return real_call(descriptor, address, length);
}
