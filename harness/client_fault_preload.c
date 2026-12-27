/* Test-only libcurl boundary faults; no scanner functions are replaced.
 * Select KIND:ORDINAL in CLAMONACC_CLIENT_FAULT. Only matching calls count,
 * across the main thread and the scanner's single worker. Each fault fires
 * once and writes a receipt, so assertions cannot pass on an uninjected run.
 *
 * Use libcurl's stable public ABI without requiring development headers:
 * CURL is opaque, CURLcode/CURLoption are int enums. The scanner uses only
 * long options (<10000) and object-pointer options (10000..19999). */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail_call(const char *kind, _Atomic unsigned int *calls)
{
    const char *selection = getenv("CLAMONACC_CLIENT_FAULT");
    size_t length = strlen(kind);
    if (!selection || strncmp(selection, kind, length) || selection[length] != ':')
        return 0;
    unsigned int ordinal = atomic_fetch_add(calls, 1) + 1;
    if (ordinal != strtoul(selection + length + 1, NULL, 10)) return 0;
    const char *path = getenv("CLAMONACC_CLIENT_FAULT_LOG");
    if (path) {
        FILE *log = fopen(path, "a");
        if (log) {
            fprintf(log, "%s:%u\n", kind, ordinal);
            fclose(log);
        }
    }
    return 1;
}

int curl_easy_setopt(void *curl, int option, ...)
{
    static _Atomic unsigned int calls;
    char kind[40];
    snprintf(kind, sizeof(kind), "setopt-%d", option);
    if (fail_call(kind, &calls)) return 2; /* CURLE_FAILED_INIT */
    int (*real_call)(void *, int, ...) = dlsym(RTLD_NEXT, "curl_easy_setopt");
    va_list args;
    va_start(args, option);
    int result;
    if (option < 10000) {
        long value = va_arg(args, long);
        result = real_call(curl, option, value);
    } else if (option < 20000) {
        void *value = va_arg(args, void *);
        result = real_call(curl, option, value);
    } else {
        /* Fail loudly if this fixture ever needs a different ABI category. */
        fprintf(stderr, "unsupported test curl option: %d\n", option);
        abort();
    }
    va_end(args);
    return result;
}

int curl_easy_perform(void *curl)
{
    static _Atomic unsigned int calls;
    if (fail_call("perform", &calls)) return 7; /* CURLE_COULDNT_CONNECT */
    int (*real_call)(void *) = dlsym(RTLD_NEXT, "curl_easy_perform");
    return real_call(curl);
}

int curl_easy_send(void *curl, const void *buffer, size_t length, size_t *sent)
{
    static _Atomic unsigned int calls;
    if (fail_call("send", &calls)) {
        *sent = 0;
        errno = EPIPE;
        return 55; /* CURLE_SEND_ERROR */
    }
    int (*real_call)(void *, const void *, size_t, size_t *) =
        dlsym(RTLD_NEXT, "curl_easy_send");
    return real_call(curl, buffer, length, sent);
}
