/* Test-only faults at the libcurl boundary, for client/communication.c.
 * No scanner function is replaced. Select KIND:ORDINAL in CLAMONACC_COMM_FAULT;
 * only the matching call fails, once, and a receipt is written so an assertion
 * cannot pass on a run where nothing was injected.
 *
 *   getinfo:ORDINAL     the ORDINAL-th curl_easy_getinfo(CURLINFO_ACTIVESOCKET)
 *                       fails with CURLE_UNKNOWN_OPTION. That is the only way
 *                       onas_sendln()/onas_recvln() report "could not get curl
 *                       active socket info"; the handle stays a real one.
 *
 * libcurl's public ABI is used through stable enum values, without needing its
 * development headers: CURL is opaque, CURLcode/CURLinfo are int enums. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CURLINFO_ACTIVESOCKET == CURLINFO_SOCKET + 44 == 0x50002c (curl.h, libcurl >= 7.45). */
#define INFO_ACTIVESOCKET 0x50002c
#define CODE_UNKNOWN_OPTION 48 /* CURLE_UNKNOWN_OPTION */

/* 1 when the call is the selected one; writes the receipt exactly then. */
static int selected(const char *kind, unsigned int ordinal)
{
    const char *selection = getenv("CLAMONACC_COMM_FAULT");
    size_t length = strlen(kind);
    if (!selection || strncmp(selection, kind, length) || selection[length] != ':')
        return 0;
    if (ordinal != strtoul(selection + length + 1, NULL, 10))
        return 0;
    const char *path = getenv("CLAMONACC_COMM_FAULT_LOG");
    if (path) {
        FILE *log = fopen(path, "a");
        if (log) {
            fprintf(log, "%s:%u\n", kind, ordinal);
            fclose(log);
        }
    }
    return 1;
}

int curl_easy_getinfo(void *curl, int option, ...)
{
    static _Atomic unsigned int calls;
    va_list args;
    va_start(args, option);
    void *out = va_arg(args, void *);
    va_end(args);
    if (option == INFO_ACTIVESOCKET) {
        unsigned int ordinal = atomic_fetch_add(&calls, 1) + 1;
        if (selected("getinfo", ordinal))
            return CODE_UNKNOWN_OPTION;
    }
    int (*real_call)(void *, int, ...) = dlsym(RTLD_NEXT, "curl_easy_getinfo");
    return real_call(curl, option, out);
}
