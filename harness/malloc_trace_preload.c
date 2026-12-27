/* Test-only: start glibc's mtrace() before main when MALLOC_TRACE names a file.
 * Preloaded together with libc_malloc_debug.so.0, which carries the tracing
 * hooks in glibc >= 2.34. No scanner function is replaced; every allocation
 * and free the scanner makes is recorded, so a suite can list the blocks still
 * live when the process ends. */
#include <mcheck.h>
#include <stdlib.h>

__attribute__((constructor)) static void start_malloc_trace(void)
{
    if (getenv("MALLOC_TRACE")) mtrace();
}
