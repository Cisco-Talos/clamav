/* Test-only scheduler gate at the libc socket boundary. Every connect goes
 * to the real kernel. An armed control socket pauses one successful Unix
 * connect before returning, so tests can remove the listener before the
 * scanner opens its separate descriptor-passing connection. No scanner
 * functions or connect return values are replaced. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int connect(int fd, const struct sockaddr *address, socklen_t length)
{
    int (*real_connect)(int, const struct sockaddr *, socklen_t) =
        dlsym(RTLD_NEXT, "connect");
    const char *setting = getenv("CLAMONACC_CONNECT_GATE_FD");
    int control = setting ? atoi(setting) : -1;
    char byte;
    int saved = errno;
    int armed = address && address->sa_family == AF_UNIX && control >= 0 &&
                recv(control, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'A';
    errno = saved;
    int result = real_connect(fd, address, length);
    saved = errno;
    if (armed) {
        byte = result == 0 ? 'C' : 'E';
        if (send(control, &byte, 1, MSG_NOSIGNAL) != 1)
            _exit(120);
        ssize_t received;
        do {
            received = recv(control, &byte, 1, 0);
        } while (received < 0 && errno == EINTR);
        if (received != 1 || byte != 'R')
            _exit(121);
    }
    errno = saved;
    return result;
}
