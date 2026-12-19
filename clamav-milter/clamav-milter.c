/*
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2008-2013 Sourcefire, Inc.
 *
 *  Author: aCaB <acab@clamav.net>
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/types.h>
#include <unistd.h>
#include <pwd.h>
#include <grp.h>
#include <string.h>
#include <strings.h>
#include <signal.h>
#include <pthread.h>
#ifdef USE_SYSLOG
#include <syslog.h>
#endif
#include <time.h>
#include <libmilter/mfapi.h>

// libclamav
#include "clamav.h"
#include "default.h"

// common
#include "output.h"
#include "optparser.h"
#include "misc.h"

#include "connpool.h"
#include "netcode.h"
#include "clamfi.h"
#include "allow_list.h"

#ifndef _WIN32
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#endif

struct smfiDesc descr;
struct optstruct *opts;

#ifndef _WIN32
struct milter_socket_endpoint {
    bool is_local;
    const char *local_prefix;
    char *connection;
    char *path;
};

/**
 * @brief Release a normalized milter endpoint.
 */
static void milter_socket_endpoint_free(struct milter_socket_endpoint *endpoint)
{
    if (NULL == endpoint) {
        return;
    }

    free(endpoint->connection);
    free(endpoint->path);
    endpoint->connection   = NULL;
    endpoint->path         = NULL;
    endpoint->local_prefix = NULL;
    endpoint->is_local     = false;
}

/**
 * @brief Return a heap allocation containing an absolute spelling of @p path.
 *
 * This intentionally does not call realpath().  The endpoint's parent is
 * resolved and retained separately, so requiring the final socket entry to
 * exist here would be both unnecessary and incorrect.
 */
static char *milter_absolute_socket_path(const char *path)
{
    char *cwd;
    char *absolute_path;
    size_t cwd_length;
    size_t path_length;

    if ((NULL == path) || ('\0' == path[0])) {
        errno = EINVAL;
        return NULL;
    }

    if (cli_is_abspath(path)) {
        return strdup(path);
    }

    cwd = getcwd(NULL, 0);
    if (NULL == cwd) {
        return NULL;
    }

    cwd_length  = strlen(cwd);
    path_length = strlen(path);
    if (cwd_length > ((size_t)-1 - path_length - 2)) {
        free(cwd);
        errno = ENAMETOOLONG;
        return NULL;
    }

    /* Do not turn a relative endpoint from / into an unnecessary //path. */
    if ((1 == cwd_length) && ('/' == cwd[0])) {
        absolute_path = malloc(path_length + 2);
    } else {
        absolute_path = malloc(cwd_length + path_length + 2);
    }
    if (NULL == absolute_path) {
        free(cwd);
        return NULL;
    }

    if ((1 == cwd_length) && ('/' == cwd[0])) {
        absolute_path[0] = '/';
        memcpy(absolute_path + 1, path, path_length + 1);
    } else {
        memcpy(absolute_path, cwd, cwd_length);
        absolute_path[cwd_length] = '/';
        memcpy(absolute_path + cwd_length + 1, path, path_length + 1);
    }
    free(cwd);

    return absolute_path;
}

/**
 * @brief Normalize a local milter endpoint before daemonization.
 *
 * libmilter recognizes several local Unix-socket spellings.  Normalize the
 * path component, but retain the original spelling prefix so that libmilter
 * continues to receive a format it already accepts.  Unknown protocol-like
 * endpoints deliberately remain outside the local pathname logic.
 */
static int milter_socket_endpoint_normalize(const char *configured, struct milter_socket_endpoint *endpoint)
{
    const char *path;
    const char *canonical_prefix = "";
    size_t prefix_length         = 0;
    const char *colon;
    const char *slash;
    size_t path_length;

    if ((NULL == configured) || ('\0' == configured[0]) || (NULL == endpoint)) {
        errno = EINVAL;
        return -1;
    }

    memset(endpoint, 0, sizeof(*endpoint));

    if (0 == strncasecmp(configured, "unix:", 5)) {
        canonical_prefix = "unix:";
        prefix_length    = strlen(canonical_prefix);
    } else if (0 == strncasecmp(configured, "local:", 6)) {
        canonical_prefix = "local:";
        prefix_length    = strlen(canonical_prefix);
    } else if (':' == configured[0]) {
        canonical_prefix = ":";
        prefix_length    = strlen(canonical_prefix);
    } else if ((0 == strncasecmp(configured, "inet:", 5)) ||
               (0 == strncasecmp(configured, "inet6:", 6))) {
        endpoint->connection = strdup(configured);
        return (NULL == endpoint->connection) ? -1 : 0;
    } else {
        /*
         * A colon before the first slash denotes an unrecognized protocol
         * form. Let libmilter continue to interpret it instead of treating a
         * potentially non-filesystem endpoint as a pathname.
         */
        colon = strchr(configured, ':');
        slash = strchr(configured, '/');
        if ((NULL != colon) && ((NULL == slash) || (colon < slash))) {
            endpoint->connection = strdup(configured);
            return (NULL == endpoint->connection) ? -1 : 0;
        }
    }

    path = configured + prefix_length;
    if ('\0' == path[0]) {
        errno = EINVAL;
        return -1;
    }

    endpoint->path = milter_absolute_socket_path(path);
    if (NULL == endpoint->path) {
        return -1;
    }

    path_length = strlen(endpoint->path);
    if (prefix_length > ((size_t)-1 - path_length - 1)) {
        milter_socket_endpoint_free(endpoint);
        errno = ENAMETOOLONG;
        return -1;
    }

    endpoint->connection = malloc(prefix_length + path_length + 1);
    if (NULL == endpoint->connection) {
        milter_socket_endpoint_free(endpoint);
        return -1;
    }

    memcpy(endpoint->connection, canonical_prefix, prefix_length);
    memcpy(endpoint->connection + prefix_length, endpoint->path, path_length + 1);
    endpoint->is_local     = true;
    endpoint->local_prefix = canonical_prefix;

    return 0;
}

/**
 * @brief Replace an opaque local endpoint spelling with the retained canonical path.
 *
 * libmilter later resolves and cleans up its configured local endpoint by
 * pathname. Use the canonical spelling produced while opening the retained
 * parent descriptor, rather than an equivalent trusted alias such as
 * /var/run.
 */
static int milter_socket_endpoint_set_canonical_absolute_path(
    struct milter_socket_endpoint *endpoint,
    const struct local_socket_path *socket_path)
{
    char *canonical_path;
    char *connection;
    size_t prefix_length;
    size_t path_length;

    if ((NULL == endpoint) || !endpoint->is_local || (NULL == endpoint->local_prefix) ||
        (NULL == socket_path)) {
        errno = EINVAL;
        return -1;
    }

    canonical_path = local_socket_path_dup_absolute(socket_path);
    if (NULL == canonical_path) {
        return -1;
    }

    prefix_length = strlen(endpoint->local_prefix);
    path_length   = strlen(canonical_path);
    if (path_length >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        free(canonical_path);
        errno = ENAMETOOLONG;
        return -1;
    }
    if (prefix_length > ((size_t)-1 - path_length - 1)) {
        free(canonical_path);
        errno = ENAMETOOLONG;
        return -1;
    }

    connection = malloc(prefix_length + path_length + 1);
    if (NULL == connection) {
        free(canonical_path);
        return -1;
    }
    memcpy(connection, endpoint->local_prefix, prefix_length);
    memcpy(connection + prefix_length, canonical_path, path_length + 1);

    free(endpoint->connection);
    free(endpoint->path);
    endpoint->connection = connection;
    endpoint->path       = canonical_path;

    return 0;
}

/**
 * @brief Verify the complete path before libmilter uses an absolute endpoint.
 *
 * libmilter re-resolves its local endpoint by pathname. While the process is
 * root, each ancestor must therefore be controlled by root, even if a later
 * User directive will make a service account own the listener. After a real
 * privilege drop, the expected service identity may safely own the retained
 * endpoint path.
 */
static int milter_absolute_listener_path_is_safe(
    const struct local_socket_path *socket_path,
    uid_t expected_owner)
{
    if (0 == geteuid()) {
        return local_socket_path_ancestors_allow_privileged_absolute_bind(socket_path);
    }

    return local_socket_path_ancestors_allow_absolute_bind_for_uid(socket_path, expected_owner);
}

/**
 * @brief Parse an octal local-socket mode without accepting truncation.
 */
static int milter_parse_socket_mode(const char *text, mode_t *mode)
{
    char *end;
    unsigned long value;

    if ((NULL == text) || ('\0' == text[0]) || (NULL == mode) ||
        (text[0] < '0') || (text[0] > '7')) {
        errno = EINVAL;
        return -1;
    }

    errno = 0;
    value = strtoul(text, &end, 8);
    if ((ERANGE == errno) || (end == text) || ('\0' != end[0]) || (value > 0777)) {
        errno = EINVAL;
        return -1;
    }

    *mode = (mode_t)value;
    return 0;
}

/**
 * @brief Resolve a local-socket group name or a losslessly parsed numeric gid.
 */
static int milter_parse_socket_group(const char *text, gid_t *group)
{
    char *end;
    unsigned long value;
    struct group *resolved_group;

    if ((NULL == text) || ('\0' == text[0]) || (NULL == group)) {
        errno = EINVAL;
        return -1;
    }

    errno = 0;
    value = strtoul(text, &end, 10);
    if ((text[0] >= '0') && (text[0] <= '9') &&
        (end != text) && ('\0' == end[0])) {
        if ((ERANGE == errno) || ((unsigned long)(gid_t)value != value)) {
            errno = EINVAL;
            return -1;
        }
        *group = (gid_t)value;
        return 0;
    }

    resolved_group = getgrnam(text);
    if (NULL == resolved_group) {
        errno = EINVAL;
        return -1;
    }

    *group = resolved_group->gr_gid;
    return 0;
}

/**
 * @brief Determine whether the current process may set its socket group.
 */
static bool milter_process_has_group(gid_t group)
{
    gid_t *groups = NULL;
    int group_count;
    bool found = false;
    int i;

    if (getegid() == group) {
        return true;
    }

    group_count = getgroups(0, NULL);
    if (group_count <= 0) {
        return false;
    }

    groups = calloc((size_t)group_count, sizeof(*groups));
    if (NULL == groups) {
        return false;
    }
    if (getgroups(group_count, groups) != group_count) {
        free(groups);
        return false;
    }

    for (i = 0; i < group_count; i++) {
        if (groups[i] == group) {
            found = true;
            break;
        }
    }
    free(groups);

    return found;
}

/**
 * @brief Check whether the current service identity can unlink in a parent.
 *
 * The descriptor is retained from the original no-follow path walk, so this
 * check does not re-resolve a potentially changed ancestor spelling.  It is
 * used only to explain the deliberate root-created/service-owned cleanup
 * limitation after privileges have been dropped; the actual cleanup remains
 * identity-aware either way.
 */
static bool milter_can_modify_socket_parent(const struct local_socket_path *socket_path)
{
    int result;

    if ((NULL == socket_path) || (socket_path->directory_fd < 0)) {
        errno = EINVAL;
        return false;
    }

    do {
        result = faccessat(socket_path->directory_fd, ".", W_OK | X_OK, 0);
    } while ((result < 0) && (EINTR == errno));

    return (0 == result);
}

/**
 * @brief Probe a local socket before deciding that it is stale.
 *
 * A successful connection means that the endpoint is live. Only
 * ECONNREFUSED is an affirmative stale-socket result; every other error is
 * treated conservatively by the caller. Use the same canonical absolute
 * spelling retained by libmilter for its listener lifecycle.
 */
static int milter_probe_local_socket(const char *absolute_path)
{
    struct sockaddr_un address;
    int socket_fd = -1;
    int result    = -1;
    int flags;
    int saved_errno;

    if ((NULL == absolute_path) || ('\0' == absolute_path[0])) {
        errno = EINVAL;
        return -1;
    }

    if (strlen(absolute_path) >= sizeof(address.sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (socket_fd >= 0) {
        do {
            flags = fcntl(socket_fd, F_GETFL);
        } while ((flags < 0) && (EINTR == errno));
        if (flags < 0) {
            saved_errno = errno;
            goto done;
        }
        do {
            result = fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK);
        } while ((result < 0) && (EINTR == errno));
        if (result < 0) {
            saved_errno = errno;
            goto done;
        }

        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        memcpy(address.sun_path, absolute_path, strlen(absolute_path) + 1);
        result      = connect(socket_fd, (const struct sockaddr *)&address, sizeof(address));
        saved_errno = errno;
        close(socket_fd);
        socket_fd = -1;
    } else {
        saved_errno = errno;
    }

done:
    if (socket_fd >= 0) {
        close(socket_fd);
    }
    errno = saved_errno;

    return result;
}

/**
 * @brief Remove an owned local socket only after proving it is stale.
 */
static int milter_remove_stale_local_socket(
    struct local_socket_path *socket_path,
    const char *absolute_path,
    uid_t expected_owner)
{
    struct stat statbuf;
    int probe_result;
    int saved_errno;

    if ((NULL == socket_path) || (socket_path->directory_fd < 0)) {
        errno = EINVAL;
        return -1;
    }

    /* This operation never owns an existing final entry on failure. */
    socket_path->identity_valid = false;

    /*
     * The caller has already selected a full-path-protected listener route.
     * local_socket_path_remove_stale_recorded() repeats the final-parent
     * protection check immediately before its capture, so this function
     * neither trusts a previous pathname stat nor applies a broader root-only
     * ACL rule to an ordinary post-drop service directory.
     */
    if (0 != local_socket_path_stat(socket_path, &statbuf)) {
        if (ENOENT == errno) {
            return 0;
        }
        return -1;
    }
    if (!S_ISSOCK(statbuf.st_mode) || (statbuf.st_uid != expected_owner)) {
        errno = EACCES;
        return -1;
    }
    if (0 != local_socket_path_record_socket(socket_path)) {
        return -1;
    }
    /*
     * The first lstat above is only advisory. Recheck the descriptor-recorded
     * owner before probing or capturing so a concurrent replacement cannot
     * turn FixStaleSocket into removal of an endpoint owned by somebody other
     * than the configured service account.
     */
    if (socket_path->identity.st_uid != expected_owner) {
        socket_path->identity_valid = false;
        errno                       = EACCES;
        return -1;
    }

    probe_result = milter_probe_local_socket(absolute_path);
    if (0 == probe_result) {
        errno                       = EADDRINUSE;
        socket_path->identity_valid = false;
        return -1;
    }
    if (ECONNREFUSED != errno) {
        socket_path->identity_valid = false;
        return -1;
    }

    /*
     * The first ECONNREFUSED result can become stale while the endpoint is
     * being isolated. The shared stale-removal helper captures the exact
     * inode, probes it again from a private directory, restores it unchanged
     * if it became live or uncertain, and discards it only after a second
     * ECONNREFUSED result.
     */
    if (0 != local_socket_path_remove_stale_recorded(socket_path)) {
        saved_errno = errno;
        if (0 == local_socket_path_matches_recorded(socket_path)) {
            /*
             * The captured stale endpoint was safely removed, but its empty
             * private staging directory could not be verified and removed.
             * Leave that residue rather than perform a pathname cleanup in
             * an uncertain parent. A replacement at the final name, if any,
             * is left for smfi_opensocket(false) to reject.
             */
            logg(LOGG_WARNING,
                 "Removed stale milter socket %s, but retained private staging residue: %s\n",
                 absolute_path, strerror(saved_errno));
            socket_path->identity_valid = false;
            errno                       = 0;
            return 0;
        }
        socket_path->identity_valid = false;
        errno                       = saved_errno;
        return -1;
    }
    socket_path->identity_valid = false;

    return 0;
}

/**
 * @brief Open a local milter listener after handling only verified stale data.
 */
static int milter_open_local_socket(
    struct local_socket_path *socket_path,
    const char *absolute_path,
    bool fix_stale_socket,
    uid_t stale_owner,
    uid_t target_owner,
    gid_t target_group,
    mode_t socket_mode)
{
    mode_t old_umask;
    bool needs_owner_change = false;
    bool needs_group_change = false;
    int matches;

    if ((NULL == socket_path) || (socket_path->directory_fd < 0)) {
        errno = EINVAL;
        return -1;
    }
    if ((NULL == socket_path->name) || ('\0' == socket_path->name[0])) {
        errno = EINVAL;
        return -1;
    }

    /* A failed pre-bind operation must never authorize caller cleanup. */
    socket_path->identity_valid = false;

    /*
     * libmilter re-resolves an absolute endpoint internally and later uses
     * that spelling during its own non-root listener cleanup. Recheck its
     * complete path immediately before stale handling and binding, so an
     * ancestor rename or symlink substitution cannot redirect either action.
     * This helper is strict for a root caller and uses the documented
     * mode-bit fallback for a normal post-drop service user where a platform
     * has no ACL inspection API.
     */
    if (0 != milter_absolute_listener_path_is_safe(socket_path, stale_owner)) {
        return -1;
    }

    /*
     * A root listener is security-sensitive even without an explicit chown:
     * it can otherwise be placed in an attacker-controlled directory.  The
     * same strict policy is required before changing root-created metadata.
     * Ordinary post-drop service listeners instead use the expected-owner
     * ancestry check above, preserving compatible service-owned directories.
     */
    if ((0 == geteuid()) &&
        (0 != local_socket_path_parent_allows_privileged_metadata(socket_path))) {
        return -1;
    }

    if (fix_stale_socket) {
        if (0 != milter_remove_stale_local_socket(
                     socket_path,
                     absolute_path,
                     stale_owner)) {
            return -1;
        }
    }

    /*
     * smfi_opensocket() binds and listens before it returns. Keep the final
     * pathname private until its recorded identity, ownership, and group are
     * final, especially when a setgid parent supplies a transient group.
     */
    old_umask = umask(0777);
    if (MI_FAILURE == smfi_opensocket(false)) {
        int saved_errno = errno;

        (void)umask(old_umask);
        errno = saved_errno;
        return -1;
    }
    (void)umask(old_umask);

    if (0 != local_socket_path_record_socket(socket_path)) {
        socket_path->identity_valid = false;
        return -1;
    }
    if (socket_path->identity.st_uid != geteuid()) {
        socket_path->identity_valid = false;
        errno                       = EACCES;
        return -1;
    }
    matches = local_socket_path_matches_recorded(socket_path);
    if (1 != matches) {
        socket_path->identity_valid = false;
        if (0 == matches) {
            errno = EAGAIN;
        }
        return -1;
    }

    /*
     * A Unix-domain socket may inherit a setgid parent directory's group.
     * Compare the explicit configuration with the listener we just recorded,
     * rather than with the process credentials used before bind().
     */
    needs_owner_change = ((uid_t)-1 != target_owner) &&
                         (socket_path->identity.st_uid != target_owner);
    needs_group_change = ((gid_t)-1 != target_group) &&
                         (socket_path->identity.st_gid != target_group);

    if (0 == geteuid()) {
        /*
         * Keep root as the owner until the final mode is installed. This
         * lets the protected mode helper verify the same listener while the
         * configured group is already in place, without ever exposing the
         * setgid-parent group used at bind time.
         */
        if (needs_group_change &&
            (0 != local_socket_path_chown_in_mode_protected_parent(socket_path, (uid_t)-1, target_group))) {
            return -1;
        }
        if (0 != local_socket_path_chmod_in_mode_protected_parent(socket_path, socket_mode & 0666)) {
            return -1;
        }
        if (needs_owner_change &&
            (0 != local_socket_path_chown_in_mode_protected_parent(socket_path, target_owner, (gid_t)-1))) {
            return -1;
        }
    } else {
        if (needs_owner_change || needs_group_change) {
            /*
             * This is a non-privileged operation: the current service user can
             * only select one of its own supplementary groups. The metadata
             * change cannot confer a privilege that user does not already hold.
             */
            if (needs_group_change && !milter_process_has_group(target_group)) {
                errno = EPERM;
                return -1;
            }
            if (0 != local_socket_path_chown(socket_path, target_owner, target_group)) {
                return -1;
            }
        }
        if (0 != local_socket_path_chmod_in_mode_protected_parent(socket_path, socket_mode & 0666)) {
            return -1;
        }
    }

    if (0 != local_socket_path_record_socket(socket_path)) {
        return -1;
    }
    if ((((uid_t)-1 != target_owner) && (socket_path->identity.st_uid != target_owner)) ||
        (((gid_t)-1 != target_group) && (socket_path->identity.st_gid != target_group))) {
        errno = EACCES;
        return -1;
    }

    return 0;
}

/**
 * @brief Remove this process's listener only when the final name is unchanged.
 *
 * Normal shutdown reaches this after smfi_main() has returned. The cleanup
 * removes a pathname only when it still resolves to the descriptor-recorded
 * listener. libmilter may already have removed its own listener first.
 */
static void milter_cleanup_local_socket(struct local_socket_path *socket_path)
{
    int matches;
    int saved_errno;

    if ((NULL == socket_path) || !socket_path->identity_valid) {
        return;
    }

    matches = local_socket_path_matches_recorded(socket_path);
    if (0 == matches) {
        /*
         * A non-root libmilter instance may already have removed its own
         * listener. Never try to remove a replacement endpoint.
         */
        logg(LOGG_INFO, "Milter socket was already removed or replaced; leaving it untouched.\n");
        socket_path->identity_valid = false;
        return;
    }
    if (matches < 0) {
        logg(LOGG_WARNING, "Cannot verify milter socket before cleanup: %s\n", strerror(errno));
        return;
    }

    if (0 != local_socket_path_remove_recorded(socket_path)) {
        saved_errno = errno;
        matches     = local_socket_path_matches_recorded(socket_path);
        if (0 == matches) {
            logg(LOGG_WARNING,
                 "Removed milter socket, but retained private staging residue: %s\n",
                 strerror(saved_errno));
            socket_path->identity_valid = false;
        } else {
            logg(LOGG_WARNING, "Cannot safely remove milter socket: %s\n", strerror(saved_errno));
        }
    } else {
        logg(LOGG_INFO, "Milter socket file removed.\n");
    }
}

/**
 * @brief Release a local endpoint after a startup failure.
 *
 * milter_open_local_socket() records an identity only after confirming that
 * the final entry is our socket. Calling the cleanup helper unconditionally
 * therefore cannot remove a pre-existing or raced replacement entry.
 */
static void milter_cleanup_socket_startup_state(
    struct local_socket_path *socket_path,
    struct milter_socket_endpoint *endpoint)
{
    if (NULL != socket_path) {
        milter_cleanup_local_socket(socket_path);
        if (socket_path->directory_fd >= 0) {
            local_socket_path_close(socket_path);
        }
    }
    milter_socket_endpoint_free(endpoint);
}

/**
 * @brief Request libmilter's orderly shutdown from a synchronous context.
 *
 * SIGUSR1 is blocked before this thread is created, so sigwait() receives it
 * without executing an async signal handler.  smfi_stop() then causes
 * smfi_main() to return, allowing normal identity-aware socket cleanup.
 * SIGUSR2 is an internal wake-up used when smfi_main() returns independently.
 */
static void *milter_shutdown_thread(void *unused)
{
    sigset_t shutdown_signals;
    int received_signal;

    UNUSEDPARAM(unused);

    sigemptyset(&shutdown_signals);
    sigaddset(&shutdown_signals, SIGUSR1);
    sigaddset(&shutdown_signals, SIGUSR2);

    if ((0 == sigwait(&shutdown_signals, &received_signal)) &&
        (SIGUSR1 == received_signal)) {
        (void)smfi_stop();
    }

    return NULL;
}
#endif /* !_WIN32 */

/**
 * @brief Release process-wide milter resources after smfi_main() has stopped.
 */
static void milter_cleanup_runtime(void)
{
    logg(LOGG_INFO, "clamav-milter: stopped\n");

    cpool_free();
    localnets_free();
    allow_list_free();
    optfree(opts);
    logg_close();
}

int main(int argc, char **argv)
{
    char *my_socket, *pt;
    const struct optstruct *opt;
    time_t currtime;
    pid_t parentPid = getpid();
#ifndef _WIN32
    int dropPrivRet                               = 0;
    struct milter_socket_endpoint socket_endpoint = {0};
    struct local_socket_path local_socket_path    = {.directory_fd = -1};
    uid_t socket_uid                              = (uid_t)-1;
    gid_t socket_gid                              = (gid_t)-1;
    mode_t socket_mode                            = 0;
    pthread_t shutdown_thread;
    sigset_t sigset;
    bool open_local_socket_after_drop = false;
    bool defer_local_milter_setup     = false;
    bool local_socket_opened          = false;
    bool shutdown_thread_started      = false;
    uid_t absolute_listener_uid       = (uid_t)-1;
#endif /* _WIN32 */

    const char *user_name = NULL;

    cl_initialize_crypto();

    memset(&descr, 0, sizeof(struct smfiDesc));
    descr.xxfi_name    = "ClamAV";         /* filter name */
    descr.xxfi_version = SMFI_VERSION;     /* milter version */
    descr.xxfi_flags   = SMFIF_QUARANTINE; /* flags */
    descr.xxfi_connect = clamfi_connect;   /* connection info filter */
    descr.xxfi_envfrom = clamfi_envfrom;   /* envelope sender filter */
    descr.xxfi_envrcpt = clamfi_envrcpt;   /* envelope recipient filter */
    descr.xxfi_header  = clamfi_header;    /* header filter */
    descr.xxfi_body    = clamfi_body;      /* body block */
    descr.xxfi_eom     = clamfi_eom;       /* end of message */
    descr.xxfi_abort   = clamfi_abort;     /* message aborted */

    opts = optparse(NULL, argc, argv, 1, OPT_MILTER, 0, NULL);
    if (!opts) {
        mprintf(LOGG_ERROR, "Can't parse command line options\n");
        return 1;
    }

    if (optget(opts, "help")->enabled) {
        printf("\n");
        printf("                       Clam AntiVirus: Milter Mail Scanner %s\n", get_version());
        printf("           By The ClamAV Team: https://www.clamav.net/about.html#credits\n");
        printf("           (C) 2026 Cisco Systems, Inc.\n");
        printf("\n");
        printf("    %s [-c <config-file>]\n\n", argv[0]);
        printf("\n");
        printf("    --help                   -h             Show this help\n");
        printf("    --version                -V             Show version\n");
        printf("    --config-file <file>     -c             Read configuration from file\n");
        printf("    --pid=FILE               -p FILE        Write the daemon's pid to FILE\n");
        printf("\n");
        optfree(opts);
        return 0;
    }

    if (opts->filename) {
        int x;
        for (x = 0; opts->filename[x]; x++)
            mprintf(LOGG_WARNING, "Ignoring option %s\n", opts->filename[x]);
    }

    if (optget(opts, "version")->enabled) {
        printf("clamav-milter %s\n", get_version());
        optfree(opts);
        return 0;
    }

    pt = strdup(optget(opts, "config-file")->strarg);
    if (pt == NULL) {
        printf("Unable to allocate memory for config file\n");
        return 1;
    }
    if ((opts = optparse(pt, 0, NULL, 1, OPT_MILTER, 0, opts)) == NULL) {
        printf("%s: cannot parse config file %s\n", argv[0], pt);
        free(pt);
        return 1;
    }
    free(pt);

    if ((opt = optget(opts, "User"))->enabled) {
        user_name = opt->strarg;
    }

    if ((opt = optget(opts, "Chroot"))->enabled) {
        if (chdir(opt->strarg) != 0) {
            logg(LOGG_ERROR, "Cannot change directory to %s\n", opt->strarg);
            return 1;
        }
        if (chroot(opt->strarg) != 0) {
            logg(LOGG_ERROR, "chroot to %s failed. Are you root?\n", opt->strarg);
            return 1;
        }
    }

    pt = optget(opts, "AddHeader")->strarg;
    if (strcasecmp(pt, "No")) {
        char myname[255];

        if (((opt = optget(opts, "ReportHostname"))->enabled &&
             strncpy(myname, opt->strarg, sizeof(myname) - 1)) ||
            !gethostname(myname, sizeof(myname) - 1)) {

            myname[sizeof(myname) - 1] = '\0';
            snprintf(xvirushdr, sizeof(xvirushdr), "clamav-milter %s at %s",
                     get_version(), myname);
        } else {
            snprintf(xvirushdr, sizeof(xvirushdr), "clamav-milter %s",
                     get_version());
        }
        xvirushdr[sizeof(xvirushdr) - 1] = '\0';

        descr.xxfi_flags |= SMFIF_ADDHDRS;

        if (strcasecmp(pt, "Add")) { /* Replace or Yes */
            descr.xxfi_flags |= SMFIF_CHGHDRS;
            addxvirus = 1;
        } else { /* Add */
            addxvirus = 2;
        }
    }

    if (!(my_socket = optget(opts, "MilterSocket")->strarg)) {
        logg(LOGG_ERROR, "Please configure the MilterSocket directive\n");
        logg_close();
        optfree(opts);
        return 1;
    }

#ifndef _WIN32
    if (0 != milter_socket_endpoint_normalize(my_socket, &socket_endpoint)) {
        logg(LOGG_ERROR, "Invalid MilterSocket endpoint %s: %s\n", my_socket, strerror(errno));
        milter_socket_endpoint_free(&socket_endpoint);
        logg_close();
        optfree(opts);
        return 1;
    }
    if (socket_endpoint.is_local) {
        mode_t configured_umask;

        if (optget(opts, "MilterSocketGroup")->enabled &&
            (0 != milter_parse_socket_group(optget(opts, "MilterSocketGroup")->strarg, &socket_gid))) {
            logg(LOGG_ERROR, "Invalid MilterSocketGroup %s\n", optget(opts, "MilterSocketGroup")->strarg);
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }

        if (NULL != user_name) {
            struct passwd *user = getpwnam(user_name);

            if (NULL == user) {
                logg(LOGG_ERROR, "Can't get information about user %s.\n", user_name);
                milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
                logg_close();
                optfree(opts);
                return 1;
            }
            socket_uid = user->pw_uid;
        }

        configured_umask = umask(0777);
        (void)umask(configured_umask);
        if (optget(opts, "MilterSocketMode")->enabled) {
            if (0 != milter_parse_socket_mode(optget(opts, "MilterSocketMode")->strarg, &socket_mode)) {
                logg(LOGG_ERROR, "Invalid MilterSocketMode %s\n", optget(opts, "MilterSocketMode")->strarg);
                milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
                logg_close();
                optfree(opts);
                return 1;
            }
        } else {
            socket_mode = 0777 & ~configured_umask;
        }

        /*
         * Resolve and retain the final parent before daemonization.  The
         * listener itself may be opened after privileges are dropped below.
         */
        if (0 != local_socket_path_open(socket_endpoint.path, &local_socket_path)) {
            logg(LOGG_ERROR, "Cannot open the milter socket directory for %s: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }
        if ((uid_t)-1 != socket_uid) {
            struct stat parent_stat;

            if (0 != fstat(local_socket_path.directory_fd, &parent_stat)) {
                logg(LOGG_ERROR, "Cannot inspect the milter socket directory for %s: %s\n",
                     socket_endpoint.path, strerror(errno));
                milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
                logg_close();
                optfree(opts);
                return 1;
            }

            /*
             * A service-user-owned runtime directory can be opened after a
             * real privilege drop. Keep User root on the pre-drop path: root
             * must never reach the non-privileged ownership route solely
             * because the directory is root-owned.
             */
            open_local_socket_after_drop =
                (socket_uid != geteuid()) && (parent_stat.st_uid == socket_uid);
        }

        /*
         * The service-owned route must not hand an endpoint to libmilter
         * until after the actual privilege drop.  In addition to avoiding a
         * root-to-user ownership transition, this keeps libmilter's retained
         * absolute pathname associated with the identity that will own its
         * shutdown cleanup.
         */
        defer_local_milter_setup = open_local_socket_after_drop;

        /*
         * This is the intended owner for an absolute libmilter endpoint.
         * The full no-follow ancestry validation is done immediately before
         * the first libmilter operation which receives that absolute path.
         */
        absolute_listener_uid = ((uid_t)-1 != socket_uid) ? socket_uid : geteuid();

        /*
         * Libmilter must use the canonical endpoint spelling selected while
         * anchoring the parent. This preserves trusted aliases such as
         * /var/run while avoiding a later resolution of that alias by
         * libmilter.
         */
        if (0 != milter_socket_endpoint_set_canonical_absolute_path(
                     &socket_endpoint, &local_socket_path)) {
            logg(LOGG_ERROR, "Cannot canonicalize the milter socket endpoint %s: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }
    }
#endif /* !_WIN32 */

#ifndef _WIN32
    {
        sigset_t shutdown_signals;
        int pthread_status;

        sigemptyset(&shutdown_signals);
        sigaddset(&shutdown_signals, SIGUSR1);
        sigaddset(&shutdown_signals, SIGUSR2);
        pthread_status = pthread_sigmask(SIG_BLOCK, &shutdown_signals, NULL);
        if (0 != pthread_status) {
            logg(LOGG_ERROR, "Cannot block milter shutdown signals: %s\n", strerror(pthread_status));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }
    }

    if (!defer_local_milter_setup) {
        /*
         * smfi_setconn() retains this absolute string and libmilter opens it
         * later. Verify the descriptor-anchored path just before giving that
         * opaque implementation its first filesystem pathname.
         */
        if (socket_endpoint.is_local &&
            (0 != milter_absolute_listener_path_is_safe(
                      &local_socket_path, absolute_listener_uid))) {
            logg(LOGG_ERROR,
                 "Cannot use absolute milter socket %s through an unprotected path: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }

        if (MI_FAILURE == smfi_setconn(socket_endpoint.connection)) {
            logg(LOGG_ERROR, "smfi_setconn failed\n");
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }
        if (smfi_register(descr) == MI_FAILURE) {
            logg(LOGG_ERROR, "smfi_register failed\n");
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }

        /*
         * Local listeners are opened through the descriptor-aware lifecycle
         * below. Keep non-filesystem endpoint handling in its established
         * libmilter order: it must bind before daemonization and any User
         * privilege drop, which is important for a configured privileged TCP
         * port. Unknown endpoint forms deliberately follow this same legacy
         * path rather than being classified as local pathnames.
         */
        if (!socket_endpoint.is_local &&
            (MI_FAILURE == smfi_opensocket(optget(opts, "FixStaleSocket")->enabled))) {
            logg(LOGG_ERROR, "Failed to create socket %s\n", my_socket);
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }
    }
#else
    if (smfi_setconn(my_socket) == MI_FAILURE) {
        logg(LOGG_ERROR, "smfi_setconn failed\n");
        logg_close();
        optfree(opts);
        return 1;
    }
    if (smfi_register(descr) == MI_FAILURE) {
        logg(LOGG_ERROR, "smfi_register failed\n");
        logg_close();
        optfree(opts);
        return 1;
    }
    /* Retain the original libmilter listener lifecycle on Windows. */
    if (smfi_opensocket(optget(opts, "FixStaleSocket")->enabled) == MI_FAILURE) {
        logg(LOGG_ERROR, "Failed to create socket %s\n", my_socket);
        logg_close();
        optfree(opts);
        return 1;
    }
#endif

    logg_lock    = !optget(opts, "LogFileUnlock")->enabled;
    logg_time    = optget(opts, "LogTime")->enabled;
    logg_size    = optget(opts, "LogFileMaxSize")->numarg;
    logg_verbose = mprintf_verbose = optget(opts, "LogVerbose")->enabled;
    if (logg_size)
        logg_rotate = optget(opts, "LogRotate")->enabled;

    if ((opt = optget(opts, "LogFile"))->enabled) {
        logg_file = opt->strarg;
        if (!cli_is_abspath(logg_file)) {
            fprintf(stderr, "ERROR: LogFile requires full path.\n");
#ifndef _WIN32
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
            logg_close();
            optfree(opts);
            return 1;
        }
    } else
        logg_file = NULL;

#if defined(USE_SYSLOG) && !defined(C_AIX)
    if (optget(opts, "LogSyslog")->enabled) {
        int fac;

        opt = optget(opts, "LogFacility");
        if ((fac = logg_facility(opt->strarg)) == -1) {
            logg(LOGG_ERROR, "LogFacility: %s: No such facility.\n", opt->strarg);
#ifndef _WIN32
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
            logg_close();
            optfree(opts);
            return 1;
        }

        openlog("clamav-milter", LOG_PID, fac);
        logg_syslog = 1;
    }
#endif

    time(&currtime);
    if (logg(LOGG_INFO_NF, "+++ Started at %s", ctime(&currtime))) {
        fprintf(stderr, "ERROR: Can't initialize the internal logger\n");
#ifndef _WIN32
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
        logg_close();
        optfree(opts);
        return 1;
    }
    if ((opt = optget(opts, "TemporaryDirectory"))->enabled)
        tempdir = opt->strarg;

    if (localnets_init(opts) || init_actions(opts)) {
#ifndef _WIN32
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
        logg_close();
        optfree(opts);
        return 1;
    }

    if (((opt = optget(opts, "Whitelist"))->enabled || (opt = optget(opts, "AllowList"))->enabled) && allow_list_init(opt->strarg)) {
        localnets_free();
#ifndef _WIN32
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
        logg_close();
        optfree(opts);
        return 1;
    }

    if ((opt = optget(opts, "SkipAuthenticated"))->enabled && smtpauth_init(opt->strarg)) {
        localnets_free();
        allow_list_free();
#ifndef _WIN32
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
        logg_close();
        optfree(opts);
        return 1;
    }

    multircpt = optget(opts, "SupportMultipleRecipients")->enabled;

#ifndef _WIN32
    if (!optget(opts, "Foreground")->enabled) {
        if (-1 == daemonize_parent_wait(user_name, logg_file)) {
            logg(LOGG_ERROR, "daemonize() failed\n");
            localnets_free();
            allow_list_free();
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            logg_close();
            optfree(opts);
            return 1;
        }
        if (chdir("/") == -1) {
            logg(LOGG_WARNING, "Can't change current working directory to root\n");
        }
    }

    sigfillset(&sigset);
    sigdelset(&sigset, SIGFPE);
    sigdelset(&sigset, SIGILL);
    sigdelset(&sigset, SIGSEGV);
#ifdef SIGBUS
    sigdelset(&sigset, SIGBUS);
#endif
    pthread_sigmask(SIG_SETMASK, &sigset, NULL);

#endif /* _WIN32 */

    maxfilesize = optget(opts, "MaxFileSize")->numarg;
    if (!maxfilesize) {
        logg(LOGG_WARNING, "Invalid MaxFileSize, using default (%d)\n", CLI_DEFAULT_MAXFILESIZE);
        maxfilesize = CLI_DEFAULT_MAXFILESIZE;
    }
    readtimeout = optget(opts, "ReadTimeout")->numarg;

    if ((opt = optget(opts, "PidFile"))->enabled) {
        FILE *fd;
        mode_t old_umask = umask(0022);
        int err          = 0;

        if ((fd = fopen(opt->strarg, "w")) == NULL) {
            logg(LOGG_ERROR, "Can't save PID in file %s\n", opt->strarg);
            err = 1;
        } else {
            if (fprintf(fd, "%u\n", (unsigned int)getpid()) < 0) {
                logg(LOGG_ERROR, "Can't save PID in file %s\n", opt->strarg);
                err = 1;
            }
            fclose(fd);
        }
        umask(old_umask);

#ifndef _WIN32
        if (0 == err) {
            /*If the file has already been created by a different user, it will just be
             * rewritten by us, but not change the ownership, so do that explicitly.
             */
            if (0 == geteuid()) {
                struct passwd *pw = getpwuid(0);
                int ret           = lchown(opt->strarg, pw->pw_uid, pw->pw_gid);
                if (ret) {
                    logg(LOGG_ERROR, "Can't change ownership of PID file %s '%s'\n", opt->strarg, strerror(errno));
                    err = 1;
                }
            }
        }
#endif /*_WIN32*/

        if (err) {
            localnets_free();
            allow_list_free();
#ifndef _WIN32
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
            logg_close();
            optfree(opts);
            return 2;
        }
    }

#ifndef _WIN32
    /*
     * Open a root-created listener only after configuration, logging,
     * daemonization, and PID-file setup have succeeded, but before dropping
     * privileges. A service-user-owned parent is the deliberate exception:
     * that listener is opened after the actual privilege drop using its
     * normalized absolute endpoint.
     */
    if (socket_endpoint.is_local && !open_local_socket_after_drop) {
        uid_t stale_owner = ((uid_t)-1 != socket_uid) ? socket_uid : geteuid();

        if (0 != local_socket_prepare_current_directory()) {
            logg(LOGG_ERROR,
                 "Cannot prepare the current directory for milter socket %s: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }

        if (0 != milter_open_local_socket(
                     &local_socket_path,
                     socket_endpoint.path,
                     optget(opts, "FixStaleSocket")->enabled,
                     stale_owner,
                     socket_uid,
                     socket_gid,
                     socket_mode)) {
            logg(LOGG_ERROR,
                 "Failed to create protected milter socket %s: %s. "
                 "Use a root/current-user-owned sticky directory, a protected directory "
                 "without ambiguous ACL access, or a service-user-owned runtime directory.\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }
        local_socket_opened = true;
    }

    dropPrivRet = drop_privileges(user_name, logg_file);
    if (dropPrivRet) {
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
        localnets_free();
        allow_list_free();
        logg_close();
        optfree(opts);
        return dropPrivRet;
    }

    if (socket_endpoint.is_local && open_local_socket_after_drop) {
        if (((uid_t)-1 != socket_uid) && (socket_uid != geteuid())) {
            logg(LOGG_ERROR,
                 "Configured User does not match the effective user for service-owned "
                 "milter socket directory %s\n",
                 socket_endpoint.path);
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }
        /*
         * This is the first point at which the service account is allowed to
         * hand an absolute filesystem endpoint to libmilter.  Its pathname
         * operations cannot use our retained directory descriptor, so verify
         * every component and require the resolved final parent to still
         * match that anchor immediately before smfi_setconn().
         */
        if (0 != milter_absolute_listener_path_is_safe(
                     &local_socket_path, geteuid())) {
            logg(LOGG_ERROR,
                 "Cannot use service-user milter socket %s through an unprotected path: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }

        if (0 != local_socket_prepare_current_directory()) {
            logg(LOGG_ERROR,
                 "Cannot prepare the current directory for service-user milter socket %s: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }

        /*
         * Register only after the actual privilege drop. This keeps every
         * libmilter pathname operation for this route under the same service
         * identity that owns the listener and its ordinary cleanup.
         */
        if (MI_FAILURE == smfi_setconn(socket_endpoint.connection)) {
            logg(LOGG_ERROR, "smfi_setconn failed\n");
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }
        if (MI_FAILURE == smfi_register(descr)) {
            logg(LOGG_ERROR, "smfi_register failed\n");
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }

        if (0 != milter_open_local_socket(
                     &local_socket_path,
                     socket_endpoint.path,
                     optget(opts, "FixStaleSocket")->enabled,
                     geteuid(),
                     (uid_t)-1,
                     socket_gid,
                     socket_mode)) {
            logg(LOGG_ERROR, "Failed to create service-user milter socket %s: %s\n",
                 socket_endpoint.path, strerror(errno));
            milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
            localnets_free();
            allow_list_free();
            logg_close();
            optfree(opts);
            return 1;
        }
        local_socket_opened = true;
    }

    if (local_socket_opened && !open_local_socket_after_drop &&
        ((uid_t)-1 != socket_uid) && (0 != socket_uid) &&
        (socket_uid == geteuid()) &&
        !milter_can_modify_socket_parent(&local_socket_path)) {
        logg(LOGG_WARNING,
             "The configured User owns milter socket %s, but cannot remove it "
             "from this parent after privileges are dropped. A verified FixStaleSocket "
             "recovery will be required on the next privileged start.\n",
             socket_endpoint.path);
    }
#endif /* !_WIN32 */

    /* cpool_init() starts the connection-pool monitor thread. */
    cpool_init(opts);
    if (!cp) {
        logg(LOGG_ERROR, "Failed to init the socket pool\n");
#ifndef _WIN32
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
        localnets_free();
        allow_list_free();
        logg_close();
        optfree(opts);
        return 1;
    }

#ifndef _WIN32
    if (0 != pthread_create(&shutdown_thread, NULL, milter_shutdown_thread, NULL)) {
        logg(LOGG_ERROR, "Unable to start the milter shutdown control thread\n");
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
        cpool_free();
        localnets_free();
        allow_list_free();
        logg_close();
        optfree(opts);
        return 1;
    }
    shutdown_thread_started = true;

    /* We have been daemonized, and initialization is done.  Signal
     * the parent process so that it can exit cleanly.
     */
    if (parentPid != getpid()) { // we have been daemonized
        daemonize_signal_parent(parentPid);
    }
#endif /* !_WIN32 */

    {
        int smfi_status = smfi_main();

#ifndef _WIN32
        if (shutdown_thread_started) {
            (void)pthread_kill(shutdown_thread, SIGUSR2);
            (void)pthread_join(shutdown_thread, NULL);
        }
        milter_cleanup_socket_startup_state(&local_socket_path, &socket_endpoint);
#endif
        milter_cleanup_runtime();
        return smfi_status;
    }
}

/*
 * Local Variables:
 * mode: c
 * c-basic-offset: 4
 * tab-width: 8
 * End:
 * vim: set cindent smartindent autoindent softtabstop=4 shiftwidth=4 tabstop=8:
 */
