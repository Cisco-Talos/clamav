/*
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Tomasz Kojm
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
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#ifndef _WIN32
#include <sys/socket.h>
#endif
#include <sys/stat.h>
#include <errno.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#ifdef HAVE_GRP_H
#include <grp.h>
#endif

// libclamav
#include "clamav.h"
// common
#include "optparser.h"
#include "output.h"
#include "misc.h"

#include "clamd_others.h"
#include "server.h"
#include "localserver.h"

#ifdef _WIN32
int localserver(const struct optstruct *opts)
{
    logg(LOGG_ERROR, "Localserver is not supported on this platform");
    return -1;
}

#else

/**
 * @brief Parse a LocalSocketMode value without accepting partial octal input.
 */
static int local_socket_parse_mode(const struct optstruct *opts, mode_t *socket_mode)
{
    const char *value;
    const unsigned char *cursor;
    mode_t parsed_mode = 0;

    if ((NULL == opts) || (NULL == socket_mode)) {
        errno = EINVAL;
        return -1;
    }

    if (!optget(opts, "LocalSocketMode")->enabled) {
        *socket_mode = 0777; /* clamd used a zero umask before 0.96 */
        return 0;
    }

    value = optget(opts, "LocalSocketMode")->strarg;
    if ((NULL == value) || ('\0' == value[0])) {
        goto invalid_mode;
    }

    for (cursor = (const unsigned char *)value; '\0' != *cursor; cursor++) {
        if ((*cursor < '0') || (*cursor > '7') || (parsed_mode > 077)) {
            goto invalid_mode;
        }
        parsed_mode = (mode_t)((parsed_mode << 3) | (*cursor - '0'));
    }

    *socket_mode = parsed_mode;
    return 0;

invalid_mode:
    logg(LOGG_ERROR, "Invalid LocalSocketMode %s\n", (NULL != value) ? value : "(null)");
    errno = EINVAL;
    return -1;
}

/**
 * @brief Resolve a LocalSocketGroup as either a numeric gid or group name.
 */
static int local_socket_parse_group(
    const struct optstruct *opts,
    const char **socket_group_name,
    gid_t *socket_gid)
{
    const char *value;
    const char *cursor;
    char *end;
    unsigned long parsed_gid;
    bool numeric = true;

    if ((NULL == opts) || (NULL == socket_group_name) || (NULL == socket_gid)) {
        errno = EINVAL;
        return -1;
    }

    *socket_group_name = NULL;
    *socket_gid        = (gid_t)-1;
    if (!optget(opts, "LocalSocketGroup")->enabled) {
        return 0;
    }

    value = optget(opts, "LocalSocketGroup")->strarg;
    if ((NULL == value) || ('\0' == value[0])) {
        logg(LOGG_ERROR, "Invalid LocalSocketGroup %s\n", (NULL != value) ? value : "(null)");
        errno = EINVAL;
        return -1;
    }

    for (cursor = value; '\0' != *cursor; cursor++) {
        if ((*cursor < '0') || (*cursor > '9')) {
            numeric = false;
            break;
        }
    }

    if (numeric) {
        errno      = 0;
        parsed_gid = strtoul(value, &end, 10);
        if ((ERANGE == errno) || (end == value) || ('\0' != *end) ||
            ((unsigned long)(gid_t)parsed_gid != parsed_gid)) {
            logg(LOGG_ERROR, "Invalid LocalSocketGroup %s\n", value);
            errno = EINVAL;
            return -1;
        }
        *socket_gid = (gid_t)parsed_gid;
    } else {
        struct group *group = getgrnam(value);

        if (NULL == group) {
            logg(LOGG_ERROR, "Unknown group %s\n", value);
            return -1;
        }
        *socket_gid = group->gr_gid;
    }

    *socket_group_name = value;
    return 0;
}

/**
 * @brief Destroy or preserve a private stage after a local setup failure.
 */
static void local_socket_stage_close_after_failure(
    const struct local_socket_path *socket_path,
    struct local_socket_stage *stage,
    bool discard_socket)
{
    int saved_errno = errno;

    if ((NULL == stage) || (stage->directory_fd < 0)) {
        return;
    }

    if (discard_socket && stage->socket_identity_valid &&
        (0 != local_socket_stage_discard_socket(stage, socket_path->name))) {
        logg(LOGG_WARNING, "LOCAL: Could not remove staged socket %s: %s\n", socket_path->name, strerror(errno));
    }
    if (0 != local_socket_stage_destroy(socket_path, stage)) {
        logg(LOGG_WARNING, "LOCAL: Preserving staged socket directory %s after setup failure: %s\n", stage->name, strerror(errno));
    }
    local_socket_stage_close(stage);
    errno = saved_errno;
}

/**
 * @brief Remove a published endpoint after setup fails, without deleting a replacement.
 */
static void local_socket_remove_recorded_after_failure(struct local_socket_path *socket_path)
{
    struct stat statbuf;
    int saved_errno = errno;

    if ((NULL == socket_path) || !socket_path->identity_valid) {
        return;
    }

    if (0 == local_socket_path_remove_recorded(socket_path)) {
        errno = saved_errno;
        return;
    }

    if ((0 != local_socket_path_stat(socket_path, &statbuf)) && (ENOENT == errno)) {
        /* The endpoint is gone; a private stage residue is safe to retain. */
        socket_path->identity_valid = false;
        logg(LOGG_WARNING, "LOCAL: Removed socket endpoint %s but retained a private staging directory: %s\n",
             socket_path->name, strerror(errno));
    } else {
        logg(LOGG_WARNING, "LOCAL: Could not safely remove socket endpoint %s after setup failure: %s\n",
             socket_path->name, strerror(errno));
    }
    errno = saved_errno;
}

/**
 * @brief Discard a staged socket before using a protected direct-bind fallback.
 */
static int local_socket_discard_stage_for_direct_bind(
    const struct local_socket_path *socket_path,
    struct local_socket_stage *stage)
{
    int saved_errno;

    if ((NULL == socket_path) || (NULL == stage) || !stage->socket_identity_valid) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_stage_discard_socket(stage, socket_path->name)) {
        saved_errno = errno;
        local_socket_stage_close(stage);
        errno = saved_errno;
        return -1;
    }
    if (0 != local_socket_stage_destroy(socket_path, stage)) {
        logg(LOGG_WARNING, "LOCAL: Retaining empty staging directory %s before protected direct bind: %s\n",
             stage->name, strerror(errno));
    }
    local_socket_stage_close(stage);
    return 0;
}

/**
 * @brief Bind directly in a conservatively protected parent as a last resort.
 */
static int local_socket_direct_bind(
    struct local_socket_path *socket_path,
    mode_t socket_mode,
    gid_t socket_gid,
    const char *socket_group_name,
    int backlog,
    int *listener_fd)
{
    bool bound         = false;
    bool umask_changed = false;
    mode_t old_umask   = 0;
    int parent_fd      = -1;
    int saved_errno    = 0;
    int sockfd         = -1;
    int status         = -1;

    if ((NULL == socket_path) || (NULL == listener_fd)) {
        errno = EINVAL;
        return -1;
    }
    *listener_fd = -1;

    if (0 != local_socket_path_parent_allows_privileged_metadata(socket_path)) {
        logg(LOGG_ERROR, "LOCAL: Cannot use direct local-socket bind in an unprotected parent: %s\n", strerror(errno));
        return -1;
    }

    sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) {
        return -1;
    }
    if (0 != local_socket_path_open_readable_parent(socket_path, &parent_fd)) {
        saved_errno = errno;
        goto done;
    }

    old_umask     = umask(0777 & ~(socket_mode & 0777));
    umask_changed = true;
    status        = local_socket_bind_relative(sockfd, parent_fd, socket_path->name, &bound);
    saved_errno   = errno;
    (void)umask(old_umask);
    umask_changed = false;
    (void)close(parent_fd);
    parent_fd = -1;
    if (0 != status) {
        goto done;
    }

    if (0 != local_socket_path_record_socket(socket_path)) {
        saved_errno = errno;
        goto done;
    }
    if (socket_path->identity.st_uid != geteuid()) {
        saved_errno = EAGAIN;
        errno       = saved_errno;
        goto done;
    }
    if (((gid_t)-1 != socket_gid) &&
        (0 != local_socket_path_chown_in_mode_protected_parent(socket_path, (uid_t)-1, socket_gid))) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: Failed to change socket ownership to group %s: %s\n",
             socket_group_name, strerror(saved_errno));
        goto done;
    }
    logg(LOGG_INFO_NF, "LOCAL: Setting connection queue length to %d\n", backlog);
    if (0 != listen(sockfd, backlog)) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: listen() error: %s\n", strerror(saved_errno));
        goto done;
    }

    *listener_fd = sockfd;
    return 0;

done:
    if (umask_changed) {
        (void)umask(old_umask);
    }
    if (parent_fd >= 0) {
        (void)close(parent_fd);
    }
    if (bound && !socket_path->identity_valid) {
        if (0 != local_socket_path_record_socket(socket_path)) {
            logg(LOGG_WARNING, "LOCAL: Could not record directly bound socket %s for safe cleanup: %s\n",
                 socket_path->name, strerror(errno));
        }
    }
    if (sockfd >= 0) {
        (void)close(sockfd);
    }
    if (socket_path->identity_valid) {
        local_socket_remove_recorded_after_failure(socket_path);
    }
    errno = (0 != saved_errno) ? saved_errno : EIO;
    return -1;
}

/**
 * @brief Safely identify and optionally remove a stale configured socket.
 *
 * The configured final path is probed before it is ever captured into a
 * staging directory. This avoids a transient disconnect of a live daemon.
 */
static int local_socket_handle_existing(const struct optstruct *opts, struct local_socket_path *socket_path)
{
    struct stat initial_stat;
    int parent_fd = -1;
    int connection_errno;
    int saved_errno;

    if (0 != local_socket_path_stat(socket_path, &initial_stat)) {
        if (ENOENT == errno) {
            return 0;
        }
        return -1;
    }
    if (!S_ISSOCK(initial_stat.st_mode)) {
        logg(LOGG_ERROR, "LOCAL: Socket path %s exists but is not a Unix socket.\n", socket_path->name);
        errno = EEXIST;
        return -1;
    }
    if (initial_stat.st_uid != geteuid()) {
        logg(LOGG_ERROR, "LOCAL: Refusing to inspect socket %s owned by UID %u.\n",
             socket_path->name, (unsigned int)initial_stat.st_uid);
        errno = EACCES;
        return -1;
    }

    if (0 != local_socket_path_open_readable_parent(socket_path, &parent_fd)) {
        return -1;
    }
    if (0 != local_socket_probe_relative(parent_fd, socket_path->name, &connection_errno)) {
        saved_errno = errno;
        (void)close(parent_fd);
        errno = saved_errno;
        return -1;
    }
    (void)close(parent_fd);

    if (0 == connection_errno) {
        logg(LOGG_ERROR, "LOCAL: Socket file %s is in use by another process.\n", socket_path->name);
        errno = EADDRINUSE;
        return -1;
    }
    if (ECONNREFUSED != connection_errno) {
        logg(LOGG_ERROR, "LOCAL: Could not confirm whether socket %s is stale: %s\n",
             socket_path->name, strerror(connection_errno));
        errno = connection_errno;
        return -1;
    }
    if (!optget(opts, "FixStaleSocket")->enabled) {
        logg(LOGG_ERROR, "LOCAL: Socket file %s is stale. Enable FixStaleSocket or remove it manually.\n", socket_path->name);
        errno = EADDRINUSE;
        return -1;
    }

    if ((0 != local_socket_path_record_socket(socket_path)) ||
        (initial_stat.st_dev != socket_path->identity.st_dev) ||
        (initial_stat.st_ino != socket_path->identity.st_ino) ||
        (socket_path->identity.st_uid != geteuid())) {
        saved_errno                 = (0 != errno) ? errno : EAGAIN;
        socket_path->identity_valid = false;
        errno                       = saved_errno;
        logg(LOGG_ERROR, "LOCAL: Socket file %s changed while checking whether it was stale.\n", socket_path->name);
        return -1;
    }

    logg(LOGG_INFO_NF, "LOCAL: Removing stale socket file %s\n", socket_path->name);
    if (0 == local_socket_path_remove_stale_recorded(socket_path)) {
        return 0;
    }

    saved_errno = errno;
    if ((0 != local_socket_path_stat(socket_path, &initial_stat)) && (ENOENT == errno)) {
        /* The stale endpoint was removed; leave an uncertain private stage alone. */
        socket_path->identity_valid = false;
        logg(LOGG_WARNING, "LOCAL: Removed stale socket endpoint %s but retained a private staging directory: %s\n",
             socket_path->name, strerror(saved_errno));
        return 0;
    }

    logg(LOGG_ERROR, "LOCAL: Could not safely remove stale socket %s: %s\n",
         socket_path->name, strerror(saved_errno));
    socket_path->identity_valid = false;
    errno                       = saved_errno;
    return -1;
}

int localserver(const struct optstruct *opts, struct local_socket_path *socket_path)
{
    const char *configured_socket;
    const char *socket_group_name   = NULL;
    struct local_socket_stage stage = {.directory_fd = -1};
    bool staged_socket_bound        = false;
    bool umask_changed              = false;
    mode_t socket_mode;
    mode_t old_umask = 0;
    gid_t socket_gid = (gid_t)-1;
    int sockfd       = -1;
    int backlog;
    int saved_errno = 0;
    int num_fd;

    if ((NULL == opts) || (NULL == socket_path) || (socket_path->directory_fd >= 0) ||
        (NULL != socket_path->name) || (NULL != socket_path->parent_path) || socket_path->identity_valid) {
        errno = EINVAL;
        return -1;
    }

    num_fd = sd_listen_fds(0);
    if (num_fd > 2) {
        logg(LOGG_ERROR, "LOCAL: Received more than two file descriptors from systemd.\n");
        return -1;
    } else if (num_fd > 0) {
        int i;

        for (i = 0; i < num_fd; i += 1) {
            sockfd = SD_LISTEN_FDS_START + i;
            if (sd_is_socket(sockfd, AF_UNIX, SOCK_STREAM, 1) == 1) {
                break;
            }
            sockfd = -2;
        }
        if (sockfd == -2) {
            logg(LOGG_INFO_NF, "LOCAL: No local AF_UNIX SOCK_STREAM socket received from systemd.\n");
            return -2;
        }
        logg(LOGG_INFO_NF, "LOCAL: Received AF_UNIX SOCK_STREAM socket from systemd.\n");
        return sockfd;
    }

    configured_socket = optget(opts, "LocalSocket")->strarg;
    if ((NULL == configured_socket) || ('\0' == configured_socket[0])) {
        errno = EINVAL;
        return -1;
    }
    if ((0 != local_socket_parse_mode(opts, &socket_mode)) ||
        (0 != local_socket_parse_group(opts, &socket_group_name, &socket_gid))) {
        return -1;
    }
    if (0 != local_socket_path_open_or_create_parent(configured_socket, socket_path)) {
        logg(LOGG_ERROR, "LOCAL: Cannot open the socket directory for %s: %s\n", configured_socket, strerror(errno));
        return -1;
    }
    if (0 != local_socket_prepare_current_directory()) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: Cannot prepare a working directory for socket setup: %s\n", strerror(saved_errno));
        goto done;
    }
    if (0 != local_socket_handle_existing(opts, socket_path)) {
        saved_errno = errno;
        goto done;
    }

    sockfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (sockfd < 0) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: Socket allocation error: %s\n", strerror(saved_errno));
        goto done;
    }
    if (0 != local_socket_stage_create(socket_path, &stage)) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: Could not create a private socket staging directory: %s\n", strerror(saved_errno));
        goto done;
    }

    old_umask     = umask(0777 & ~(socket_mode & 0777));
    umask_changed = true;
    if (0 != local_socket_bind_relative(sockfd, stage.directory_fd, socket_path->name, &staged_socket_bound)) {
        saved_errno = errno;
        (void)umask(old_umask);
        umask_changed = false;
        if (staged_socket_bound &&
            (0 != local_socket_stage_record_socket(socket_path, &stage, socket_path->name))) {
            logg(LOGG_WARNING, "LOCAL: Could not record staged socket %s for safe cleanup: %s\n",
                 configured_socket, strerror(errno));
        }
        logg(LOGG_ERROR, "LOCAL: Socket file %s could not be bound in its staging directory: %s\n",
             configured_socket, strerror(saved_errno));
        goto done;
    }
    (void)umask(old_umask);
    umask_changed = false;
    if (0 != local_socket_stage_record_socket(socket_path, &stage, socket_path->name)) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: Could not verify staged socket %s: %s\n", configured_socket, strerror(saved_errno));
        goto done;
    }
    if (((gid_t)-1 != socket_gid) &&
        (0 != local_socket_stage_chown_socket(socket_path, &stage, socket_path->name, (uid_t)-1, socket_gid))) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: Failed to change staged socket ownership to group %s: %s\n",
             socket_group_name, strerror(saved_errno));
        goto done;
    }

    backlog = optget(opts, "MaxConnectionQueueLength")->numarg;
    logg(LOGG_INFO_NF, "LOCAL: Setting connection queue length to %d\n", backlog);
    if (0 != listen(sockfd, backlog)) {
        saved_errno = errno;
        logg(LOGG_ERROR, "LOCAL: listen() error: %s\n", strerror(saved_errno));
        goto done;
    }
    if (0 != local_socket_stage_publish_socket(&stage, socket_path->name, socket_path)) {
        saved_errno = errno;
        if ((ENOTSUP == saved_errno) && !socket_path->identity_valid) {
            if (0 != local_socket_path_parent_allows_privileged_metadata(socket_path)) {
                saved_errno = errno;
                logg(LOGG_ERROR, "LOCAL: No safe atomic socket publication is available and the parent is not safe for a direct bind: %s\n",
                     strerror(saved_errno));
                goto done;
            }
            if (0 == local_socket_discard_stage_for_direct_bind(socket_path, &stage)) {
                (void)close(sockfd);
                sockfd = -1;
                if (0 == local_socket_direct_bind(socket_path, socket_mode, socket_gid,
                                                  socket_group_name, backlog, &sockfd)) {
                    logg(LOGG_INFO_NF, "LOCAL: Unix socket file %s\n", configured_socket);
                    return sockfd;
                }
                saved_errno = errno;
            } else {
                saved_errno = errno;
            }
        } else {
            logg(LOGG_ERROR, "LOCAL: Could not safely publish socket file %s: %s\n",
                 configured_socket, strerror(saved_errno));
        }
        goto done;
    }
    if (0 != local_socket_stage_destroy(socket_path, &stage)) {
        logg(LOGG_WARNING, "LOCAL: Socket file %s is active but its staging directory %s could not be removed: %s\n",
             configured_socket, stage.name, strerror(errno));
    }
    local_socket_stage_close(&stage);

    logg(LOGG_INFO_NF, "LOCAL: Unix socket file %s\n", configured_socket);
    return sockfd;

done:
    if (umask_changed) {
        (void)umask(old_umask);
    }
    if (sockfd >= 0) {
        (void)close(sockfd);
    }
    if (socket_path->identity_valid) {
        local_socket_remove_recorded_after_failure(socket_path);
    }
    if (stage.directory_fd >= 0) {
        local_socket_stage_close_after_failure(socket_path, &stage, staged_socket_bound);
    }
    local_socket_path_close(socket_path);
    errno = (0 != saved_errno) ? saved_errno : EIO;
    return -1;
}
#endif
