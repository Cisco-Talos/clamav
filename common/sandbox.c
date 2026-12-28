/*
 *  Limit what the process can do while it scans files.
 *
 *  Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "clamav.h"
#include "sandbox.h"

#ifdef HAVE_LINUX_LANDLOCK_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

/* Older kernel headers do not have all of these. */
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif

#define WRITE_FILE_ACCESS (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE)
#define WRITE_ACCESS (WRITE_FILE_ACCESS |                                              \
                      LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | \
                      LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |     \
                      LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |     \
                      LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |   \
                      LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER)

/* struct landlock_ruleset_attr, which is shorter in older kernel headers. A
 * kernel accepts the full size if the fields that it doesn't know are 0. */
struct ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

static int allow_path(int ruleset, const char *path, uint64_t access)
{
    struct landlock_path_beneath_attr rule;
    struct stat sb;
    int ret = -1;
    int saved_errno;

    rule.parent_fd = open(path, O_PATH | O_CLOEXEC);
    if (rule.parent_fd < 0) {
        return -1;
    }

    if (0 == fstat(rule.parent_fd, &sb)) {
        if (!S_ISDIR(sb.st_mode)) {
            /* The other access rights are only valid for directories. */
            access &= WRITE_FILE_ACCESS;
        }
        rule.allowed_access = access;

        ret = (int)syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    }

    saved_errno = errno;
    close(rule.parent_fd);
    errno = saved_errno;

    return ret;
}

static bool is_root_directory(const char *path)
{
    struct stat root;
    struct stat sb;

    return 0 == stat("/", &root) && 0 == stat(path, &sb) &&
           root.st_dev == sb.st_dev && root.st_ino == sb.st_ino;
}

int sandbox_enter(const char *const *writable, size_t writable_count, unsigned int flags)
{
    struct ruleset_attr attr;
    int ret = -1;
    int abi;
    int ruleset;
    int saved_errno;
    size_t i;

    abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 1) {
        /* Not supported by the kernel, or disabled. */
        return 0;
    }

    memset(&attr, 0, sizeof(attr));

    if (flags & SANDBOX_WRITE_ANYWHERE) {
        if (abi < 2) {
            /* This version always denies to move files to another directory. */
            return 0;
        }
        attr.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_REFER;
    } else {
        attr.handled_access_fs = LANDLOCK_ACCESS_FS_EXECUTE | WRITE_ACCESS;
        if (abi < 2) {
            attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_REFER;
        }
        if (abi < 3) {
            attr.handled_access_fs &= ~LANDLOCK_ACCESS_FS_TRUNCATE;
        }
    }
    if (abi >= 4 && !(flags & SANDBOX_CONNECT_TCP)) {
        attr.handled_access_net = LANDLOCK_ACCESS_NET_CONNECT_TCP;
    }
    if (abi >= 6) {
        attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
    }

    ruleset = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset < 0) {
        return -1;
    }

    if (flags & SANDBOX_WRITE_ANYWHERE) {
        if (allow_path(ruleset, "/", LANDLOCK_ACCESS_FS_REFER) < 0) {
            goto done;
        }
    } else {
        for (i = 0; i < writable_count; i++) {
            /* A path that doesn't exist needs no rule. A rule for the root
             * directory would allow to write everywhere. */
            if (NULL != writable[i] && !is_root_directory(writable[i]) &&
                allow_path(ruleset, writable[i], WRITE_ACCESS & attr.handled_access_fs) < 0 &&
                ENOENT != errno) {
                goto done;
            }
        }
    }

    if (0 == prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) &&
        0 == syscall(SYS_landlock_restrict_self, ruleset, 0)) {
        ret = 1;
    }

done:
    saved_errno = errno;
    close(ruleset);
    errno = saved_errno;

    return ret;
}

#else /* !HAVE_LINUX_LANDLOCK_H */

int sandbox_enter(const char *const *writable, size_t writable_count, unsigned int flags)
{
    UNUSEDPARAM(writable);
    UNUSEDPARAM(writable_count);
    UNUSEDPARAM(flags);

    return 0;
}

#endif
