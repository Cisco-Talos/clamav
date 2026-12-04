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
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#include <string.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifndef _WIN32
#include <sys/socket.h>
#include <sys/un.h>
#include <pwd.h>
#include <grp.h>
#include <sys/types.h>
#if defined(C_DARWIN)
#include <sys/acl.h>
#endif
#if defined(C_LINUX)
#include <sys/syscall.h>
#include <sys/xattr.h>
#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1U << 0)
#endif
#endif
#if defined(__FreeBSD__)
#include <sys/acl.h>
#endif
#endif
#include <dirent.h>
#include <fcntl.h>
#include <ctype.h>
#include <errno.h>

// libclamav
#include "cvd.h"
#include "others.h" /* for cli_rmdirs() */
#include "regex/regex.h"
#include "version.h"

#include "optparser.h"
#include "output.h"
#include "misc.h"

#include <signal.h>

#ifndef WIN32
#include <sys/wait.h>
#endif

#ifndef REPO_VERSION
#define REPO_VERSION "exported"
#endif

#ifndef _WIN32
#define LOCAL_SOCKET_STAGE_NAME_SIZE 96
#define LOCAL_SOCKET_CREATED_PARENT_MODE 0711

static int local_socket_open_nointr(const char *path, int flags)
{
    int fd;

    do {
        fd = open(path, flags);
    } while ((fd < 0) && (EINTR == errno));

    return fd;
}

static int local_socket_openat_nointr(int dirfd, const char *path, int flags, mode_t mode)
{
    int fd;

    do {
        fd = openat(dirfd, path, flags, mode);
    } while ((fd < 0) && (EINTR == errno));

    return fd;
}

#if defined(C_LINUX)
/**
 * @brief Duplicate a descriptor while preserving close-on-exec when available.
 */
static int local_socket_dup_nointr(int fd)
{
    int duplicate;

#ifdef F_DUPFD_CLOEXEC
    do {
        duplicate = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    } while ((duplicate < 0) && (EINTR == errno));
#else
    do {
        duplicate = dup(fd);
    } while ((duplicate < 0) && (EINTR == errno));
#endif

    return duplicate;
}
#endif

static int local_socket_fstatat_nointr(int dirfd, const char *path, struct stat *statbuf, int flags)
{
    int rc;

    do {
        rc = fstatat(dirfd, path, statbuf, flags);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_unlinkat_nointr(int dirfd, const char *path, int flags)
{
    int rc;

    do {
        rc = unlinkat(dirfd, path, flags);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_mkdirat_nointr(int dirfd, const char *path, mode_t mode)
{
    int rc;

    do {
        rc = mkdirat(dirfd, path, mode);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

/**
 * @brief Create an automatically-created socket parent with a safe fixed mode.
 *
 * Socket endpoint permissions are configured separately.  An automatically
 * created parent must remain safe for later stale-socket recovery and cleanup,
 * while allowing clients to traverse a known endpoint path.
 */
static int local_socket_mkdirat_created_parent_nointr(int dirfd, const char *path)
{
    mode_t old_umask;
    int rc;
    int saved_errno;

    old_umask   = umask(0);
    rc          = local_socket_mkdirat_nointr(dirfd, path, LOCAL_SOCKET_CREATED_PARENT_MODE);
    saved_errno = errno;
    (void)umask(old_umask);
    errno = saved_errno;
    return rc;
}

static int local_socket_fchmodat_nointr(int dirfd, const char *path, mode_t mode)
{
    int rc;

    do {
        rc = fchmodat(dirfd, path, mode, 0);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_renameat_nointr(int olddirfd, const char *oldname, int newdirfd, const char *newname)
{
    int rc;

    do {
        rc = renameat(olddirfd, oldname, newdirfd, newname);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_fchmod_nointr(int fd, mode_t mode)
{
    int rc;

    do {
        rc = fchmod(fd, mode);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_fchownat_nointr(int dirfd, const char *path, uid_t owner, gid_t group, int flags)
{
    int rc;

    do {
        rc = fchownat(dirfd, path, owner, group, flags);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_fchdir_nointr(int fd)
{
    int rc;

    do {
        rc = fchdir(fd);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

static int local_socket_linkat_nointr(
    int olddirfd,
    const char *oldname,
    int newdirfd,
    const char *newname,
    int flags)
{
    int rc;

    do {
        rc = linkat(olddirfd, oldname, newdirfd, newname, flags);
    } while ((rc < 0) && (EINTR == errno));

    return rc;
}

/**
 * @brief Determine whether socket publication is unsupported by this filesystem.
 *
 * AF_UNIX socket hard links are not supported by every filesystem.  When a
 * platform's no-replace rename also reports this class of unsupported
 * operation, let the caller select its separately guarded direct-bind
 * fallback.  Do not classify EPERM/EACCES as unsupported: those can indicate
 * an authorization or policy failure that must remain visible to the caller.
 */
static bool local_socket_publication_unsupported_errno(int error)
{
    if (ENOTSUP == error) {
        return true;
    }
#ifdef EOPNOTSUPP
    if (EOPNOTSUPP == error) {
        return true;
    }
#endif

    return false;
}

static int local_socket_parent_open_flags(void)
{
    int flags = 0;

    /*
     * The parent is used only as an anchor for *at() operations. Preserve
     * support for write+search-only runtime directories by avoiding an
     * unnecessary read-permission requirement.
     */
#ifdef O_SEARCH
    flags |= O_SEARCH;
#elif defined(O_PATH)
    flags |= O_PATH;
#else
    flags |= O_RDONLY;
#endif
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif

    return flags;
}

static int local_socket_stage_open_flags(void)
{
    /*
     * Callers use the private stage with fchdir() before binding and probing
     * relative Unix-domain socket paths. O_PATH (Linux) and O_SEARCH are
     * useful parent anchors, but are not portable fchdir() descriptors.
     */
    int flags = O_RDONLY;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif

    return flags;
}

static bool local_socket_component_is_safe(const char *name)
{
    return (NULL != name) && ('\0' != name[0]) &&
           (NULL == strchr(name, '/')) &&
           (0 != strcmp(name, ".")) &&
           (0 != strcmp(name, ".."));
}

static bool local_socket_path_is_valid(const struct local_socket_path *socket_path)
{
    return (NULL != socket_path) && (socket_path->directory_fd >= 0) &&
           local_socket_component_is_safe(socket_path->name);
}

/* Output handles must be explicitly initialized and released before reuse. */
static bool local_socket_path_is_clean(const struct local_socket_path *socket_path)
{
    return (NULL != socket_path) && (socket_path->directory_fd == -1) &&
           (NULL == socket_path->name) && (NULL == socket_path->parent_path) &&
           !socket_path->identity_valid;
}

static bool local_socket_stage_is_valid(const struct local_socket_stage *stage)
{
    return (NULL != stage) && (stage->directory_fd >= 0) &&
           local_socket_component_is_safe(stage->name);
}

static bool local_socket_stage_is_clean(const struct local_socket_stage *stage)
{
    return (NULL != stage) && (stage->directory_fd == -1) &&
           (NULL == stage->name) && !stage->socket_identity_valid;
}

static int local_socket_verify_directory_fd(int fd)
{
    struct stat statbuf;

    if (0 != fstat(fd, &statbuf)) {
        return -1;
    }
    if (!S_ISDIR(statbuf.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }

    return 0;
}

static int local_socket_open_directory_nointr(const char *path)
{
#ifndef O_NOFOLLOW
    UNUSEDPARAM(path);
    errno = ENOTSUP;
    return -1;
#else
    int fd = local_socket_open_nointr(path, local_socket_parent_open_flags());

    if ((fd >= 0) && (0 != local_socket_verify_directory_fd(fd))) {
        int saved_errno = errno;

        (void)close(fd);
        errno = saved_errno;
        fd    = -1;
    }

    return fd;
#endif
}

static int local_socket_openat_parent_directory_nointr(int dirfd, const char *path)
{
#ifndef O_NOFOLLOW
    UNUSEDPARAM(dirfd);
    UNUSEDPARAM(path);
    errno = ENOTSUP;
    return -1;
#else
    int fd = local_socket_openat_nointr(dirfd, path, local_socket_parent_open_flags(), 0);

    if ((fd >= 0) && (0 != local_socket_verify_directory_fd(fd))) {
        int saved_errno = errno;

        (void)close(fd);
        errno = saved_errno;
        fd    = -1;
    }

    return fd;
#endif
}

static int local_socket_openat_directory_nointr(int dirfd, const char *path)
{
#ifndef O_NOFOLLOW
    UNUSEDPARAM(dirfd);
    UNUSEDPARAM(path);
    errno = ENOTSUP;
    return -1;
#else
    int fd = local_socket_openat_nointr(dirfd, path, local_socket_stage_open_flags(), 0);

    if ((fd >= 0) && (0 != local_socket_verify_directory_fd(fd))) {
        int saved_errno = errno;

        (void)close(fd);
        errno = saved_errno;
        fd    = -1;
    }

    return fd;
#endif
}

/**
 * @brief Open a socket-path parent one component at a time without symlinks.
 *
 * The final component is not included in this traversal.  The returned fd
 * therefore anchors every later *at() operation at the exact parent selected
 * during configuration parsing, rather than at a pathname that a later
 * rename or symlink change can redirect.
 */
static int local_socket_open_parent_nofollow(const char *path, const char *final_separator)
{
    const char *cursor;
    const char *component_end;
    char *component = NULL;
    int directory_fd;

    if ((NULL == path) || (NULL == final_separator) || (final_separator < path)) {
        errno = EINVAL;
        return -1;
    }

    directory_fd = local_socket_open_directory_nointr(('/' == path[0]) ? "/" : ".");
    if (directory_fd < 0) {
        return -1;
    }

    cursor = ('/' == path[0]) ? path + 1 : path;
    while (cursor < final_separator) {
        size_t component_length;
        int next_fd;

        while ((cursor < final_separator) && ('/' == *cursor)) {
            cursor++;
        }
        if (cursor == final_separator) {
            break;
        }

        component_end = cursor;
        while ((component_end < final_separator) && ('/' != *component_end)) {
            component_end++;
        }
        component_length = (size_t)(component_end - cursor);
        if (0 == component_length) {
            errno = EINVAL;
            goto done;
        }
        if ((1 == component_length) && ('.' == cursor[0])) {
            cursor = component_end;
            continue;
        }
        if ((2 == component_length) && ('.' == cursor[0]) && ('.' == cursor[1])) {
            errno = EINVAL;
            goto done;
        }

        component = malloc(component_length + 1);
        if (NULL == component) {
            errno = ENOMEM;
            goto done;
        }
        memcpy(component, cursor, component_length);
        component[component_length] = '\0';

        next_fd = local_socket_openat_parent_directory_nointr(directory_fd, component);
        free(component);
        component = NULL;
        if (next_fd < 0) {
            goto done;
        }
        (void)close(directory_fd);
        directory_fd = next_fd;
        cursor       = component_end;
    }

    return directory_fd;

done:
    free(component);
    (void)close(directory_fd);
    return -1;
}

/**
 * @brief Duplicate the configured parent spelling for an absolute-route audit.
 *
 * The descriptor retained by local_socket_path_open() is authoritative for
 * descriptor-aware operations.  We retain this spelling only so an opaque
 * listener API that must reopen an absolute pathname can be preflighted
 * component-by-component immediately before it is called.
 */
static char *local_socket_parent_path_dup(const char *path, const char *separator)
{
    size_t length;
    char *parent_path;

    if (NULL == separator) {
        return strdup(".");
    }

    if (separator == path) {
        return strdup("/");
    }

    length      = (size_t)(separator - path);
    parent_path = malloc(length + 1);
    if (NULL == parent_path) {
        return NULL;
    }
    memcpy(parent_path, path, length);
    parent_path[length] = '\0';
    return parent_path;
}

static bool local_socket_stat_same_file(const struct stat *first, const struct stat *second)
{
    return (first->st_dev == second->st_dev) && (first->st_ino == second->st_ino);
}

static bool local_socket_stage_is_private(const struct stat *statbuf)
{
    return S_ISDIR(statbuf->st_mode) &&
           (statbuf->st_uid == geteuid()) &&
           (0 == (statbuf->st_mode & (S_IRWXG | S_IRWXO)));
}

/**
 * @brief Select the normalized private mode for a socket staging directory.
 *
 * An S_ISGID parent intentionally passes its group to child sockets when a
 * listener does not configure an explicit socket group. Preserve only that
 * inherited bit: the stage remains private and must not retain setuid or
 * sticky semantics.
 */
static mode_t local_socket_stage_private_mode(mode_t existing_mode)
{
    return 0700 | (existing_mode & S_ISGID);
}

/**
 * @brief Check that a stage has its requested private mode and no other special bits.
 */
static bool local_socket_stage_has_private_mode(const struct stat *statbuf, mode_t expected_mode)
{
    mode_t checked_bits;

    checked_bits = S_IRWXU | S_IRWXG | S_IRWXO | S_ISUID | S_ISGID | S_ISVTX;
    return (statbuf->st_mode & checked_bits) == expected_mode;
}

static void local_socket_path_reset(struct local_socket_path *socket_path)
{
    if (NULL == socket_path) {
        return;
    }

    socket_path->directory_fd   = -1;
    socket_path->name           = NULL;
    socket_path->parent_path    = NULL;
    socket_path->identity_valid = false;
    memset(&socket_path->identity, 0, sizeof(socket_path->identity));
}

static void local_socket_stage_reset(struct local_socket_stage *stage)
{
    if (NULL == stage) {
        return;
    }

    stage->directory_fd               = -1;
    stage->name                       = NULL;
    stage->socket_identity_valid      = false;
    stage->noreplace_rename_supported = false;
    memset(&stage->directory_identity, 0, sizeof(stage->directory_identity));
    memset(&stage->socket_identity, 0, sizeof(stage->socket_identity));
}

/**
 * @brief Rename without replacing an entry that appeared at the destination.
 *
 * Linux and Darwin provide a kernel no-replace primitive.  Other platforms
 * deliberately return ENOTSUP rather than using renameat(), which would
 * overwrite a raced destination.
 */
static int local_socket_renameat_noreplace_nointr(int olddirfd, const char *oldname, int newdirfd, const char *newname)
{
    int rc;

#if defined(C_DARWIN)
    do {
        rc = renameatx_np(olddirfd, oldname, newdirfd, newname, RENAME_EXCL);
    } while ((rc < 0) && (EINTR == errno));
#elif defined(C_LINUX) && defined(SYS_renameat2)
    do {
        rc = (int)syscall(SYS_renameat2, olddirfd, oldname, newdirfd, newname, RENAME_NOREPLACE);
    } while ((rc < 0) && (EINTR == errno));

    if ((rc < 0) && (ENOSYS == errno)) {
        errno = ENOTSUP;
    }
#else
    UNUSEDPARAM(olddirfd);
    UNUSEDPARAM(oldname);
    UNUSEDPARAM(newdirfd);
    UNUSEDPARAM(newname);
    errno                   = ENOTSUP;
    rc                      = -1;
#endif

    return rc;
}

static bool local_socket_stage_supports_noreplace_rename(int directory_fd)
{
    const char source_name[]      = ".rename-noreplace-source";
    const char destination_name[] = ".rename-noreplace-destination";
    bool supported                = false;

    if (directory_fd < 0) {
        errno = EINVAL;
        return false;
    }

    if (0 != local_socket_mkdirat_nointr(directory_fd, source_name, 0700)) {
        return false;
    }
    if (0 != local_socket_mkdirat_nointr(directory_fd, destination_name, 0700)) {
        int saved_errno = errno;

        (void)local_socket_unlinkat_nointr(directory_fd, source_name, AT_REMOVEDIR);
        errno = saved_errno;
        return false;
    }

    if (0 != local_socket_renameat_noreplace_nointr(directory_fd, source_name, directory_fd, destination_name)) {
        supported = (EEXIST == errno);
    }

    (void)local_socket_unlinkat_nointr(directory_fd, source_name, AT_REMOVEDIR);
    (void)local_socket_unlinkat_nointr(directory_fd, destination_name, AT_REMOVEDIR);

    if (!supported) {
        errno = ENOTSUP;
    }

    return supported;
}

static int local_socket_stage_stat_directory(
    const struct local_socket_path *parent,
    const struct local_socket_stage *stage,
    struct stat *fd_stat,
    struct stat *path_stat)
{
    if (!local_socket_path_is_valid(parent) || !local_socket_stage_is_valid(stage) ||
        (NULL == fd_stat) || (NULL == path_stat)) {
        errno = EINVAL;
        return -1;
    }

    if (0 != fstat(stage->directory_fd, fd_stat)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(parent->directory_fd, stage->name, path_stat, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!local_socket_stat_same_file(fd_stat, path_stat)) {
        errno = EAGAIN;
        return -1;
    }

    return 0;
}

#if defined(C_LINUX)
static int local_socket_linux_acl_xattr_result_is_unambiguous(
    ssize_t size,
    int query_errno,
    bool require_inspectable)
{
    if (size >= 0) {
        errno = EACCES;
        return -1;
    }
    if (ENODATA == query_errno) {
        return 0;
    }
    if (((ENOTSUP == query_errno) || (EOPNOTSUPP == query_errno)) && !require_inspectable) {
        return 0;
    }

    errno = query_errno;
    return -1;
}

static int local_socket_linux_acl_xattr_is_unambiguous_fd(
    int directory_fd,
    const char *name,
    bool require_inspectable)
{
    ssize_t size;
    int query_errno;

    do {
        size = fgetxattr(directory_fd, name, NULL, 0);
    } while ((size < 0) && (EINTR == errno));

    query_errno = errno;
    return local_socket_linux_acl_xattr_result_is_unambiguous(size, query_errno, require_inspectable);
}

/**
 * @brief Query one ACL xattr through a procfs descriptor reference.
 *
 * Linux permits a directory opened with O_PATH to be used for anchored *at()
 * operations and fchdir(), which is needed for a write-and-search-only
 * socket parent. fgetxattr() cannot use an O_PATH descriptor, so use procfs'
 * descriptor reference to inspect the same open directory without reopening
 * its configured pathname.
 */
static int local_socket_linux_acl_xattr_is_unambiguous_procfd(
    int directory_fd,
    const char *name,
    bool require_inspectable)
{
    char descriptor_path[64];
    ssize_t size;
    int length;
    int query_errno;

    length = snprintf(descriptor_path, sizeof(descriptor_path), "/proc/self/fd/%d", directory_fd);
    if ((length < 0) || ((size_t)length >= sizeof(descriptor_path))) {
        errno = ENAMETOOLONG;
        return -1;
    }

    do {
        size = getxattr(descriptor_path, name, NULL, 0);
    } while ((size < 0) && (EINTR == errno));

    query_errno = errno;
    return local_socket_linux_acl_xattr_result_is_unambiguous(size, query_errno, require_inspectable);
}

/**
 * @brief Query a parent ACL through a descriptor anchored at it.
 *
 * Linux deliberately opens a local_socket_path parent with O_PATH when
 * available so a valid write-and-search-only runtime directory remains a
 * usable *at() anchor. First use a readable descriptor where possible, which
 * also works on Linux systems without procfs. If the parent deliberately has
 * no read permission, inspect the exact retained O_PATH directory through its
 * procfs descriptor reference instead. A failed procfs query remains an
 * error, so privileged callers continue to fail closed when ACLs cannot be
 * inspected.
 */
static int local_socket_linux_directory_has_unambiguous_acl(
    int directory_fd,
    bool require_inspectable)
{
    int readable_fd;
    int result = -1;
    int saved_errno;
    readable_fd = local_socket_openat_nointr(directory_fd, ".", local_socket_stage_open_flags(), 0);
    if (readable_fd < 0) {
        if (EACCES != errno) {
            return -1;
        }

        if (0 != local_socket_linux_acl_xattr_is_unambiguous_procfd(
                     directory_fd, "system.posix_acl_access", require_inspectable)) {
            return -1;
        }
        return local_socket_linux_acl_xattr_is_unambiguous_procfd(
            directory_fd, "system.posix_acl_default", require_inspectable);
    }
    if (0 != local_socket_verify_directory_fd(readable_fd)) {
        saved_errno = errno;
        (void)close(readable_fd);
        errno = saved_errno;
        return -1;
    }

    if (0 == local_socket_linux_acl_xattr_is_unambiguous_fd(
                 readable_fd, "system.posix_acl_access", require_inspectable)) {
        result = local_socket_linux_acl_xattr_is_unambiguous_fd(
            readable_fd, "system.posix_acl_default", require_inspectable);
    }
    saved_errno = errno;
    (void)close(readable_fd);
    errno = saved_errno;
    return result;
}
#endif

#if defined(__FreeBSD__)
static int local_socket_freebsd_acl_is_unambiguous(
    int directory_fd,
    acl_type_t type,
    bool *inspectable)
{
    acl_t acl;
    int trivial;

    if (NULL == inspectable) {
        errno = EINVAL;
        return -1;
    }
    *inspectable = false;

    do {
        acl = acl_get_fd_np(directory_fd, type);
    } while ((NULL == acl) && (EINTR == errno));
    if (NULL == acl) {
        if (ENOENT == errno) {
            *inspectable = true;
            return 0;
        }
        if ((EOPNOTSUPP == errno) || (ENOTSUP == errno) || (EINVAL == errno)) {
            return 0;
        }
        return -1;
    }
    *inspectable = true;
    if (0 != acl_is_trivial_np(acl, &trivial)) {
        int saved_errno = errno;

        (void)acl_free(acl);
        errno = saved_errno;
        return -1;
    }
    (void)acl_free(acl);
    if (0 == trivial) {
        errno = EACCES;
        return -1;
    }

    return 0;
}
#endif

/**
 * @brief Check whether an open directory has only mode-bit ACL semantics.
 *
 * A stage-directory removal is inherently pathname based: there is no
 * portable unlink-if-this-is-still-the-same-directory operation.  Before
 * relying on traditional mode bits to prevent a replacement between a stat
 * and unlinkat(AT_REMOVEDIR), reject directory ACLs that might grant an
 * additional principal access not visible in st_mode.  Inspect both access
 * and inheritable/default ACL representations, because a direct listener
 * bind can inherit access that is not visible on the parent itself.
 *
 * This is intentionally conservative.  For a privileged pathname operation,
 * callers set require_inspectable and platforms without a supported ACL API
 * fail closed.  Nonprivileged staging may retain the traditional mode-bit
 * policy on an unsupported platform.  On platforms with an ACL API, an
 * unexpected query error is never treated as proof that the directory is
 * protected.
 */
static int local_socket_directory_has_unambiguous_acl(int directory_fd, bool require_inspectable)
{
#if defined(C_LINUX)
    return local_socket_linux_directory_has_unambiguous_acl(directory_fd, require_inspectable);
#elif defined(C_DARWIN)
    acl_t acl;

    /* Extended ACLs include inheritable entries, so reject any explicit ACL. */
    do {
        acl = acl_get_fd_np(directory_fd, ACL_TYPE_EXTENDED);
    } while ((NULL == acl) && (EINTR == errno));

    if (NULL != acl) {
        (void)acl_free(acl);
        errno = EACCES;
        return -1;
    }
    if (ENOENT == errno) {
        return 0;
    }
#ifdef ENOATTR
    if (ENOATTR == errno) {
        return 0;
    }
#endif
    if (((ENOTSUP == errno) || (EOPNOTSUPP == errno)) && !require_inspectable) {
        return 0;
    }
    return -1;
#elif defined(__FreeBSD__)
    bool access_inspectable = false;
    bool nfs4_inspectable   = false;

    /*
     * FreeBSD supports both POSIX.1e and NFSv4 ACLs. acl_is_trivial_np()
     * tells us whether either representation can be expressed entirely by
     * st_mode, which is precisely the property needed by the mode-bit policy.
     */
    if (0 != local_socket_freebsd_acl_is_unambiguous(
                 directory_fd, ACL_TYPE_ACCESS, &access_inspectable)) {
        return -1;
    }

#ifdef ACL_TYPE_DEFAULT
    {
        bool default_inspectable = false;

        if (0 != local_socket_freebsd_acl_is_unambiguous(
                     directory_fd, ACL_TYPE_DEFAULT, &default_inspectable)) {
            return -1;
        }
        /* A filesystem without default-ACL semantics has no inherited ACL. */
        UNUSEDPARAM(default_inspectable);
    }
#endif

#ifdef ACL_TYPE_NFS4
    /* A POSIX.1e query can return EINVAL on a directory using NFSv4 ACLs. */
    if (0 != local_socket_freebsd_acl_is_unambiguous(
                 directory_fd, ACL_TYPE_NFS4, &nfs4_inspectable)) {
        return -1;
    }
#endif

    if (require_inspectable && !access_inspectable && !nfs4_inspectable) {
        errno = ENOTSUP;
        return -1;
    }

    return 0;
#else
    /*
     * No supported native ACL inspection API is available here. Retain the
     * traditional mode-bit protected-parent policy rather than disabling all
     * local sockets on this platform. Platforms with inspectable ACLs above
     * continue to fail closed for ambiguous access or inherited permissions.
     */
    UNUSEDPARAM(directory_fd);
    if (require_inspectable) {
        errno = ENOTSUP;
        return -1;
    }
    return 0;
#endif
}

/**
 * @brief Check the portable mode-bit conditions for a protected socket parent.
 *
 * The ACL-aware wrapper below supplements this traditional mode-bit check
 * before any operation that changes or removes a pathname entry.
 */
static int local_socket_path_parent_is_mode_protected(
    const struct local_socket_path *socket_path,
    const struct stat *entry_stat,
    uid_t expected_owner)
{
    struct stat parent_stat;
    bool owner_private;
    bool sticky_protected;
    bool root_expected_owner;

    if (!local_socket_path_is_valid(socket_path) || (NULL == entry_stat)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != fstat(socket_path->directory_fd, &parent_stat)) {
        return -1;
    }
    if (!S_ISDIR(parent_stat.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }

    owner_private = (parent_stat.st_uid == geteuid()) &&
                    (0 == (parent_stat.st_mode & (S_IWGRP | S_IWOTH)));
    sticky_protected = (0 != (parent_stat.st_mode & S_ISVTX)) &&
                       ((0 == parent_stat.st_uid) || (parent_stat.st_uid == geteuid())) &&
                       (entry_stat->st_uid == geteuid());

    /*
     * A root daemon can own the parent of a sticky runtime directory while
     * intentionally handing its listener to a service account.  Sticky-dir
     * rules keep unrelated users from replacing that service-owned entry;
     * permit only the explicitly expected owner, never an arbitrary socket
     * selected from the directory.  The caller rechecks the exact identity
     * after any move or metadata operation.
     */
    root_expected_owner = (0 == geteuid()) && (0 == parent_stat.st_uid) &&
                          (0 != (parent_stat.st_mode & S_ISVTX)) &&
                          ((uid_t)-1 != expected_owner) &&
                          (entry_stat->st_uid == expected_owner);
    if (!owner_private && !sticky_protected && !root_expected_owner) {
        errno = EACCES;
        return -1;
    }

    return 0;
}

/**
 * @brief Check whether a parent is safe for pathname-based stage removal.
 *
 * Pathname metadata changes and stage removal must reject an ACL that could
 * let an untrusted principal replace a checked entry before the operation.
 */
static int local_socket_path_parent_is_cleanup_protected(
    const struct local_socket_path *socket_path,
    const struct stat *entry_stat,
    uid_t expected_owner,
    bool require_inspectable_acl)
{
    if (0 != local_socket_path_parent_is_mode_protected(socket_path, entry_stat, expected_owner)) {
        return -1;
    }

    return local_socket_directory_has_unambiguous_acl(socket_path->directory_fd, require_inspectable_acl);
}

/*
 * A configured absolute socket path can legitimately use a system alias such
 * as /var/run -> /run or, on Darwin, /var -> /private/var.  We cannot simply
 * call realpath(3): it would also silently follow a user-controlled ancestor
 * (and, if applied to the whole endpoint, the final socket entry).  Instead,
 * resolve only parent-directory symlinks while retaining directory FDs for
 * every resolved component.  A symlink is eligible only when both it and its
 * lexical parent are root controlled; the target is then walked again with
 * O_NOFOLLOW.  The final endpoint basename is intentionally not part of this
 * routine.
 */
#define LOCAL_SOCKET_MAX_SYMLINK_EXPANSIONS 40
/*
 * The alias resolver keeps a descriptor for each resolved component so that
 * relative symlink targets can be walked without reopening an ancestor by
 * pathname.  System aliases have shallow targets; bounding this stack avoids
 * exhausting a daemon's descriptor limit on an unusually deep configured
 * path before normal pathname-length checks are reached.
 */
#define LOCAL_SOCKET_MAX_PARENT_COMPONENTS 64

struct local_socket_parent_stack {
    int *fds;
    char **components;
    size_t count;
    size_t capacity;
};

static void local_socket_parent_stack_destroy(struct local_socket_parent_stack *stack)
{
    size_t i;

    if (NULL == stack) {
        return;
    }
    for (i = 0; i <= stack->count; i++) {
        if ((NULL != stack->fds) && (stack->fds[i] >= 0)) {
            (void)close(stack->fds[i]);
        }
    }
    for (i = 0; i < stack->count; i++) {
        free(stack->components[i]);
    }
    free(stack->fds);
    free(stack->components);
    memset(stack, 0, sizeof(*stack));
}

static int local_socket_parent_stack_init(struct local_socket_parent_stack *stack)
{
    if (NULL == stack) {
        errno = EINVAL;
        return -1;
    }
    memset(stack, 0, sizeof(*stack));
    stack->fds = malloc(sizeof(*stack->fds));
    if (NULL == stack->fds) {
        errno = ENOMEM;
        return -1;
    }
    stack->fds[0] = local_socket_open_directory_nointr("/");
    if (stack->fds[0] < 0) {
        int saved_errno = errno;

        free(stack->fds);
        stack->fds = NULL;
        errno      = saved_errno;
        return -1;
    }
    return 0;
}

static int local_socket_parent_stack_reserve(struct local_socket_parent_stack *stack, size_t capacity)
{
    int *fds;
    char **components;
    size_t i;

    if (NULL == stack) {
        errno = EINVAL;
        return -1;
    }
    if (capacity <= stack->capacity) {
        return 0;
    }

    fds        = malloc((capacity + 1) * sizeof(*fds));
    components = calloc(capacity, sizeof(*components));
    if ((NULL == fds) || (NULL == components)) {
        free(fds);
        free(components);
        errno = ENOMEM;
        return -1;
    }
    for (i = 0; i <= stack->count; i++) {
        fds[i] = stack->fds[i];
    }
    for (i = 0; i < stack->count; i++) {
        components[i] = stack->components[i];
    }
    free(stack->fds);
    free(stack->components);
    stack->fds        = fds;
    stack->components = components;
    stack->capacity   = capacity;
    return 0;
}

static int local_socket_parent_stack_push(struct local_socket_parent_stack *stack, const char *component)
{
    char *component_copy;
    int next_fd;
    size_t capacity;

    if ((NULL == stack) || !local_socket_component_is_safe(component) ||
        (NULL == stack->fds) || (stack->fds[stack->count] < 0)) {
        errno = EINVAL;
        return -1;
    }
    if (stack->count >= LOCAL_SOCKET_MAX_PARENT_COMPONENTS) {
        errno = ENAMETOOLONG;
        return -1;
    }

    next_fd = local_socket_openat_parent_directory_nointr(stack->fds[stack->count], component);
    if (next_fd < 0) {
        return -1;
    }
    component_copy = strdup(component);
    if (NULL == component_copy) {
        int saved_errno = errno;

        (void)close(next_fd);
        errno = saved_errno;
        return -1;
    }
    if (stack->count == stack->capacity) {
        capacity = (0 == stack->capacity) ? 8 : stack->capacity * 2;
        if ((capacity <= stack->capacity) ||
            (0 != local_socket_parent_stack_reserve(stack, capacity))) {
            int saved_errno = errno;

            free(component_copy);
            (void)close(next_fd);
            errno = saved_errno;
            return -1;
        }
    }
    stack->components[stack->count] = component_copy;
    stack->count++;
    stack->fds[stack->count] = next_fd;
    return 0;
}

static void local_socket_parent_stack_pop(struct local_socket_parent_stack *stack)
{
    if ((NULL == stack) || (0 == stack->count)) {
        return;
    }
    (void)close(stack->fds[stack->count]);
    stack->fds[stack->count] = -1;
    stack->count--;
    free(stack->components[stack->count]);
    stack->components[stack->count] = NULL;
}

static void local_socket_parent_stack_reset_to_root(struct local_socket_parent_stack *stack)
{
    while ((NULL != stack) && (stack->count > 0)) {
        local_socket_parent_stack_pop(stack);
    }
}

static char *local_socket_parent_stack_dup_absolute(const struct local_socket_parent_stack *stack)
{
    char *path;
    size_t i;
    size_t length = 0;
    size_t offset = 0;

    if ((NULL == stack) || (NULL == stack->fds) || (stack->fds[stack->count] < 0)) {
        errno = EINVAL;
        return NULL;
    }
    for (i = 0; i < stack->count; i++) {
        size_t component_length = strlen(stack->components[i]);

        if ((component_length > PATH_MAX) ||
            (length > (size_t)PATH_MAX - component_length - ((i > 0) ? 1 : 0))) {
            errno = ENAMETOOLONG;
            return NULL;
        }
        length += component_length + ((i > 0) ? 1 : 0);
    }
    /* Include the leading slash and reject a spelling that cannot be NUL-terminated within PATH_MAX. */
    if (length > (size_t)PATH_MAX - 2) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    path = malloc(length + 2);
    if (NULL == path) {
        errno = ENOMEM;
        return NULL;
    }
    path[offset++] = '/';
    for (i = 0; i < stack->count; i++) {
        size_t component_length = strlen(stack->components[i]);

        if (offset > 1) {
            path[offset++] = '/';
        }
        memcpy(path + offset, stack->components[i], component_length);
        offset += component_length;
    }
    path[offset] = '\0';
    return path;
}

static bool local_socket_path_has_dotdot_component(const char *path)
{
    const char *cursor;

    if (NULL == path) {
        return true;
    }
    cursor = path;
    while ('\0' != *cursor) {
        const char *end;

        while ('/' == *cursor) {
            cursor++;
        }
        if ('\0' == *cursor) {
            break;
        }
        end = cursor;
        while (('/' != *end) && ('\0' != *end)) {
            end++;
        }
        if (((size_t)(end - cursor) == 2) && ('.' == cursor[0]) && ('.' == cursor[1])) {
            return true;
        }
        cursor = end;
    }
    return false;
}

static char *local_socket_readlinkat_alloc(int directory_fd, const char *name)
{
    char *target    = NULL;
    size_t capacity = 128;

    if ((directory_fd < 0) || !local_socket_component_is_safe(name)) {
        errno = EINVAL;
        return NULL;
    }

    while (capacity <= PATH_MAX) {
        ssize_t length;

        target = malloc(capacity + 1);
        if (NULL == target) {
            errno = ENOMEM;
            return NULL;
        }
        do {
            length = readlinkat(directory_fd, name, target, capacity);
        } while ((length < 0) && (EINTR == errno));
        if (length < 0) {
            int saved_errno = errno;

            free(target);
            errno = saved_errno;
            return NULL;
        }
        if ((size_t)length < capacity) {
            target[length] = '\0';
            if ('\0' == target[0]) {
                free(target);
                errno = EINVAL;
                return NULL;
            }
            return target;
        }
        free(target);
        target = NULL;
        if (capacity > (size_t)PATH_MAX / 2) {
            break;
        }
        capacity *= 2;
    }

    errno = ENAMETOOLONG;
    return NULL;
}

/**
 * @brief Accept only an unreplaceable, root-owned ancestor symlink.
 *
 * The parent descriptor is already anchored by a no-follow component walk.
 * Root ownership of both the directory and symlink, plus traditional
 * protected/sticky-directory semantics and an unambiguous ACL, means an
 * unprivileged user cannot redirect the next readlinkat() result.
 */
static int local_socket_validate_trusted_ancestor_symlink(
    int parent_fd,
    const struct stat *link_stat)
{
    struct stat parent_stat;

    if ((parent_fd < 0) || (NULL == link_stat) || !S_ISLNK(link_stat->st_mode)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != fstat(parent_fd, &parent_stat)) {
        return -1;
    }
    if (!S_ISDIR(parent_stat.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    if ((0 != parent_stat.st_uid) || (0 != link_stat->st_uid) ||
        ((0 != (parent_stat.st_mode & (S_IWGRP | S_IWOTH))) &&
         (0 == (parent_stat.st_mode & S_ISVTX)))) {
        errno = EACCES;
        return -1;
    }
    return local_socket_directory_has_unambiguous_acl(parent_fd, true);
}

static char *local_socket_prepend_symlink_target(const char *target, const char *suffix)
{
    char *result;
    size_t target_length;
    size_t suffix_length;
    bool separator_needed;

    if ((NULL == target) || ('\0' == target[0]) || (NULL == suffix)) {
        errno = EINVAL;
        return NULL;
    }
    while ('/' == *suffix) {
        suffix++;
    }
    target_length    = strlen(target);
    suffix_length    = strlen(suffix);
    separator_needed = (suffix_length > 0) && ('/' != target[target_length - 1]);
    if ((target_length > PATH_MAX) || (suffix_length > PATH_MAX) ||
        (target_length + suffix_length + (separator_needed ? 1 : 0) >= PATH_MAX)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    result = malloc(target_length + suffix_length + (separator_needed ? 1 : 0) + 1);
    if (NULL == result) {
        errno = ENOMEM;
        return NULL;
    }
    memcpy(result, target, target_length);
    if (separator_needed) {
        result[target_length++] = '/';
    }
    memcpy(result + target_length, suffix, suffix_length + 1);
    return result;
}

/**
 * @brief Resolve an absolute existing parent through trusted system aliases.
 *
 * The caller receives a no-follow descriptor for the resolved parent and an
 * absolute canonical spelling built from the same component walk.  Every
 * symlink that is expanded was root owned in a root-controlled lexical parent
 * at the time it was inspected.  No final socket entry is ever traversed.
 */
static int local_socket_open_absolute_parent_with_trusted_symlinks(
    const char *parent_path,
    int *directory_fd,
    char **canonical_parent)
{
    struct local_socket_parent_stack stack;
    char *remaining = NULL;
    char *canonical = NULL;
    const char *cursor;
    unsigned int expansions = 0;
    int result              = -1;
    int saved_errno;

    if ((NULL == parent_path) || ('/' != parent_path[0]) || (NULL == directory_fd) ||
        (NULL == canonical_parent) || local_socket_path_has_dotdot_component(parent_path)) {
        errno = EINVAL;
        return -1;
    }
    if (strlen(parent_path) >= (size_t)PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    *directory_fd     = -1;
    *canonical_parent = NULL;

    if (0 != local_socket_parent_stack_init(&stack)) {
        return -1;
    }
    remaining = strdup(parent_path);
    if (NULL == remaining) {
        errno = ENOMEM;
        goto done;
    }
    cursor = remaining;

    while ('\0' != *cursor) {
        const char *component_end;
        char *component;
        size_t component_length;

        while ('/' == *cursor) {
            cursor++;
        }
        if ('\0' == *cursor) {
            break;
        }
        component_end = cursor;
        while (('/' != *component_end) && ('\0' != *component_end)) {
            component_end++;
        }
        component_length = (size_t)(component_end - cursor);
        component        = malloc(component_length + 1);
        if (NULL == component) {
            errno = ENOMEM;
            goto done;
        }
        memcpy(component, cursor, component_length);
        component[component_length] = '\0';

        if ((1 == component_length) && ('.' == component[0])) {
            free(component);
            cursor = component_end;
            continue;
        }
        if ((2 == component_length) && ('.' == component[0]) && ('.' == component[1])) {
            /* Only a previously validated symlink target can contribute .. . */
            local_socket_parent_stack_pop(&stack);
            free(component);
            cursor = component_end;
            continue;
        }
        if (!local_socket_component_is_safe(component)) {
            free(component);
            errno = EINVAL;
            goto done;
        }

        if (0 != local_socket_parent_stack_push(&stack, component)) {
            struct stat link_stat;
            int open_errno = errno;

            if ((0 != local_socket_fstatat_nointr(
                          stack.fds[stack.count], component, &link_stat, AT_SYMLINK_NOFOLLOW)) ||
                !S_ISLNK(link_stat.st_mode)) {
                free(component);
                errno = open_errno;
                goto done;
            }
            if (0 != local_socket_validate_trusted_ancestor_symlink(stack.fds[stack.count], &link_stat)) {
                free(component);
                goto done;
            }
            if (++expansions > LOCAL_SOCKET_MAX_SYMLINK_EXPANSIONS) {
                free(component);
                errno = ELOOP;
                goto done;
            }
            {
                char *target = local_socket_readlinkat_alloc(stack.fds[stack.count], component);
                char *next_remaining;
                bool absolute_target;

                free(component);
                if (NULL == target) {
                    goto done;
                }
                absolute_target = ('/' == target[0]);
                next_remaining  = local_socket_prepend_symlink_target(target, component_end);
                free(target);
                if (NULL == next_remaining) {
                    goto done;
                }
                free(remaining);
                remaining = next_remaining;
                cursor    = remaining;
                if (absolute_target) {
                    local_socket_parent_stack_reset_to_root(&stack);
                }
            }
            continue;
        }

        free(component);
        cursor = component_end;
    }

    canonical = local_socket_parent_stack_dup_absolute(&stack);
    if (NULL == canonical) {
        goto done;
    }
    *directory_fd          = stack.fds[stack.count];
    stack.fds[stack.count] = -1;
    *canonical_parent      = canonical;
    canonical              = NULL;
    result                 = 0;

done:
    saved_errno = errno;
    free(canonical);
    free(remaining);
    local_socket_parent_stack_destroy(&stack);
    errno = saved_errno;
    return result;
}

/**
 * @brief Create one missing socket parent below a trusted resolved alias.
 *
 * local_socket_path_open_or_create_parent() has historically created only the
 * final missing directory.  Preserve that limit when its lexical spelling
 * contains a trusted system alias by resolving the missing directory's
 * existing parent first, then creating its final component through the held
 * descriptor.  No intermediate missing component is created.
 */
static int local_socket_create_missing_final_parent_through_trusted_alias(const char *socket_path)
{
    const char *socket_separator;
    char *parent_path      = NULL;
    char *grandparent_path = NULL;
    char *canonical_parent = NULL;
    char *parent_name;
    char *parent_separator;
    int parent_fd = -1;
    int result    = -1;
    int saved_errno;

    if ((NULL == socket_path) || ('/' != socket_path[0])) {
        errno = EINVAL;
        return -1;
    }
    socket_separator = strrchr(socket_path, '/');
    if ((NULL == socket_separator) || !local_socket_component_is_safe(socket_separator + 1)) {
        errno = EINVAL;
        return -1;
    }
    parent_path = local_socket_parent_path_dup(socket_path, socket_separator);
    if (NULL == parent_path) {
        return -1;
    }

    /* Match the nofollow walk's existing tolerance for repeated '/' and '.'. */
    for (;;) {
        char *end = parent_path + strlen(parent_path);

        while ((end > parent_path + 1) && ('/' == end[-1])) {
            *--end = '\0';
        }
        parent_separator = strrchr(parent_path, '/');
        if ((NULL == parent_separator) || (0 != strcmp(parent_separator + 1, "."))) {
            break;
        }
        if (parent_separator == parent_path) {
            parent_path[1] = '\0';
            break;
        }
        *parent_separator = '\0';
    }
    parent_separator = strrchr(parent_path, '/');
    if (NULL == parent_separator) {
        errno = EINVAL;
        goto done;
    }
    parent_name = parent_separator + 1;
    if (!local_socket_component_is_safe(parent_name)) {
        errno = EINVAL;
        goto done;
    }
    if (parent_separator == parent_path) {
        grandparent_path = strdup("/");
    } else {
        size_t length = (size_t)(parent_separator - parent_path);

        grandparent_path = malloc(length + 1);
        if (NULL != grandparent_path) {
            memcpy(grandparent_path, parent_path, length);
            grandparent_path[length] = '\0';
        }
    }
    if (NULL == grandparent_path) {
        errno = ENOMEM;
        goto done;
    }
    if (0 != local_socket_open_absolute_parent_with_trusted_symlinks(
                 grandparent_path, &parent_fd, &canonical_parent)) {
        goto done;
    }

    if (0 != local_socket_mkdirat_created_parent_nointr(parent_fd, parent_name)) {
        if (EEXIST != errno) {
            goto done;
        }
    }

    result = 0;

done:
    saved_errno = errno;
    if (parent_fd >= 0) {
        (void)close(parent_fd);
    }
    free(canonical_parent);
    free(grandparent_path);
    free(parent_path);
    errno = saved_errno;
    return result;
}

/**
 * @brief Remove a just-created stage only if its parent entry is unchanged.
 */
static int local_socket_stage_remove_created(
    const struct local_socket_path *parent,
    const char *name,
    const struct stat *created)
{
    struct stat path_stat;

    if (!local_socket_path_is_valid(parent) || !local_socket_component_is_safe(name) || (NULL == created)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(parent->directory_fd, name, &path_stat, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!local_socket_stat_same_file(&path_stat, created) || !local_socket_stage_is_private(&path_stat)) {
        errno = EAGAIN;
        return -1;
    }
    if (0 != local_socket_path_parent_is_cleanup_protected(parent, &path_stat, geteuid(), 0 == geteuid())) {
        return -1;
    }

    return local_socket_unlinkat_nointr(parent->directory_fd, name, AT_REMOVEDIR);
}

/**
 * @brief Remove an opened stage only if its name and fd still match creation.
 */
static int local_socket_stage_remove_opened(
    const struct local_socket_path *parent,
    const char *name,
    int directory_fd,
    const struct stat *created)
{
    struct stat fd_stat;
    struct stat path_stat;

    if (!local_socket_path_is_valid(parent) || !local_socket_component_is_safe(name) ||
        (directory_fd < 0) || (NULL == created)) {
        errno = EINVAL;
        return -1;
    }
    if ((0 != fstat(directory_fd, &fd_stat)) ||
        (0 != local_socket_fstatat_nointr(parent->directory_fd, name, &path_stat, AT_SYMLINK_NOFOLLOW))) {
        return -1;
    }
    if (!local_socket_stat_same_file(&fd_stat, created) ||
        !local_socket_stat_same_file(&path_stat, created) ||
        !local_socket_stage_is_private(&fd_stat) ||
        !local_socket_stage_is_private(&path_stat)) {
        errno = EAGAIN;
        return -1;
    }
    if (0 != local_socket_path_parent_is_cleanup_protected(parent, &fd_stat, geteuid(), 0 == geteuid())) {
        return -1;
    }

    return local_socket_unlinkat_nointr(parent->directory_fd, name, AT_REMOVEDIR);
}

static int local_socket_stage_restore_entry(
    struct local_socket_stage *stage,
    const char *socket_name,
    struct local_socket_path *destination,
    const struct stat *expected)
{
    struct stat source_stat;
    struct stat destination_stat;
    int saved_errno;

    if (!local_socket_stage_is_valid(stage) || !local_socket_component_is_safe(socket_name) ||
        !local_socket_path_is_valid(destination) || (NULL == expected)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_stage_verify(destination, stage)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, socket_name, &source_stat, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!local_socket_stat_same_file(&source_stat, expected)) {
        errno = EAGAIN;
        return -1;
    }

    /*
     * A link is an atomic no-overwrite restore for linkable socket entries.
     * It also works on platforms that lack a no-replace rename operation.
     */
    if (0 == local_socket_linkat_nointr(
                 stage->directory_fd,
                 socket_name,
                 destination->directory_fd,
                 destination->name,
                 0)) {
        if ((0 != local_socket_fstatat_nointr(destination->directory_fd, destination->name, &destination_stat, AT_SYMLINK_NOFOLLOW)) ||
            !local_socket_stat_same_file(&destination_stat, expected)) {
            errno = EAGAIN;
            return -1;
        }
        if (0 != local_socket_unlinkat_nointr(stage->directory_fd, socket_name, 0)) {
            return -1;
        }
        stage->socket_identity_valid = false;
        return 0;
    }
    saved_errno = errno;
    if (EEXIST == saved_errno) {
        return -1;
    }

    if (!stage->noreplace_rename_supported) {
        errno = ENOTSUP;
        return -1;
    }
    if (0 != local_socket_renameat_noreplace_nointr(
                 stage->directory_fd,
                 socket_name,
                 destination->directory_fd,
                 destination->name)) {
        return -1;
    }
    /*
     * The source link was consumed by a successful rename even if a later
     * verification of the destination cannot be completed.  Do not leave a
     * stale staged-entry record for callers' error cleanup to discard.
     */
    stage->socket_identity_valid = false;
    if ((0 != local_socket_fstatat_nointr(destination->directory_fd, destination->name, &destination_stat, AT_SYMLINK_NOFOLLOW)) ||
        !local_socket_stat_same_file(&destination_stat, expected)) {
        errno = EAGAIN;
        return -1;
    }
    return 0;
}

/**
 * @brief Create only the missing final socket parent through nofollow FDs.
 */
static int local_socket_create_missing_final_parent(const char *socket_path)
{
    const char *separator;
    const char *cursor;
    int directory_fd = -1;
    int result       = -1;
    int saved_errno;

    if ((NULL == socket_path) || ('\0' == socket_path[0])) {
        errno = EINVAL;
        return -1;
    }

    separator = strrchr(socket_path, '/');
    if ((NULL == separator) || (separator == socket_path)) {
        return 0;
    }
    if (!local_socket_component_is_safe(separator + 1)) {
        errno = EINVAL;
        return -1;
    }

    directory_fd = local_socket_open_directory_nointr(('/' == socket_path[0]) ? "/" : ".");
    if (directory_fd < 0) {
        return -1;
    }

    cursor = ('/' == socket_path[0]) ? socket_path + 1 : socket_path;
    while (cursor < separator) {
        const char *component_end;
        const char *remaining;
        size_t component_length;
        char *component;
        int next_fd;
        bool final_parent_component;

        while ((cursor < separator) && ('/' == *cursor)) {
            cursor++;
        }
        if (cursor == separator) {
            break;
        }

        component_end = cursor;
        while ((component_end < separator) && ('/' != *component_end)) {
            component_end++;
        }
        component_length = (size_t)(component_end - cursor);
        if ((0 == component_length) ||
            ((2 == component_length) && ('.' == cursor[0]) && ('.' == cursor[1]))) {
            errno = EINVAL;
            goto done;
        }
        if ((1 == component_length) && ('.' == cursor[0])) {
            cursor = component_end;
            continue;
        }

        component = malloc(component_length + 1);
        if (NULL == component) {
            errno = ENOMEM;
            goto done;
        }
        memcpy(component, cursor, component_length);
        component[component_length] = '\0';

        remaining = component_end;
        while ((remaining < separator) && ('/' == *remaining)) {
            remaining++;
        }
        final_parent_component = (remaining >= separator);

        next_fd = local_socket_openat_parent_directory_nointr(directory_fd, component);
        if ((next_fd < 0) && (ENOENT == errno) && final_parent_component) {
            if ((0 != local_socket_mkdirat_created_parent_nointr(directory_fd, component)) &&
                (EEXIST != errno)) {
                free(component);
                goto done;
            }
            next_fd = local_socket_openat_parent_directory_nointr(directory_fd, component);
        }
        free(component);
        if (next_fd < 0) {
            goto done;
        }

        (void)close(directory_fd);
        directory_fd = next_fd;
        cursor       = component_end;
    }

    result = 0;

done:
    saved_errno = errno;
    if (directory_fd >= 0) {
        (void)close(directory_fd);
    }
    errno = saved_errno;
    return result;
}

int local_socket_path_open(const char *path, struct local_socket_path *socket_path)
{
    const char *name;
    const char *separator;
    int directory_fd;

    if ((NULL == path) || ('\0' == path[0]) || (NULL == socket_path)) {
        errno = EINVAL;
        return -1;
    }
    if (!local_socket_path_is_clean(socket_path)) {
        errno = EBUSY;
        return -1;
    }

    separator = strrchr(path, '/');
    if (NULL == separator) {
        name = path;
    } else {
        name = separator + 1;
    }

    if (!local_socket_component_is_safe(name)) {
        errno = EINVAL;
        return -1;
    }

    socket_path->name = strdup(name);
    if (NULL == socket_path->name) {
        errno = ENOMEM;
        return -1;
    }
    socket_path->parent_path = local_socket_parent_path_dup(path, separator);
    if (NULL == socket_path->parent_path) {
        int saved_errno = errno;

        free(socket_path->name);
        socket_path->name = NULL;
        errno             = saved_errno;
        return -1;
    }

    /*
     * Walk every ancestor with O_NOFOLLOW and retain the final parent
     * descriptor.  If an absolute path contains a symlink, retry only through
     * the narrowly guarded system-alias resolver above.  That resolver
     * validates every expanded link and re-walks its target with O_NOFOLLOW;
     * it never resolves the final socket basename.
     */
    if (NULL == separator) {
        directory_fd = local_socket_open_directory_nointr(".");
    } else {
        directory_fd = local_socket_open_parent_nofollow(path, separator);
        if ((directory_fd < 0) && ('/' == path[0]) &&
            ((ELOOP == errno) || (ENOTDIR == errno))) {
            char *canonical_parent = NULL;

            if (0 == local_socket_open_absolute_parent_with_trusted_symlinks(
                         socket_path->parent_path, &directory_fd, &canonical_parent)) {
                free(socket_path->parent_path);
                socket_path->parent_path = canonical_parent;
            }
        }
    }

    if (directory_fd < 0) {
        free(socket_path->name);
        free(socket_path->parent_path);
        socket_path->name        = NULL;
        socket_path->parent_path = NULL;
        return -1;
    }

    socket_path->directory_fd = directory_fd;
    return 0;
}

char *local_socket_path_dup_absolute(const struct local_socket_path *socket_path)
{
    char *path;
    size_t parent_length;
    size_t name_length;
    bool parent_is_root;

    if (!local_socket_path_is_valid(socket_path) || (NULL == socket_path->parent_path) ||
        ('/' != socket_path->parent_path[0])) {
        errno = EINVAL;
        return NULL;
    }
    parent_length  = strlen(socket_path->parent_path);
    name_length    = strlen(socket_path->name);
    parent_is_root = (1 == parent_length) && ('/' == socket_path->parent_path[0]);
    if ((parent_length > PATH_MAX) || (name_length > PATH_MAX) ||
        (parent_length + name_length + (parent_is_root ? 0 : 1) >= PATH_MAX)) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    path = malloc(parent_length + name_length + (parent_is_root ? 0 : 1) + 1);
    if (NULL == path) {
        errno = ENOMEM;
        return NULL;
    }
    memcpy(path, socket_path->parent_path, parent_length);
    if (!parent_is_root) {
        path[parent_length++] = '/';
    }
    memcpy(path + parent_length, socket_path->name, name_length + 1);
    return path;
}

int local_socket_path_open_or_create_parent(const char *path, struct local_socket_path *socket_path)
{
    int saved_errno;

    if (0 == local_socket_path_open(path, socket_path)) {
        return 0;
    }
    saved_errno = errno;
    if (ENOENT != saved_errno) {
        return -1;
    }

    if (0 != local_socket_create_missing_final_parent(path)) {
        saved_errno = errno;
        if (('/' != path[0]) || ((ELOOP != saved_errno) && (ENOTDIR != saved_errno)) ||
            (0 != local_socket_create_missing_final_parent_through_trusted_alias(path))) {
            return -1;
        }
    }
    return local_socket_path_open(path, socket_path);
}

int local_socket_prepare_current_directory(void)
{
    int cwd_fd;
    int saved_errno;

    /*
     * The relative bind and probe helpers must save the caller's working
     * directory before they temporarily fchdir() into an anchored socket
     * parent. Prefer a search-capable descriptor so a valid but unreadable
     * inherited launch directory remains the process working directory. If
     * that is unavailable after a privilege drop (for example, /root), use a
     * conventional readable directory for the later save-and-restore
     * operation. Endpoint resolution was already anchored before this
     * fallback, so absolute LocalSocket paths retain their configured meaning.
     */
    cwd_fd = local_socket_open_nointr(".", local_socket_parent_open_flags());
    if (cwd_fd >= 0) {
        if (0 == local_socket_fchdir_nointr(cwd_fd)) {
            (void)close(cwd_fd);
            return 0;
        }
        saved_errno = errno;
        (void)close(cwd_fd);
    } else {
        saved_errno = errno;
    }

    if ((EACCES != saved_errno) && (EPERM != saved_errno)) {
        errno = saved_errno;
        return -1;
    }
    return chdir("/");
}

int local_socket_path_open_readable_parent(const struct local_socket_path *socket_path, int *directory_fd)
{
    int fd;

    if (!local_socket_path_is_valid(socket_path) || (NULL == directory_fd)) {
        errno = EINVAL;
        return -1;
    }
    *directory_fd = -1;

#if defined(C_LINUX)
    /*
     * The retained O_PATH descriptor is fchdir-capable on Linux and avoids
     * imposing read permission on an otherwise valid write-and-search-only
     * service runtime directory.
     */
    fd = local_socket_dup_nointr(socket_path->directory_fd);
    if ((fd >= 0) && (0 != local_socket_verify_directory_fd(fd))) {
        int saved_errno = errno;

        (void)close(fd);
        errno = saved_errno;
        fd    = -1;
    }
#else
    fd = local_socket_openat_directory_nointr(socket_path->directory_fd, ".");
#endif
    if (fd < 0) {
        return -1;
    }
    *directory_fd = fd;
    return 0;
}

static int local_socket_relative_address(struct sockaddr_un *address, const char *name)
{
    size_t name_length;

    if ((NULL == address) || !local_socket_component_is_safe(name)) {
        errno = EINVAL;
        return -1;
    }

    name_length = strlen(name);
    if (name_length >= sizeof(address->sun_path)) {
        errno = ENAMETOOLONG;
        return -1;
    }

    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    memcpy(address->sun_path, name, name_length + 1);
    return 0;
}

int local_socket_bind_relative(int sockfd, int directory_fd, const char *name, bool *bound)
{
    struct sockaddr_un address;
    int cwd_fd      = -1;
    int saved_errno = 0;
    int status      = -1;

    if (NULL != bound) {
        *bound = false;
    }
    if ((sockfd < 0) || (directory_fd < 0) || (NULL == bound) ||
        (0 != local_socket_relative_address(&address, name))) {
        return -1;
    }

    cwd_fd = local_socket_open_nointr(".", local_socket_parent_open_flags());
    if (cwd_fd < 0) {
        return -1;
    }
    if (0 != local_socket_fchdir_nointr(directory_fd)) {
        saved_errno = errno;
        goto done;
    }

    if (0 == bind(sockfd, (struct sockaddr *)&address, sizeof(address))) {
        *bound = true;
        status = 0;
    } else {
        saved_errno = errno;
    }

    if (0 != local_socket_fchdir_nointr(cwd_fd)) {
        saved_errno = errno;
        status      = -1;
    }

done:
    if (cwd_fd >= 0) {
        (void)close(cwd_fd);
    }
    if (0 != status) {
        errno = saved_errno;
    }
    return status;
}

int local_socket_probe_relative(int directory_fd, const char *name, int *connection_errno)
{
    struct sockaddr_un address;
    int cwd_fd   = -1;
    int probe_fd = -1;
    int flags;
    int saved_errno = 0;
    int status      = -1;

    if ((directory_fd < 0) || (NULL == connection_errno) ||
        (0 != local_socket_relative_address(&address, name))) {
        return -1;
    }
    *connection_errno = 0;

    probe_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (probe_fd < 0) {
        return -1;
    }
    do {
        flags = fcntl(probe_fd, F_GETFL);
    } while ((flags < 0) && (EINTR == errno));
    if (flags < 0) {
        saved_errno = errno;
        goto done;
    }
    do {
        status = fcntl(probe_fd, F_SETFL, flags | O_NONBLOCK);
    } while ((status < 0) && (EINTR == errno));
    if (status < 0) {
        saved_errno = errno;
        goto done;
    }

    cwd_fd = local_socket_open_nointr(".", local_socket_parent_open_flags());
    if (cwd_fd < 0) {
        saved_errno = errno;
        goto done;
    }
    if (0 != local_socket_fchdir_nointr(directory_fd)) {
        saved_errno = errno;
        goto done;
    }

    if (0 == connect(probe_fd, (struct sockaddr *)&address, sizeof(address))) {
        *connection_errno = 0;
    } else {
        *connection_errno = errno;
    }
    status = 0;

    if (0 != local_socket_fchdir_nointr(cwd_fd)) {
        saved_errno = errno;
        status      = -1;
    }

done:
    if (cwd_fd >= 0) {
        (void)close(cwd_fd);
    }
    if (probe_fd >= 0) {
        (void)close(probe_fd);
    }
    if (0 != status) {
        errno = saved_errno;
    }
    return status;
}

int local_socket_path_parent_allows_privileged_metadata(const struct local_socket_path *socket_path)
{
    struct stat proposed_entry;

    if (!local_socket_path_is_valid(socket_path)) {
        errno = EINVAL;
        return -1;
    }

    /*
     * A socket bound by this process will initially be owned by its effective
     * user. The protected-parent policy needs that ownership only for the
     * sticky-directory case; the post-bind chown helper verifies the actual
     * entry again before changing its metadata.
     */
    memset(&proposed_entry, 0, sizeof(proposed_entry));
    proposed_entry.st_uid = geteuid();

    return local_socket_path_parent_is_cleanup_protected(socket_path, &proposed_entry, geteuid(), true);
}

/**
 * @brief Check one non-final ancestor for opaque absolute-path use.
 *
 * The directory descriptor names an already-resolved ancestor, and
 * next_child is the descriptor-selected child that the opaque path walk would
 * traverse next. A root-owned sticky ancestor is safe only when that child is
 * owned by the configured service user; otherwise another user could replace
 * the child before the opaque library reaches it.
 */
static int local_socket_ancestor_allows_absolute_bind_for_uid(
    int directory_fd,
    const struct stat *next_child,
    uid_t expected_owner,
    bool require_inspectable_acl)
{
    struct stat directory_stat;
    bool owner_private;
    bool sticky_root_child;

    if ((directory_fd < 0) || (NULL == next_child) || ((uid_t)-1 == expected_owner)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != fstat(directory_fd, &directory_stat)) {
        return -1;
    }
    if (!S_ISDIR(directory_stat.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    if (0 != local_socket_directory_has_unambiguous_acl(directory_fd, require_inspectable_acl)) {
        return -1;
    }

    owner_private = ((0 == directory_stat.st_uid) || (directory_stat.st_uid == geteuid()) ||
                     (directory_stat.st_uid == expected_owner)) &&
                    (0 == (directory_stat.st_mode & (S_IWGRP | S_IWOTH)));
    sticky_root_child = (0 == directory_stat.st_uid) &&
                        (0 != (directory_stat.st_mode & S_ISVTX)) &&
                        (expected_owner == next_child->st_uid);
    if (!owner_private && !sticky_root_child) {
        errno = EACCES;
        return -1;
    }

    return 0;
}

/**
 * @brief Check the final anchored parent for an expected-owner absolute bind.
 */
static int local_socket_path_parent_allows_absolute_bind_for_uid(
    const struct local_socket_path *socket_path,
    uid_t expected_owner,
    bool require_inspectable_acl)
{
    struct stat parent_stat;
    bool owner_private;
    bool sticky_root_parent;

    if (!local_socket_path_is_valid(socket_path) || ((uid_t)-1 == expected_owner)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != fstat(socket_path->directory_fd, &parent_stat)) {
        return -1;
    }
    if (!S_ISDIR(parent_stat.st_mode)) {
        errno = ENOTDIR;
        return -1;
    }
    if (0 != local_socket_directory_has_unambiguous_acl(socket_path->directory_fd, require_inspectable_acl)) {
        return -1;
    }

    owner_private = ((0 == parent_stat.st_uid) || (parent_stat.st_uid == geteuid()) ||
                     (parent_stat.st_uid == expected_owner)) &&
                    (0 == (parent_stat.st_mode & (S_IWGRP | S_IWOTH)));
    sticky_root_parent = (0 == parent_stat.st_uid) &&
                         (0 != (parent_stat.st_mode & S_ISVTX));
    if (!owner_private && !sticky_root_parent) {
        errno = EACCES;
        return -1;
    }

    return 0;
}

static int local_socket_path_ancestors_allow_absolute_bind_for_uid_impl(
    const struct local_socket_path *socket_path,
    uid_t expected_owner,
    bool require_inspectable_acl)
{
    const char *cursor;
    int directory_fd = -1;
    int result       = -1;
    int saved_errno;
    struct stat anchored_parent;
    struct stat walked_parent;

    if (!local_socket_path_is_valid(socket_path) || ((uid_t)-1 == expected_owner) ||
        (NULL == socket_path->parent_path) ||
        ('/' != socket_path->parent_path[0])) {
        errno = EINVAL;
        return -1;
    }

    directory_fd = local_socket_open_directory_nointr("/");
    if (directory_fd < 0) {
        return -1;
    }

    cursor = socket_path->parent_path + 1;
    while ('\0' != *cursor) {
        const char *component_end;
        size_t component_length;
        char *component;
        int next_fd;
        struct stat next_stat;

        while ('/' == *cursor) {
            cursor++;
        }
        if ('\0' == *cursor) {
            break;
        }

        component_end = cursor;
        while (('/' != *component_end) && ('\0' != *component_end)) {
            component_end++;
        }
        component_length = (size_t)(component_end - cursor);
        if ((1 == component_length) && ('.' == cursor[0])) {
            cursor = component_end;
            continue;
        }
        if ((0 == component_length) ||
            ((2 == component_length) && ('.' == cursor[0]) && ('.' == cursor[1]))) {
            errno = EINVAL;
            goto done;
        }

        component = malloc(component_length + 1);
        if (NULL == component) {
            errno = ENOMEM;
            goto done;
        }
        memcpy(component, cursor, component_length);
        component[component_length] = '\0';

        next_fd = local_socket_openat_parent_directory_nointr(directory_fd, component);
        free(component);
        if (next_fd < 0) {
            goto done;
        }
        if ((0 != fstat(next_fd, &next_stat)) ||
            (0 != local_socket_ancestor_allows_absolute_bind_for_uid(
                      directory_fd, &next_stat, expected_owner, require_inspectable_acl))) {
            saved_errno = errno;
            (void)close(next_fd);
            errno = saved_errno;
            goto done;
        }

        (void)close(directory_fd);
        directory_fd = next_fd;
        cursor       = component_end;
    }

    if ((0 != fstat(directory_fd, &walked_parent)) ||
        (0 != fstat(socket_path->directory_fd, &anchored_parent))) {
        goto done;
    }
    if (!local_socket_stat_same_file(&walked_parent, &anchored_parent)) {
        errno = EAGAIN;
        goto done;
    }

    result = local_socket_path_parent_allows_absolute_bind_for_uid(
        socket_path, expected_owner, require_inspectable_acl);

done:
    saved_errno = errno;
    if (directory_fd >= 0) {
        (void)close(directory_fd);
    }
    errno = saved_errno;
    return result;
}

int local_socket_path_ancestors_allow_absolute_bind_for_uid(
    const struct local_socket_path *socket_path,
    uid_t expected_owner)
{
    /* A post-drop service listener needs no privileged ACL guarantee. */
    return local_socket_path_ancestors_allow_absolute_bind_for_uid_impl(
        socket_path, expected_owner, 0 == geteuid());
}

int local_socket_path_ancestors_allow_privileged_absolute_bind(const struct local_socket_path *socket_path)
{
    return local_socket_path_ancestors_allow_absolute_bind_for_uid_impl(socket_path, geteuid(), true);
}

int local_socket_path_stat(const struct local_socket_path *socket_path, struct stat *statbuf)
{
    if (!local_socket_path_is_valid(socket_path) || (NULL == statbuf)) {
        errno = EINVAL;
        return -1;
    }

    return local_socket_fstatat_nointr(socket_path->directory_fd, socket_path->name, statbuf, AT_SYMLINK_NOFOLLOW);
}

int local_socket_path_record_socket(struct local_socket_path *socket_path)
{
    struct stat statbuf;

    if (NULL == socket_path) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &statbuf)) {
        return -1;
    }
    if (!S_ISSOCK(statbuf.st_mode)) {
        errno = ENOTSOCK;
        return -1;
    }

    socket_path->identity       = statbuf;
    socket_path->identity_valid = true;
    return 0;
}

int local_socket_path_matches_recorded(const struct local_socket_path *socket_path)
{
    struct stat statbuf;

    if ((NULL == socket_path) || !socket_path->identity_valid) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &statbuf)) {
        if ((ENOENT == errno) || (ENOTDIR == errno)) {
            return 0;
        }
        return -1;
    }

    return S_ISSOCK(statbuf.st_mode) && local_socket_stat_same_file(&statbuf, &socket_path->identity);
}

int local_socket_path_chown(const struct local_socket_path *socket_path, uid_t owner, gid_t group)
{
    struct stat before;
    struct stat after;
    uid_t expected_owner;
    gid_t expected_group;

    if (!local_socket_path_is_valid(socket_path)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &before)) {
        return -1;
    }
    if (!S_ISSOCK(before.st_mode) || (before.st_uid != geteuid())) {
        errno = EACCES;
        return -1;
    }

    expected_owner = ((uid_t)-1 == owner) ? before.st_uid : owner;
    expected_group = ((gid_t)-1 == group) ? before.st_gid : group;
    if ((before.st_uid == expected_owner) && (before.st_gid == expected_group)) {
        return 0;
    }

    if (0 != local_socket_fchownat_nointr(socket_path->directory_fd, socket_path->name, owner, group, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &after)) {
        return -1;
    }

    if (!S_ISSOCK(after.st_mode) ||
        !local_socket_stat_same_file(&after, &before) ||
        (after.st_uid != expected_owner) ||
        (after.st_gid != expected_group)) {
        errno = EAGAIN;
        return -1;
    }

    return 0;
}

int local_socket_path_chown_in_mode_protected_parent(
    const struct local_socket_path *socket_path,
    uid_t owner,
    gid_t group)
{
    struct stat before;
    struct stat after;
    uid_t expected_owner;
    gid_t expected_group;

    if (!local_socket_path_is_valid(socket_path)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &before)) {
        return -1;
    }
    if (!S_ISSOCK(before.st_mode) || (before.st_uid != geteuid())) {
        errno = EACCES;
        return -1;
    }

    if (0 != local_socket_path_parent_is_cleanup_protected(socket_path, &before, geteuid(), true)) {
        return -1;
    }

    expected_owner = ((uid_t)-1 == owner) ? before.st_uid : owner;
    expected_group = ((gid_t)-1 == group) ? before.st_gid : group;
    if ((before.st_uid == expected_owner) && (before.st_gid == expected_group)) {
        return 0;
    }

    if (0 != local_socket_fchownat_nointr(socket_path->directory_fd, socket_path->name, owner, group, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &after)) {
        return -1;
    }

    if (!S_ISSOCK(after.st_mode) ||
        !local_socket_stat_same_file(&after, &before) ||
        (after.st_uid != expected_owner) ||
        (after.st_gid != expected_group)) {
        errno = EAGAIN;
        return -1;
    }

    return 0;
}

int local_socket_path_chmod_in_mode_protected_parent(
    const struct local_socket_path *socket_path,
    mode_t mode)
{
    struct stat before;
    struct stat after;
    mode_t requested_mode;

    if (!local_socket_path_is_valid(socket_path)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &before)) {
        return -1;
    }
    if (!S_ISSOCK(before.st_mode) || (before.st_uid != geteuid())) {
        errno = EACCES;
        return -1;
    }

    if (0 != local_socket_path_parent_is_cleanup_protected(socket_path, &before, geteuid(), 0 == geteuid())) {
        return -1;
    }

    requested_mode = mode & (S_IRWXU | S_IRWXG | S_IRWXO);
    if ((before.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO)) == requested_mode) {
        return 0;
    }

    if (0 != local_socket_fchmodat_nointr(socket_path->directory_fd, socket_path->name, requested_mode)) {
        return -1;
    }
    if (0 != local_socket_path_stat(socket_path, &after)) {
        return -1;
    }

    if (!S_ISSOCK(after.st_mode) ||
        !local_socket_stat_same_file(&after, &before) ||
        ((after.st_mode & (S_IRWXU | S_IRWXG | S_IRWXO)) != requested_mode)) {
        errno = EAGAIN;
        return -1;
    }

    return 0;
}

/**
 * @brief Repair owner permissions removed by an unusually restrictive umask.
 *
 * A regular mkdirat() is preferable to temporarily changing the process-wide
 * umask, because this helper can also run during listener cleanup after other
 * threads exist. If the initial mode prevents us from opening the new
 * directory, repair it only after proving that its parent cannot replace the
 * checked entry. This keeps the pathname fchmodat() operation safe; an
 * unprotected parent instead fails safely and retains the restrictive stage
 * directory for an operator to inspect.
 */
static int local_socket_stage_repair_initial_mode(
    const struct local_socket_path *parent,
    const char *name,
    struct stat *created)
{
    struct stat path_stat;
    mode_t desired_mode;

    if (!local_socket_path_is_valid(parent) || !local_socket_component_is_safe(name) ||
        (NULL == created)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_parent_is_cleanup_protected(parent, created, geteuid(), 0 == geteuid())) {
        return -1;
    }
    desired_mode = local_socket_stage_private_mode(created->st_mode);
    if (0 != local_socket_fchmodat_nointr(parent->directory_fd, name, desired_mode)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(parent->directory_fd, name, &path_stat, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!local_socket_stat_same_file(&path_stat, created) ||
        !local_socket_stage_is_private(&path_stat) ||
        !local_socket_stage_has_private_mode(&path_stat, desired_mode)) {
        errno = EAGAIN;
        return -1;
    }

    *created = path_stat;
    return 0;
}

int local_socket_stage_create(const struct local_socket_path *parent, struct local_socket_stage *stage)
{
    unsigned int attempt;

    if (!local_socket_path_is_valid(parent) || (NULL == stage)) {
        errno = EINVAL;
        return -1;
    }
    if (!local_socket_stage_is_clean(stage)) {
        errno = EBUSY;
        return -1;
    }

    for (attempt = 0; attempt < 1000; attempt++) {
        char name[LOCAL_SOCKET_STAGE_NAME_SIZE];
        struct stat created_stat;
        struct stat fd_stat;
        struct stat path_stat;
        mode_t desired_mode;
        int rc;

        rc = snprintf(name, sizeof(name), ".clamav-socket-%ld-%u-%u", (long)getpid(), cli_rndnum(0xffffff), attempt);
        if ((rc < 0) || ((size_t)rc >= sizeof(name))) {
            errno = ENAMETOOLONG;
            return -1;
        }

        if (0 != local_socket_mkdirat_nointr(parent->directory_fd, name, 0700)) {
            if (EEXIST == errno) {
                continue;
            }
            return -1;
        }
        if (0 != local_socket_fstatat_nointr(parent->directory_fd, name, &created_stat, AT_SYMLINK_NOFOLLOW)) {
            /*
             * Without a successful lstat result we cannot prove that this
             * name still identifies our mkdir result. Leave it in place
             * rather than remove a raced replacement directory.
             */
            return -1;
        }
        if (!local_socket_stage_is_private(&created_stat)) {
            (void)local_socket_stage_remove_created(parent, name, &created_stat);
            errno = EACCES;
            return -1;
        }

        stage->directory_fd = local_socket_openat_directory_nointr(parent->directory_fd, name);
        if ((stage->directory_fd < 0) &&
            (S_IRWXU != (created_stat.st_mode & S_IRWXU)) &&
            (0 == local_socket_stage_repair_initial_mode(parent, name, &created_stat))) {
            stage->directory_fd = local_socket_openat_directory_nointr(parent->directory_fd, name);
        }
        if (stage->directory_fd < 0) {
            int saved_errno = errno;

            (void)local_socket_stage_remove_created(parent, name, &created_stat);
            errno = saved_errno;
            return -1;
        }
        if ((0 != fstat(stage->directory_fd, &fd_stat)) ||
            (0 != local_socket_fstatat_nointr(parent->directory_fd, name, &path_stat, AT_SYMLINK_NOFOLLOW)) ||
            !local_socket_stat_same_file(&fd_stat, &created_stat) ||
            !local_socket_stat_same_file(&path_stat, &created_stat) ||
            !local_socket_stage_is_private(&fd_stat) ||
            !local_socket_stage_is_private(&path_stat) ||
            (0 != local_socket_directory_has_unambiguous_acl(stage->directory_fd, false))) {
            int saved_errno = errno;

            if (0 == saved_errno) {
                saved_errno = EAGAIN;
            }
            (void)local_socket_stage_remove_opened(parent, name, stage->directory_fd, &created_stat);
            (void)close(stage->directory_fd);
            stage->directory_fd = -1;
            errno               = saved_errno;
            return -1;
        }
        desired_mode = local_socket_stage_private_mode(fd_stat.st_mode);
        if (!local_socket_stage_has_private_mode(&fd_stat, desired_mode)) {
            /*
             * Do not call fchmod() when mkdirat() already produced the
             * requested mode. On Linux, an unprivileged fchmod() can clear
             * S_ISGID if the inherited group is not one of our groups.
             */
            if (0 != local_socket_fchmod_nointr(stage->directory_fd, desired_mode)) {
                int saved_errno = errno;

                (void)local_socket_stage_remove_opened(parent, name, stage->directory_fd, &created_stat);
                (void)close(stage->directory_fd);
                stage->directory_fd = -1;
                errno               = saved_errno;
                return -1;
            }
        }
        if ((0 != fstat(stage->directory_fd, &fd_stat)) ||
            (0 != local_socket_fstatat_nointr(parent->directory_fd, name, &path_stat, AT_SYMLINK_NOFOLLOW)) ||
            !local_socket_stat_same_file(&fd_stat, &created_stat) ||
            !local_socket_stat_same_file(&path_stat, &created_stat) ||
            !local_socket_stage_is_private(&fd_stat) ||
            !local_socket_stage_is_private(&path_stat) ||
            !local_socket_stage_has_private_mode(&fd_stat, desired_mode) ||
            !local_socket_stage_has_private_mode(&path_stat, desired_mode) ||
            (0 != local_socket_directory_has_unambiguous_acl(stage->directory_fd, false))) {
            int saved_errno = errno;

            if (0 == saved_errno) {
                saved_errno = EAGAIN;
            }
            (void)local_socket_stage_remove_opened(parent, name, stage->directory_fd, &created_stat);
            (void)close(stage->directory_fd);
            stage->directory_fd = -1;
            errno               = saved_errno;
            return -1;
        }

        stage->name = strdup(name);
        if (NULL == stage->name) {
            int saved_errno = ENOMEM;

            (void)local_socket_stage_remove_opened(parent, name, stage->directory_fd, &created_stat);
            (void)close(stage->directory_fd);
            local_socket_stage_reset(stage);
            errno = saved_errno;
            return -1;
        }

        stage->directory_identity         = fd_stat;
        stage->noreplace_rename_supported = local_socket_stage_supports_noreplace_rename(stage->directory_fd);

        /*
         * The probe deliberately expects EEXIST when the primitive exists;
         * do not leave that expected errno visible after successful stage
         * creation. A stage can still publish through linkat() when the
         * rename fallback is unavailable.
         */
        errno = 0;
        return 0;
    }

    errno = EEXIST;
    return -1;
}

int local_socket_stage_verify(const struct local_socket_path *parent, const struct local_socket_stage *stage)
{
    struct stat fd_stat;
    struct stat path_stat;

    if (0 != local_socket_stage_stat_directory(parent, stage, &fd_stat, &path_stat)) {
        return -1;
    }
    if (!local_socket_stat_same_file(&fd_stat, &stage->directory_identity) ||
        !local_socket_stat_same_file(&path_stat, &stage->directory_identity) ||
        !local_socket_stage_is_private(&fd_stat) ||
        !local_socket_stage_is_private(&path_stat)) {
        errno = EAGAIN;
        return -1;
    }
    if (0 != local_socket_directory_has_unambiguous_acl(stage->directory_fd, false)) {
        return -1;
    }

    return 0;
}

int local_socket_stage_capture_socket(
    struct local_socket_path *parent,
    uid_t expected_owner,
    struct local_socket_stage *stage)
{
    struct stat before;
    struct stat captured;
    int saved_errno;

    if (!local_socket_path_is_valid(parent) || (NULL == stage)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_stat(parent, &before)) {
        return -1;
    }
    if (!S_ISSOCK(before.st_mode) || (((uid_t)-1 != expected_owner) && (before.st_uid != expected_owner))) {
        errno = EACCES;
        return -1;
    }
    /*
     * There is no portable rename-if-this-is-still-before primitive.  Do not
     * move even a matching socket into a stage unless an untrusted writer
     * cannot replace the checked final entry before renameat().
     */
    if (0 != local_socket_path_parent_is_cleanup_protected(parent, &before, expected_owner, 0 == geteuid())) {
        return -1;
    }
    if (0 != local_socket_stage_create(parent, stage)) {
        return -1;
    }

    /*
     * The destination is inside a fresh private directory, so this rename
     * cannot overwrite another process's entry.  A raced source is checked
     * and restored below before it can be discarded.
     */
    if (0 != local_socket_renameat_nointr(parent->directory_fd, parent->name, stage->directory_fd, parent->name)) {
        saved_errno = errno;
        (void)local_socket_stage_destroy(parent, stage);
        local_socket_stage_close(stage);
        errno = saved_errno;
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, parent->name, &captured, AT_SYMLINK_NOFOLLOW)) {
        saved_errno = errno;
        if (0 == local_socket_stage_restore_entry(stage, parent->name, parent, &before)) {
            (void)local_socket_stage_destroy(parent, stage);
            local_socket_stage_close(stage);
        }
        /*
         * If the restoration also fails, retain the opened stage for the
         * caller instead of deleting an entry whose identity we could not
         * establish.  This is conservative on platforms without a no-replace
         * rename fallback when linkat() is unavailable.
         */
        errno = saved_errno;
        return -1;
    }

    stage->socket_identity       = captured;
    stage->socket_identity_valid = true;
    if (S_ISSOCK(captured.st_mode) &&
        (((uid_t)-1 == expected_owner) || (captured.st_uid == expected_owner)) &&
        local_socket_stat_same_file(&before, &captured)) {
        return 0;
    }

    saved_errno = EAGAIN;
    if (0 != local_socket_stage_restore_entry(stage, parent->name, parent, &captured)) {
        return -1;
    }
    (void)local_socket_stage_destroy(parent, stage);
    local_socket_stage_close(stage);
    errno = saved_errno;
    return -1;
}

int local_socket_stage_record_socket(
    const struct local_socket_path *parent,
    struct local_socket_stage *stage,
    const char *socket_name)
{
    struct stat statbuf;

    if (!local_socket_path_is_valid(parent) || (NULL == stage) || !local_socket_component_is_safe(socket_name)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_stage_verify(parent, stage)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, socket_name, &statbuf, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!S_ISSOCK(statbuf.st_mode) || (statbuf.st_uid != geteuid())) {
        errno = ENOTSOCK;
        return -1;
    }

    stage->socket_identity       = statbuf;
    stage->socket_identity_valid = true;
    return 0;
}

int local_socket_stage_chown_socket(
    const struct local_socket_path *parent,
    struct local_socket_stage *stage,
    const char *socket_name,
    uid_t owner,
    gid_t group)
{
    struct stat before;
    struct stat after;
    uid_t expected_owner;
    gid_t expected_group;

    if (!local_socket_path_is_valid(parent) || (NULL == stage) || !stage->socket_identity_valid ||
        !local_socket_component_is_safe(socket_name)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_stage_verify(parent, stage)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, socket_name, &before, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!S_ISSOCK(before.st_mode) ||
        !local_socket_stat_same_file(&before, &stage->socket_identity) ||
        (before.st_uid != geteuid())) {
        errno = EAGAIN;
        return -1;
    }

    expected_owner = ((uid_t)-1 == owner) ? before.st_uid : owner;
    expected_group = ((gid_t)-1 == group) ? before.st_gid : group;
    if ((before.st_uid == expected_owner) && (before.st_gid == expected_group)) {
        stage->socket_identity       = before;
        stage->socket_identity_valid = true;
        return 0;
    }

    if (0 != local_socket_fchownat_nointr(stage->directory_fd, socket_name, owner, group, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, socket_name, &after, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }

    if (!S_ISSOCK(after.st_mode) ||
        !local_socket_stat_same_file(&after, &before) ||
        (after.st_uid != expected_owner) ||
        (after.st_gid != expected_group)) {
        errno = EAGAIN;
        return -1;
    }

    stage->socket_identity       = after;
    stage->socket_identity_valid = true;
    return 0;
}

int local_socket_stage_publish_socket(
    struct local_socket_stage *stage,
    const char *socket_name,
    struct local_socket_path *destination)
{
    struct stat source_stat;
    struct stat destination_stat;
    int link_errno;

    if (!local_socket_stage_is_valid(stage) ||
        !local_socket_component_is_safe(socket_name) || !local_socket_path_is_valid(destination)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_stage_verify(destination, stage)) {
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, socket_name, &source_stat, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!S_ISSOCK(source_stat.st_mode)) {
        errno = ENOTSOCK;
        return -1;
    }
    if (stage->socket_identity_valid &&
        !local_socket_stat_same_file(&source_stat, &stage->socket_identity)) {
        errno = EAGAIN;
        return -1;
    }
    stage->socket_identity       = source_stat;
    stage->socket_identity_valid = true;

    /*
     * Hard-link publication is atomic and never overwrites an entry that
     * appeared at the final basename. Some supported filesystems reject hard
     * links to Unix-domain sockets, so a platform no-replace rename follows
     * when linkat() is unavailable.
     */
    if (0 == local_socket_linkat_nointr(
                 stage->directory_fd,
                 socket_name,
                 destination->directory_fd,
                 destination->name,
                 0)) {
        /*
         * linkat() already published this identity. Preserve that fact for a
         * caller that sees a post-publication verification failure; it can
         * then retain the stage and only perform identity-aware cleanup.
         */
        destination->identity       = source_stat;
        destination->identity_valid = true;
        if ((0 != local_socket_fstatat_nointr(destination->directory_fd, destination->name, &destination_stat, AT_SYMLINK_NOFOLLOW)) ||
            !S_ISSOCK(destination_stat.st_mode) ||
            !local_socket_stat_same_file(&source_stat, &destination_stat)) {
            errno = EAGAIN;
            return -1;
        }
        destination->identity = destination_stat;
        if (0 != local_socket_stage_discard_socket(stage, socket_name)) {
            /*
             * Publication has already succeeded, but the source hard link
             * remains in the private stage. Return a controlled failure with
             * both identities recorded so the caller can close the listener
             * and perform identity-aware cleanup. Reporting success here
             * would orphan the private directory and its socket hard link.
             */
            return -1;
        }
        return 0;
    }
    link_errno = errno;
    if (EEXIST == link_errno) {
        return -1;
    }

    if (!stage->noreplace_rename_supported) {
        errno = ENOTSUP;
        return -1;
    }

    if (0 != local_socket_renameat_noreplace_nointr(
                 stage->directory_fd,
                 socket_name,
                 destination->directory_fd,
                 destination->name)) {
        if (local_socket_publication_unsupported_errno(errno)) {
            errno = ENOTSUP;
        }
        return -1;
    }
    /* See local_socket_stage_restore_entry(): the staged name was consumed. */
    stage->socket_identity_valid = false;
    destination->identity        = source_stat;
    destination->identity_valid  = true;
    if ((0 != local_socket_fstatat_nointr(destination->directory_fd, destination->name, &destination_stat, AT_SYMLINK_NOFOLLOW)) ||
        !S_ISSOCK(destination_stat.st_mode) ||
        !local_socket_stat_same_file(&source_stat, &destination_stat)) {
        errno = EAGAIN;
        return -1;
    }

    destination->identity = destination_stat;
    return 0;
}

int local_socket_stage_restore_socket(
    struct local_socket_stage *stage,
    const char *socket_name,
    struct local_socket_path *destination)
{
    if ((NULL == stage) || !stage->socket_identity_valid ||
        !local_socket_component_is_safe(socket_name)) {
        errno = EINVAL;
        return -1;
    }

    return local_socket_stage_restore_entry(stage, socket_name, destination, &stage->socket_identity);
}

int local_socket_stage_discard_socket(struct local_socket_stage *stage, const char *socket_name)
{
    struct stat statbuf;

    if ((NULL == stage) || (stage->directory_fd < 0) ||
        !local_socket_component_is_safe(socket_name) || !stage->socket_identity_valid) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_fstatat_nointr(stage->directory_fd, socket_name, &statbuf, AT_SYMLINK_NOFOLLOW)) {
        return -1;
    }
    if (!S_ISSOCK(statbuf.st_mode) || !local_socket_stat_same_file(&statbuf, &stage->socket_identity)) {
        errno = EAGAIN;
        return -1;
    }
    if (0 != local_socket_unlinkat_nointr(stage->directory_fd, socket_name, 0)) {
        return -1;
    }

    stage->socket_identity_valid = false;
    return 0;
}

/**
 * @brief Remove a recorded socket, optionally revalidating stale liveness.
 *
 * Callers that have already closed their own listener use the normal cleanup
 * entry point. Stale-startup recovery must set confirm_stale so a listener
 * which came alive after the first probe is restored rather than removed.
 */
static int local_socket_path_remove_recorded_impl(
    struct local_socket_path *socket_path,
    bool confirm_stale)
{
    struct local_socket_stage stage;
    struct stat captured;
    int connection_errno;
    int saved_errno;

    if (!local_socket_path_is_valid(socket_path) || !socket_path->identity_valid) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_path_parent_is_cleanup_protected(socket_path, &socket_path->identity,
                                                           socket_path->identity.st_uid, 0 == geteuid())) {
        return -1;
    }

    local_socket_stage_reset(&stage);

    if (0 != local_socket_stage_capture_socket(socket_path, socket_path->identity.st_uid, &stage)) {
        /*
         * On a rare restore failure capture leaves a private stage intact
         * rather than overwrite a replacement. This convenience wrapper has
         * no stage output parameter, so close only its fd and deliberately
         * leave that stage directory for operator recovery.
         */
        if (stage.directory_fd >= 0) {
            local_socket_stage_close(&stage);
        }
        return -1;
    }
    if ((0 != local_socket_fstatat_nointr(stage.directory_fd, socket_path->name, &captured, AT_SYMLINK_NOFOLLOW)) ||
        !S_ISSOCK(captured.st_mode) ||
        !local_socket_stat_same_file(&captured, &socket_path->identity)) {
        saved_errno = EAGAIN;
        goto restore_captured;
    }

    if (confirm_stale) {
        /*
         * An ECONNREFUSED result observed before capture is not durable: the
         * listener could have become live again while keeping the same
         * pathname and inode. Probe the captured socket from its private
         * directory before removing it. Any result other than ECONNREFUSED
         * is restored unchanged.
         */
        if (0 != local_socket_probe_relative(stage.directory_fd, socket_path->name, &connection_errno)) {
            saved_errno = errno;
            goto restore_captured;
        }
        if (ECONNREFUSED != connection_errno) {
            saved_errno = (0 == connection_errno) ? EADDRINUSE : connection_errno;
            goto restore_captured;
        }
    }

    if (0 != local_socket_stage_discard_socket(&stage, socket_path->name)) {
        saved_errno = errno;
        goto restore_captured;
    }
    if (0 != local_socket_stage_destroy(socket_path, &stage)) {
        saved_errno = errno;
        local_socket_stage_close(&stage);
        errno = saved_errno;
        return -1;
    }
    local_socket_stage_close(&stage);
    socket_path->identity_valid = false;
    return 0;

restore_captured:
    if (0 != local_socket_stage_restore_socket(&stage, socket_path->name, socket_path)) {
        saved_errno = errno;
        local_socket_stage_close(&stage);
        errno = saved_errno;
        return -1;
    }
    if (0 != local_socket_stage_destroy(socket_path, &stage)) {
        saved_errno = errno;
        local_socket_stage_close(&stage);
        errno = saved_errno;
        return -1;
    }
    local_socket_stage_close(&stage);
    errno = saved_errno;
    return -1;
}

int local_socket_path_remove_recorded(struct local_socket_path *socket_path)
{
    return local_socket_path_remove_recorded_impl(socket_path, false);
}

int local_socket_path_remove_stale_recorded(struct local_socket_path *socket_path)
{
    return local_socket_path_remove_recorded_impl(socket_path, true);
}

int local_socket_stage_destroy(const struct local_socket_path *parent, struct local_socket_stage *stage)
{
    if (!local_socket_path_is_valid(parent) || (NULL == stage)) {
        errno = EINVAL;
        return -1;
    }
    if (0 != local_socket_stage_verify(parent, stage)) {
        return -1;
    }
    if (0 != local_socket_path_parent_is_cleanup_protected(parent, &stage->directory_identity,
                                                           geteuid(), 0 == geteuid())) {
        return -1;
    }
    if (0 != local_socket_unlinkat_nointr(parent->directory_fd, stage->name, AT_REMOVEDIR)) {
        return -1;
    }

    return 0;
}

void local_socket_stage_close(struct local_socket_stage *stage)
{
    if (NULL == stage) {
        return;
    }
    if (stage->directory_fd >= 0) {
        (void)close(stage->directory_fd);
    }
    free(stage->name);
    local_socket_stage_reset(stage);
}

void local_socket_path_close(struct local_socket_path *socket_path)
{
    if (NULL == socket_path) {
        return;
    }

    if (socket_path->directory_fd >= 0) {
        (void)close(socket_path->directory_fd);
    }
    free(socket_path->name);
    free(socket_path->parent_path);
    local_socket_path_reset(socket_path);
}
#endif /* !_WIN32 */

const char *get_version(void)
{
    if (!strncmp("devel-", VERSION, 6) && strcmp("exported", REPO_VERSION)) {
        return REPO_VERSION "" VERSION_SUFFIX;
    }
    /* it is a release, or we have nothing better */
    return VERSION "" VERSION_SUFFIX;
}

char *freshdbdir(void)
{
    struct cl_cvd *d1, *d2;
    struct optstruct *opts;
    const struct optstruct *opt;
    const char *dbdir;
    char *retdir;

    /* try to find the most up-to-date db directory */
    dbdir = cl_retdbdir();
    if ((opts = optparse(OPT_CONFDIR_FRESHCLAM, 0, NULL, 0, OPT_FRESHCLAM, 0, NULL))) {
        if ((opt = optget(opts, "DatabaseDirectory"))->enabled) {
            if (strcmp(dbdir, opt->strarg)) {
                char *daily = (char *)malloc(strlen(opt->strarg) + strlen(dbdir) + 30);
                if (daily == NULL) {
                    fprintf(stderr, "Unable to allocate memory for db directory...\n");
                    return NULL;
                }
                sprintf(daily, "%s" PATHSEP "daily.cvd", opt->strarg);
                if (access(daily, R_OK))
                    sprintf(daily, "%s" PATHSEP "daily.cld", opt->strarg);

                if (!access(daily, R_OK) && (d1 = cl_cvdhead(daily))) {
                    sprintf(daily, "%s" PATHSEP "daily.cvd", dbdir);
                    if (access(daily, R_OK))
                        sprintf(daily, "%s" PATHSEP "daily.cld", dbdir);

                    if (!access(daily, R_OK) && (d2 = cl_cvdhead(daily))) {
                        free(daily);
                        if (d1->version > d2->version)
                            dbdir = opt->strarg;
                        cl_cvdfree(d2);
                    } else {
                        free(daily);
                        dbdir = opt->strarg;
                    }
                    cl_cvdfree(d1);
                } else {
                    free(daily);
                }
            }
        }
    }

    retdir = strdup(dbdir);

    if (opts)
        optfree(opts);

    return retdir;
}

void print_version(const char *dbdir)
{
    char *fdbdir = NULL, *path;
    const char *pt;
    struct cl_cvd *daily;
    time_t db_time;
    unsigned int db_version = 0;

    if (dbdir)
        pt = dbdir;
    else
        pt = fdbdir = freshdbdir();

    if (!pt) {
        printf("ClamAV %s\n", get_version());
        return;
    }

    if (!(path = malloc(strlen(pt) + 11))) {
        if (!dbdir)
            free(fdbdir);
        return;
    }

    sprintf(path, "%s" PATHSEP "daily.cvd", pt);
    if (!access(path, R_OK)) {
        daily = cl_cvdhead(path);
        if (daily) {
            db_version = daily->version;
            db_time    = daily->stime;
            cl_cvdfree(daily);
        }
    }

    sprintf(path, "%s" PATHSEP "daily.cld", pt);
    if (!access(path, R_OK)) {
        daily = cl_cvdhead(path);
        if (daily) {
            if (daily->version > db_version) {
                db_version = daily->version;
                db_time    = daily->stime;
            }
            cl_cvdfree(daily);
        }
    }

    if (!dbdir)
        free(fdbdir);

    if (db_version) {
        printf("ClamAV %s/%u/%s", get_version(), db_version, ctime(&db_time));
    } else {
        printf("ClamAV %s\n", get_version());
    }

    free(path);
}

int check_flevel(void)
{
    if (cl_retflevel() < CL_FLEVEL) {
        fprintf(stderr, "ERROR: This tool requires libclamav with functionality level %u or higher (current f-level: %u)\n", CL_FLEVEL, cl_retflevel());
        return 1;
    }
    return 0;
}

const char *filelist(const struct optstruct *opts, int *err)
{
    static char buff[1025];
    static unsigned int cnt = 0;
    const struct optstruct *opt;
    static FILE *fs = NULL;
    size_t len;

    if (!cnt && (opt = optget(opts, "file-list"))->enabled) {
        if (!fs) {
            fs = fopen(opt->strarg, "r");
            if (!fs) {
                fprintf(stderr, "ERROR: --file-list: Can't open file %s\n", opt->strarg);
                if (err)
                    *err = 54;
                return NULL;
            }
        }

        if (fgets(buff, 1024, fs)) {
            buff[1024] = 0;
            len        = strlen(buff);
            if (!len) {
                fclose(fs);
                return NULL;
            }
            len--;
            while (len && ((buff[len] == '\n') || (buff[len] == '\r')))
                buff[len--] = '\0';
            return buff;
        } else {
            fclose(fs);
            return NULL;
        }
    }

    return opts->filename ? opts->filename[cnt++] : NULL;
}

int filecopy(const char *src, const char *dest)
{
#ifdef _WIN32
    return (!CopyFileA(src, dest, 0));
#elif defined(C_DARWIN)
    pid_t pid;

    /* On Mac OS X use ditto and copy resource fork, too. */
    switch (pid = fork()) {
        case -1:
            return -1;
        case 0:
            execl("/usr/bin/ditto", "ditto", src, dest, NULL);
            perror("execl(ditto)");
            break;
        default:
            wait(NULL);
            return 0;
    }

    return -1;

#else /* C_DARWIN */
    return cli_filecopy(src, dest);
#endif
}

#ifndef _WIN32
int close_std_descriptors()
{
    int fds[3], i;

    fds[0] = open("/dev/null", O_RDONLY);
    fds[1] = open("/dev/null", O_WRONLY);
    fds[2] = open("/dev/null", O_WRONLY);
    if (fds[0] == -1 || fds[1] == -1 || fds[2] == -1) {
        fputs("Can't open /dev/null\n", stderr);
        for (i = 0; i <= 2; i++)
            if (fds[i] != -1)
                close(fds[i]);
        return -1;
    }

    for (i = 0; i <= 2; i++) {
        if (dup2(fds[i], i) == -1) {
            fprintf(stderr, "dup2(%d, %d) failed\n", fds[i], i); /* may not be printed */
            for (i = 0; i <= 2; i++)
                if (fds[i] != -1)
                    close(fds[i]);
            return -1;
        }
    }

    for (i = 0; i <= 2; i++)
        if (fds[i] > 2)
            close(fds[i]);

    return 0;
}

int daemonize_all_return(void)
{
    pid_t pid;

    pid = fork();

    if (0 == pid) {
        setsid();
    }
    return pid;
}

int daemonize(void)
{
    int ret = 0;

    ret = close_std_descriptors();
    if (ret) {
        return ret;
    }

    ret       = daemonize_all_return();
    pid_t pid = (pid_t)ret;
    /*parent process.*/
    if (pid > 0) {
        exit(0);
    }

    return pid;
}

static void daemonize_child_initialized_handler(int sig)
{
    (void)(sig);
    exit(0);
}

int daemonize_parent_wait(const char *const user, const char *const log_file)
{
    int daemonizePid = daemonize_all_return();
    if (daemonizePid == -1) {
        return -1;
    } else if (daemonizePid) { // parent
        /* The parent will wait until either the child process
         * exits, or signals the parent that its initialization is
         * complete.  If it exits, it is due to an error condition,
         * so the parent should exit with the same error code as the child.
         * If the child signals the parent that initialization is complete, it
         * the parent will exit from the signal handler (initDoneSignalHandler)
         * with exit code 0.
         */
        struct sigaction sig;
        memset(&sig, 0, sizeof(sig));
        sigemptyset(&(sig.sa_mask));
        sig.sa_handler = daemonize_child_initialized_handler;

        if (0 != sigaction(SIGINT, &sig, NULL)) {
            perror("sigaction");
            return -1;
        }

        if (NULL != user) {
            if (drop_privileges(user, log_file)) {
                return -1;
            }
        }

        int exitStatus;
        wait(&exitStatus);
        if (WIFEXITED(exitStatus)) { // error
            exitStatus = WEXITSTATUS(exitStatus);
            exit(exitStatus);
        }
    }
    return 0;
}

void daemonize_signal_parent(pid_t parentPid)
{
    close_std_descriptors();
    kill(parentPid, SIGINT);
}

int drop_privileges(const char *const user_name, const char *const log_file)
{
    int ret = 1;

    /*This function is called in a bunch of places, and rather than change the error checking
     * in every function, we are just going to return success if there is no work to do.
     */
    if ((0 == geteuid()) && (NULL != user_name)) {
        struct passwd *user = NULL;

        if ((user = getpwnam(user_name)) == NULL) {
            logg(LOGG_WARNING, "Can't get information about user %s.\n", user_name);
            fprintf(stderr, "ERROR: Can't get information about user %s.\n", user_name);
            goto done;
        }

#ifdef HAVE_INITGROUPS
        if (initgroups(user_name, user->pw_gid)) {
            fprintf(stderr, "ERROR: initgroups() failed.\n");
            logg(LOGG_WARNING, "initgroups() failed.\n");
            goto done;
        }
#elif HAVE_SETGROUPS
        if (setgroups(1, &user->pw_gid)) {
            fprintf(stderr, "ERROR: setgroups() failed.\n");
            logg(LOGG_WARNING, "setgroups() failed.\n");
            goto done;
        }
#endif

        /*Change ownership of the log file to the user we are going to switch to.*/
        if (NULL != log_file) {
            int ret = lchown(log_file, user->pw_uid, user->pw_gid);
            if (ret) {
                fprintf(stderr, "ERROR: lchown to user '%s' failed on\n", user->pw_name);
                fprintf(stderr, "log file '%s'.\n", log_file);
                fprintf(stderr, "Error was '%s'\n", strerror(errno));
                logg(LOGG_WARNING, "lchown to user '%s' failed on log file '%s'.  Error was '%s'\n",
                     user->pw_name, log_file, strerror(errno));
                goto done;
            }
        }

        if (setgid(user->pw_gid)) {
            fprintf(stderr, "ERROR: setgid(%d) failed.\n", (int)user->pw_gid);
            logg(LOGG_WARNING, "setgid(%d) failed.\n", (int)user->pw_gid);
            goto done;
        }

        if (setuid(user->pw_uid)) {
            fprintf(stderr, "ERROR: setuid(%d) failed.\n", (int)user->pw_uid);
            logg(LOGG_WARNING, "setuid(%d) failed.\n", (int)user->pw_uid);
            goto done;
        }
    }
    ret = 0;

done:
    return ret;
}
#endif /*_WIN32*/

int match_regex(const char *filename, const char *pattern)
{
    regex_t reg;
    int match, flags = REG_EXTENDED | REG_NOSUB;
    char fname[513];
#ifdef _WIN32
    flags |= REG_ICASE; /* case insensitive on Windows */
#endif
    if (cli_regcomp(&reg, pattern, flags) != 0)
        return 2;

    if (pattern[strlen(pattern) - 1] == *PATHSEP) {
        snprintf(fname, 511, "%s" PATHSEP, filename);
        fname[512] = 0;
    } else {
        strncpy(fname, filename, 513);
        fname[512] = '\0';
    }

    match = (cli_regexec(&reg, fname, 0, NULL, 0) == REG_NOMATCH) ? 0 : 1;
    cli_regfree(&reg);
    return match;
}

int cli_is_abspath(const char *path)
{
#ifdef _WIN32
    int len = strlen(path);
    return (len > 2 && path[0] == '\\' && path[1] == '\\') || (len >= 2 && ((*path >= 'a' && *path <= 'z') || (*path >= 'A' && *path <= 'Z')) && path[1] == ':');
#else
    return *path == '/';
#endif
}

unsigned int countlines(const char *filename)
{
    FILE *fh;
    char buff[1024];
    unsigned int lines = 0;

    if ((fh = fopen(filename, "r")) == NULL)
        return 0;

    while (fgets(buff, sizeof(buff), fh)) {
        // ignore comments
        if (buff[0] == '#') continue;

        // ignore empty lines in CR/LF format
        if (buff[0] == '\r' && buff[1] == '\n') continue;

        // ignore empty lines in LF format
        if (buff[0] == '\n') continue;

        lines++;
    }

    fclose(fh);
    return lines;
}

cl_error_t check_if_cvd_outdated(const char *path, long long days)
{
    cl_error_t status;
    time_t cvd_age;

    if ((status = cl_cvdgetage(path, &cvd_age)) != CL_SUCCESS) {
        logg(LOGG_ERROR, "%s\n", cl_strerror(status));
        return status;
    }

    if (days * 86400 < cvd_age) {
        logg(LOGG_ERROR, "Virus database is older than %lld days!\n", days);
        return CL_ECVD;
    }

    return CL_SUCCESS;
}
