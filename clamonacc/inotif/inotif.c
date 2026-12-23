/*
 *  Copyright (C) 2019-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *
 *  Authors: Mickey Sola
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
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include <pthread.h>
#if defined(__linux__)
#include <sys/prctl.h>
#endif
#include <string.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>

#if defined(HAVE_SYS_FANOTIFY_H)
#include <sys/fanotify.h>
#include <sys/inotify.h>
#endif

// libclamav
#include "clamav.h"
#include "scanners.h"

// common
#include "optparser.h"
#include "output.h"
#include "misc.h"
// clamd
#include "server.h"
#include "clamd_others.h"
#include "scanner.h"

#include "../fanotif/fanotif.h"
#include "hash.h"
#include "inotif.h"
#include "../scan/thread.h"
#include "../scan/onas_queue.h"
#include "../misc/utils.h"

#if defined(HAVE_SYS_FANOTIFY_H)

static int onas_ddd_init_ht(uint32_t ht_size);
static int onas_ddd_init_wdlt(uint64_t nwatches);
static int onas_ddd_grow_wdlt(size_t wd);

static int onas_ddd_watch(const char *pathname, int fan_fd, uint64_t fan_mask, int in_fd, uint64_t in_mask);
static int onas_ddd_watch_hierarchy(const char *pathname, size_t len, int fd, uint64_t mask, uint32_t type);
static int onas_ddd_unwatch(const char *pathname, int fan_fd, uint64_t fan_mask, int in_fd);
static int onas_ddd_unwatch_hierarchy(const char *pathname, size_t len, int fd, uint64_t mask, uint32_t type);
static cl_error_t onas_ddd_exclude_regex(const char *pattern, const char *scope, struct onas_context *ctx);
static void *onas_ddd_setup_failed(void);

static void onas_ddd_handle_in_moved_to(struct onas_context *ctx, const char *path, const char *child_path, const struct inotify_event *event, int wd, uint64_t in_mask, bool queue_scan);
static void onas_ddd_handle_in_create(struct onas_context *ctx, const char *path, const char *child_path, const struct inotify_event *event, int wd, uint64_t in_mask, bool queue_scan);
static void onas_ddd_handle_in_close_write(struct onas_context *ctx, const char *child_path);
static void onas_ddd_handle_in_moved_from(struct onas_context *ctx, const char *path, const char *child_path, const struct inotify_event *event, int wd);
static void onas_ddd_handle_in_delete(struct onas_context *ctx, const char *path, const char *child_path, const struct inotify_event *event, int wd);
static cl_error_t onas_ddd_add_directory(struct onas_context *ctx, const char *pathname, uint64_t in_mask);
static bool onas_ddd_path_matches_marked_node(const char *pathname, bool follow_symlink);
static cl_error_t onas_ddd_remember_include(const char *display, char *key);
static cl_error_t onas_ddd_refresh_included_descendants(struct onas_context *ctx, const char *pathname, uint64_t in_mask, bool include_root);
static void onas_ddd_handle_extra_scanning(struct onas_context *ctx, const char *pathname, int extra_options);
static void onas_ddd_exit(void *arg);

/**
 * @brief Copy an include path without trailing slashes so aliases share one hash key.
 */
static char *onas_ddd_canonical_path(const char *pathname)
{
    char *copy = cli_safer_strdup(pathname);
    size_t len;
    size_t original_len;
    struct stat st;
    if (NULL == copy) return NULL;
    len          = strlen(copy);
    original_len = len;
    while (len > 1 && copy[len - 1] == '/') len--;
    if (len < original_len) {
        copy[len] = '\0';
        /* A trailing slash makes FTS_PHYSICAL follow a symlink to a directory.
         * Retain exactly one so the root key matches descendant parent paths. */
        if (0 == lstat(copy, &st) && S_ISLNK(st.st_mode)) {
            copy[len]     = '/';
            copy[len + 1] = '\0';
        }
    }
    return copy;
}

/**
 * @brief Compare paths without treating trailing slashes as different roots.
 */
static bool onas_ddd_same_path(const char *first, const char *second)
{
    size_t first_len  = strlen(first);
    size_t second_len = strlen(second);
    while (first_len > 1 && first[first_len - 1] == '/') first_len--;
    while (second_len > 1 && second[second_len - 1] == '/') second_len--;
    return first_len == second_len && 0 == strncmp(first, second, first_len);
}

/* TODO: Unglobalize these. */
static struct onas_ht *ddd_ht;
static struct onas_hnode **wdlt;
static size_t wdlt_len;
static int onas_in_fd;

#define ONAS_DDD_INOTIFY_MASK (IN_ONLYDIR | IN_MOVE | IN_DELETE | IN_CREATE | IN_CLOSE_WRITE)
extern pthread_t ddd_pid;

struct onas_ddd_include_path {
    char *key;
    const char *display;
    /* Eligible for later refresh even if briefly absent and not yet watched. */
    bool active;
    bool refresh;
    bool policy_excluded;
    struct onas_ddd_include_path *next;
};

static struct onas_ddd_include_path *ddd_include_paths;
static struct onas_ddd_include_path *ddd_include_tail;
/* These setup-owned values remain valid for the lifetime of the DDD thread. */
static char **ddd_exclude_paths;
static const char *ddd_clamd_tmpdir;

/**
 * @brief Whether a previously indexed include explicitly follows this symlink.
 *
 * A trailing slash in the configured path requests directory resolution even
 * if that path changes from a real directory to a symlink between startup
 * include passes. Ordinary children must still obey FTS_PHYSICAL.
 */
static bool onas_ddd_preserve_symlink_include(const char *pathname)
{
    const struct onas_ddd_include_path *include;

    for (include = ddd_include_paths; include; include = include->next) {
        size_t len = strlen(include->display);
        if (len > 1 && include->display[len - 1] == '/' && onas_ddd_same_path(include->key, pathname)) return true;
    }
    return false;
}

/**
 * @brief Determine whether a temporarily unusable included root may regain its old watches.
 *
 * @param pathname  Path of the included root.
 * @param preserve  Set when a symlink component has no directory target.
 * @return CL_SUCCESS or an error while checking the path.
 */
static cl_error_t onas_ddd_preserve_unavailable_include(const char *pathname, bool *preserve)
{
    const struct onas_ddd_include_path *include;
    char *prefix;
    struct stat st;
    size_t len;
    size_t i;
    bool configured           = false;
    bool follow_final_symlink = false;

    if (NULL == pathname || NULL == preserve) return CL_ENULLARG;
    *preserve = false;
    for (include = ddd_include_paths; include; include = include->next) {
        size_t display_len;
        if (!include->active || include->policy_excluded ||
            !onas_ddd_same_path(include->key, pathname)) continue;
        configured  = true;
        display_len = strlen(include->display);
        if (display_len > 1 && include->display[display_len - 1] == '/') follow_final_symlink = true;
    }
    if (!configured || (stat(pathname, &st) == 0 && S_ISDIR(st.st_mode))) return CL_SUCCESS;

    /* Walk prefixes without following the final component. An intermediate
     * symlink may make lstat(pathname) itself fail, even though the watched
     * inode can return when that external directory is restored. */
    prefix = cli_safer_strdup(pathname);
    if (NULL == prefix) return CL_EMEM;
    len = strlen(prefix);
    while (len > 1 && prefix[len - 1] == '/') prefix[--len] = '\0';
    for (i = 1; i <= len; i++) {
        char separator;
        if (prefix[i] != '/' && prefix[i] != '\0') continue;
        separator = prefix[i];
        prefix[i] = '\0';
        if (lstat(prefix, &st) != 0) break;
        if (S_ISLNK(st.st_mode)) {
            /* A usable ancestor symlink does not justify retaining a root
             * whose final directory was simply removed. A symlink to a file
             * is temporarily unusable just like a dangling symlink. */
            if (stat(prefix, &st) != 0 || !S_ISDIR(st.st_mode)) {
                *preserve = i < len || follow_final_symlink;
                break;
            }
            if (i == len) break;
        }
        prefix[i] = separator;
    }
    free(prefix);
    return CL_SUCCESS;
}

/**
 * @brief Retain the exact hash key chosen when an include path was indexed.
 *
 * @param display  Original configured path, used only in diagnostics.
 * @param key      Canonical key; ownership transfers on success.
 * @return CL_SUCCESS or CL_EMEM.
 */
static cl_error_t onas_ddd_remember_include(const char *display, char *key)
{
    struct onas_ddd_include_path *entry = calloc(1, sizeof(*entry));
    if (NULL == entry) return CL_EMEM;
    entry->key     = key;
    entry->display = display;
    entry->active  = true;
    if (ddd_include_tail)
        ddd_include_tail->next = entry;
    else
        ddd_include_paths = entry;
    ddd_include_tail = entry;
    return CL_SUCCESS;
}

static int onas_ddd_init_ht(uint32_t ht_size)
{

    if (ht_size <= 0)
        ht_size = ONAS_DEFAULT_HT_SIZE;

    return onas_ht_init(&ddd_ht, ht_size);
}

/**
 * @brief Initialize watch descriptor lookup table which we use alongside inotify to keep track of which open watchpoints correspond to which objects
 */
static int onas_ddd_init_wdlt(uint64_t nwatches)
{
    if (nwatches == 0 || nwatches > SIZE_MAX / (2 * sizeof(*wdlt))) return CL_EARG;

    wdlt_len = (size_t)nwatches * 2;
    wdlt     = calloc(wdlt_len, sizeof(*wdlt));
    if (!wdlt) return CL_EMEM;

    return CL_SUCCESS;
}

/**
 * @brief Initialize watch descriptor lookup table which we use alongside inotify to keep track of which open watchpoints correspond to which objects
 */
static int onas_ddd_grow_wdlt(size_t wd)
{
    struct onas_hnode **ptr = NULL;
    size_t new_len          = wdlt_len;

    while (wd >= new_len) {
        if (new_len > SIZE_MAX / (2 * sizeof(*wdlt))) return CL_EMEM;
        new_len *= 2;
    }

    ptr = cli_safer_realloc(wdlt, new_len * sizeof(*wdlt));
    if (NULL == ptr) return CL_EMEM;
    memset(ptr + wdlt_len, 0, (new_len - wdlt_len) * sizeof(*wdlt));
    wdlt     = ptr;
    wdlt_len = new_len;

    return CL_SUCCESS;
}

/**
 * @brief Select a usable pathname for a shared inotify watch descriptor.
 *
 * A configured symlink alias can disappear while another included path still
 * names the watched inode. The common single-path case needs no extra stat.
 */
static const char *onas_ddd_path_for_wd(int wd)
{
    struct onas_hnode *node;
    struct stat st;

    if (wd < 0 || (size_t)wd >= wdlt_len || NULL == wdlt[wd]) return NULL;
    if (NULL == wdlt[wd]->wd_next) return wdlt[wd]->pathname;

    for (node = wdlt[wd]; node; node = node->wd_next) {
        if ((node->watched & ONAS_FANWATCH) && 0 == stat(node->pathname, &st) &&
            st.st_dev == node->fan_dev && st.st_ino == node->fan_ino) return node->pathname;
    }
    return NULL;
}

/**
 * @brief Snapshot all surviving paths for a shared descriptor before a directory event.
 *
 * A handler can add or remove hash nodes, so it must not iterate the live alias
 * list while propagating the same event to every included path.
 */
static cl_error_t onas_ddd_alias_paths_for_wd(int wd, char ***paths, size_t *count)
{
    struct onas_hnode *node;
    struct stat st;
    size_t capacity = 0;
    size_t i        = 0;
    char **result;

    *paths = NULL;
    *count = 0;
    if (wd < 0 || (size_t)wd >= wdlt_len) return CL_SUCCESS;
    for (node = wdlt[wd]; node; node = node->wd_next) {
        if (capacity == SIZE_MAX / sizeof(*result)) return CL_EMEM;
        capacity++;
    }
    if (capacity == 0) return CL_SUCCESS;
    result = calloc(capacity, sizeof(*result));
    if (NULL == result) return CL_EMEM;
    for (node = wdlt[wd]; node; node = node->wd_next) {
        if (!(node->watched & ONAS_FANWATCH) || stat(node->pathname, &st) ||
            st.st_dev != node->fan_dev || st.st_ino != node->fan_ino) continue;
        result[i] = cli_safer_strdup(node->pathname);
        if (NULL == result[i]) {
            while (i > 0) free(result[--i]);
            free(result);
            return CL_EMEM;
        }
        i++;
    }
    *paths = result;
    *count = i;
    return CL_SUCCESS;
}

/* TODO: Support configuration for changing/setting number of inotify watches. */
int onas_ddd_init(uint64_t nwatches, size_t ht_size)
{

    const char *nwatch_file            = "/proc/sys/fs/inotify/max_user_watches";
    int nwfd                           = 0;
    int ret                            = 0;
    char nwatch_str[MAX_WATCH_LEN + 1] = {0};
    char *p                            = NULL;
    int64_t tmp                        = 0;
    nwatches                           = 0;

    nwfd = open(nwatch_file, O_RDONLY);
    if (nwfd < 0) return CL_EOPEN;

    ret = read(nwfd, nwatch_str, MAX_WATCH_LEN);
    close(nwfd);
    if (ret < 0) return CL_EREAD;

    tmp = strtol(nwatch_str, &p, 10);
    if (tmp < 0 || tmp == LONG_MAX) {
        /*Seems like a sane value (also the value on my ubuntu system)*/
        nwatches = 0x10000;
    } else {
        nwatches = tmp;
    }

    ret = onas_ddd_init_wdlt(nwatches);
    if (ret) return ret;

    ret = onas_ddd_init_ht(ht_size);
    if (ret) return ret;

    return CL_SUCCESS;
}

/**
 * @brief convenience function for adding both inotify and fanotify watchpoints for a single path in one go
 */
static int onas_ddd_watch(const char *pathname, int fan_fd, uint64_t fan_mask, int in_fd, uint64_t in_mask)
{
    if (!pathname || fan_fd <= 0 || in_fd <= 0) return CL_ENULLARG;

    int ret    = CL_SUCCESS;
    size_t len = strlen(pathname);

    ret = onas_ddd_watch_hierarchy(pathname, len, in_fd, in_mask, ONAS_IN);
    if (ret) return ret;

    ret = onas_ddd_watch_hierarchy(pathname, len, fan_fd, fan_mask, ONAS_FAN);
    if (ret) return ret;

    return CL_SUCCESS;
}

/**
 * @brief recursively adds a hierarchy from the hash table and all watches of a single type to specified object
 *
 * @param pathname  the directory to start watching
 * @param len       the size of pathname in bytes
 * @param fd        the fanotify or inotify file descriptor
 * @param mask      options for watching the path
 * @param type      specifies whether or not to add inotify or fanotify watchpoints and the type of fd passed
 */
static int onas_ddd_watch_hierarchy(const char *pathname, size_t len, int fd, uint64_t mask, uint32_t type)
{

    if (!pathname || fd <= 0 || !type) return CL_ENULLARG;

    if (type == (ONAS_IN | ONAS_FAN)) return CL_EARG;

    struct onas_hnode *hnode  = NULL;
    struct onas_element *elem = NULL;
    int wd                    = 0;

    if (onas_ht_get(ddd_ht, pathname, len, &elem) != CL_SUCCESS) {
        logg(LOGG_ERROR, "ClamInotif: could not add element to hash table for %s\n", pathname);
        return CL_EARG;
    }

    hnode = elem->data;

    if (type & ONAS_IN) {
        struct stat opened_stat, current_stat;
        char fd_path[64];
        int watched_fd = open(pathname, O_RDONLY | O_DIRECTORY | O_CLOEXEC);

        if (watched_fd < 0) return CL_EARG;
        if (fstat(watched_fd, &opened_stat) < 0) {
            close(watched_fd);
            return CL_EARG;
        }
        /* Resolve the already-open directory instead of resolving a mutable
         * pathname a second time in inotify_add_watch(). */
        snprintf(fd_path, sizeof(fd_path), "/proc/self/fd/%d", watched_fd);
        wd = inotify_add_watch(fd, fd_path, (uint32_t)mask);
        close(watched_fd);

        if (wd < 0) {
            logg(LOGG_ERROR, "ClamInotif: watch descriptor issue when adding watch for %s\n", pathname);
            return CL_EARG;
        }
        if ((size_t)wd >= wdlt_len && CL_SUCCESS != onas_ddd_grow_wdlt((size_t)wd)) {
            inotify_rm_watch(fd, wd);
            return CL_EMEM;
        }
        if (stat(pathname, &current_stat) < 0 ||
            opened_stat.st_dev != current_stat.st_dev || opened_stat.st_ino != current_stat.st_ino) {
            logg(LOGG_ERROR, "ClamInotif: directory changed while installing inotify watch: %s\n", pathname);
            if (NULL == wdlt[wd]) inotify_rm_watch(fd, wd);
            return CL_EARG;
        }

        /* Multiple configured paths can resolve to the same inode and wd. Keep
         * every indexed node linked, retaining the first path for events. */
        if (hnode->watched & ONAS_INWATCH) {
            if (current_stat.st_dev != hnode->in_dev || current_stat.st_ino != hnode->in_ino ||
                ((hnode->watched & ONAS_FANWATCH) &&
                 (current_stat.st_dev != hnode->fan_dev || current_stat.st_ino != hnode->fan_ino))) {
                logg(LOGG_ERROR, "ClamInotif: watched directory changed during watch setup: %s\n", pathname);
                if (wd != hnode->wd && NULL == wdlt[wd]) inotify_rm_watch(fd, wd);
                return CL_EARG;
            }
            if (hnode->wd != wd) {
                struct onas_hnode *alias;
                struct onas_hnode *tail = wdlt[wd];
                int old_wd              = hnode->wd;

                /* The kernel may discard a watch while a directory is moved
                 * out and back before its queued events are read. All paths
                 * that shared the old descriptor referred to the same inode.
                 * Rebind only after verifying that every alias still names
                 * the inode watched by the original inotify descriptor. */
                if (!(hnode->watched & ONAS_FANWATCH)) {
                    logg(LOGG_ERROR, "ClamInotif: cannot rebind an incomplete watch for %s\n", pathname);
                    if (NULL == wdlt[wd]) inotify_rm_watch(fd, wd);
                    return CL_EARG;
                }
                if (old_wd < 0 || (size_t)old_wd >= wdlt_len || NULL == wdlt[old_wd] ||
                    (hnode->wd_prev ? hnode->wd_prev->wd_next != hnode : wdlt[old_wd] != hnode) ||
                    (hnode->wd_next && hnode->wd_next->wd_prev != hnode)) return CL_EARG;
                for (alias = wdlt[old_wd]; alias; alias = alias->wd_next) {
                    struct stat alias_stat;
                    if (alias->in_dev != hnode->in_dev || alias->in_ino != hnode->in_ino ||
                        stat(alias->pathname, &alias_stat) < 0 ||
                        alias_stat.st_dev != hnode->in_dev || alias_stat.st_ino != hnode->in_ino) {
                        logg(LOGG_ERROR, "ClamInotif: shared watch alias changed during rebinding: %s\n", alias->pathname);
                        if (NULL == wdlt[wd]) inotify_rm_watch(fd, wd);
                        return CL_EARG;
                    }
                }
                if (tail && (tail->in_dev != hnode->in_dev || tail->in_ino != hnode->in_ino)) return CL_EARG;
                if (tail) {
                    while (tail->wd_next) tail = tail->wd_next;
                    tail->wd_next         = wdlt[old_wd];
                    wdlt[old_wd]->wd_prev = tail;
                } else {
                    wdlt[wd] = wdlt[old_wd];
                }
                wdlt[old_wd] = NULL;
                for (alias = wdlt[wd]; alias; alias = alias->wd_next) alias->wd = wd;
            }
        } else {
            struct onas_hnode *tail = wdlt[wd];
            if (tail && (tail->in_dev != current_stat.st_dev || tail->in_ino != current_stat.st_ino)) return CL_EARG;
            hnode->wd      = wd;
            hnode->in_dev  = opened_stat.st_dev;
            hnode->in_ino  = opened_stat.st_ino;
            hnode->wd_prev = NULL;
            hnode->wd_next = NULL;
            if (tail) {
                while (tail->wd_next) tail = tail->wd_next;
                tail->wd_next  = hnode;
                hnode->wd_prev = tail;
            } else {
                wdlt[wd] = hnode;
            }
            hnode->watched |= ONAS_INWATCH;
        }
    } else if (type & ONAS_FAN) {
        struct stat marked_stat;
        int marked_fd = open(hnode->pathname, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (marked_fd < 0) {
            logg(LOGG_ERROR, "ClamInotif: could not open %s for fanotify marking\n", hnode->pathname);
            return CL_EARG;
        }
        if (fstat(marked_fd, &marked_stat) < 0 ||
            ((hnode->watched & ONAS_INWATCH) &&
             (marked_stat.st_dev != hnode->in_dev || marked_stat.st_ino != hnode->in_ino)) ||
            fanotify_mark(fd, FAN_MARK_ADD, mask, marked_fd, NULL) < 0) {
            logg(LOGG_ERROR, "ClamInotif: error when marking %s to be watched by fanotify\n", hnode->pathname);
            close(marked_fd);
            return CL_EARG;
        }
        close(marked_fd);
        hnode->fan_dev = marked_stat.st_dev;
        hnode->fan_ino = marked_stat.st_ino;
        hnode->watched |= ONAS_FANWATCH;
    } else {
        logg(LOGG_ERROR, "ClamInotif: when adding watch for %s, neither fanotify or inotify were specified\n", pathname);
        return CL_EARG;
    }

    /* recursively watch all children */
    struct onas_lnode *curr = hnode->childhead;

    while (curr->next != hnode->childtail) {
        curr = curr->next;

        size_t size      = len + strlen(curr->dirname) + 2;
        char *child_path = (char *)malloc(size);
        if (child_path == NULL) {
            logg(LOGG_ERROR, "ClamInotif: out of memory when adding child for %s\n", hnode->pathname);
            return CL_EMEM;
        }

        if (hnode->pathname[len - 1] == '/')
            snprintf(child_path, --size, "%s%s", hnode->pathname, curr->dirname);
        else
            snprintf(child_path, size, "%s/%s", hnode->pathname, curr->dirname);

        if (onas_ddd_watch_hierarchy(child_path, strlen(child_path), fd, mask, type)) {
            logg(LOGG_ERROR, "ClamInotif: issue when adding watch for %s\n", child_path);
            free(child_path);
            return CL_EARG;
        }
        free(child_path);
    }

    return CL_SUCCESS;
}

/**
 * @brief convenience function for removing both inotify and fanotify watchpoints for a single path in one go
 */
static int onas_ddd_unwatch(const char *pathname, int fan_fd, uint64_t fan_mask, int in_fd)
{
    if (!pathname || fan_fd <= 0 || in_fd <= 0) return CL_ENULLARG;

    int ret    = CL_SUCCESS;
    size_t len = strlen(pathname);

    /* Keep the inotify alias list intact while deciding whether a fanotify
     * mark is still needed by another included path. */
    ret = onas_ddd_unwatch_hierarchy(pathname, len, fan_fd, fan_mask, ONAS_FAN);
    if (ret) return ret;

    ret = onas_ddd_unwatch_hierarchy(pathname, len, in_fd, 0, ONAS_IN);
    if (ret) return ret;

    return CL_SUCCESS;
}

/** @brief Clear live watches before hash traversal prunes a missing child. */
static cl_error_t onas_ddd_unwatch_pruned_hierarchy(const char *pathname, void *context)
{
    struct onas_context *ctx = context;

    if (NULL == ctx) return CL_ENULLARG;
    return onas_ddd_unwatch(pathname, ctx->fan_fd, ctx->fan_mask, onas_in_fd);
}

/**
 * @brief recursively removes a hierarchy from the hash table and drops all watches of a single type from linked objects
 *
 * @param pathname  the directory to stop watching
 * @param len       the size of pathname in bytes
 * @param fd        the fanotify or inotify file descriptor
 * @param mask      fanotify event mask to remove, unused for inotify
 * @param type      specifies whether or not to remove inotify or fanotify watchpoints and the type of fd passed
 */
static int onas_ddd_unwatch_hierarchy(const char *pathname, size_t len, int fd, uint64_t mask, uint32_t type)
{

    if (!pathname || fd <= 0 || !type) return CL_ENULLARG;

    if (type == (ONAS_IN | ONAS_FAN)) return CL_EARG;

    struct onas_hnode *hnode  = NULL;
    struct onas_element *elem = NULL;
    int wd                    = 0;

    if (onas_ht_get(ddd_ht, pathname, len, &elem)) return CL_EARG;

    hnode = elem->data;

    if (type & ONAS_IN) {
        if (hnode->watched & ONAS_INWATCH) {
            wd = hnode->wd;
            if (wd < 0 || (size_t)wd >= wdlt_len ||
                (hnode->wd_prev ? hnode->wd_prev->wd_next != hnode : wdlt[wd] != hnode) ||
                (hnode->wd_next && hnode->wd_next->wd_prev != hnode)) {
                logg(LOGG_ERROR, "ClamInotif: inconsistent watch descriptor for %s\n", hnode->pathname);
                return CL_EARG;
            }

            /* Do not remove a shared kernel watch while another path still uses it. */
            if (!hnode->wd_prev && !hnode->wd_next &&
                inotify_rm_watch(fd, wd) < 0 && errno != EINVAL && errno != ENOENT) return CL_EARG;

            /* Queued events for this descriptor must not access the freed pathname. */
            if (hnode->wd_prev)
                hnode->wd_prev->wd_next = hnode->wd_next;
            else
                wdlt[wd] = hnode->wd_next;
            if (hnode->wd_next) hnode->wd_next->wd_prev = hnode->wd_prev;
            hnode->wd      = 0;
            hnode->wd_prev = NULL;
            hnode->wd_next = NULL;
            hnode->watched &= ~ONAS_INWATCH;
        }
    } else if (type & ONAS_FAN) {
        if (hnode->watched & ONAS_FANWATCH) {
            struct stat current_stat;
            struct onas_hnode *alias;
            bool shared = false;
            int marked_fd;

            if (hnode->watched & ONAS_INWATCH && hnode->wd >= 0 && (size_t)hnode->wd < wdlt_len) {
                for (alias = wdlt[hnode->wd]; alias; alias = alias->wd_next) {
                    if (alias != hnode && (alias->watched & ONAS_FANWATCH) &&
                        alias->fan_dev == hnode->fan_dev && alias->fan_ino == hnode->fan_ino) {
                        shared = true;
                        break;
                    }
                }
            }
            if (!shared) {
                marked_fd = open(hnode->pathname, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (marked_fd >= 0) {
                    if (fstat(marked_fd, &current_stat) < 0) {
                        close(marked_fd);
                        return CL_EARG;
                    }
                    /* The old path may now resolve to another watched directory.
                     * Never remove a mark from that replacement inode. */
                    if (current_stat.st_dev == hnode->fan_dev && current_stat.st_ino == hnode->fan_ino &&
                        onas_ddd_path_matches_marked_node(hnode->pathname, true) &&
                        fanotify_mark(fd, FAN_MARK_REMOVE, mask, marked_fd, NULL) < 0 && errno != EINVAL) {
                        close(marked_fd);
                        return CL_EARG;
                    }
                    close(marked_fd);
                } else {
                    /* A replaced old pathname must not stop all monitoring. */
                    logg(LOGG_DEBUG, "ClamInotif: could not resolve old path '%s' while removing a fanotify mark\n", hnode->pathname);
                }
            }
            hnode->watched &= ~ONAS_FANWATCH;
        }
    } else {
        return CL_EARG;
    }

    /* free all children recursively */
    struct onas_lnode *curr = hnode->childhead;

    while (curr->next != hnode->childtail) {
        curr = curr->next;

        size_t size      = len + strlen(curr->dirname) + 2;
        char *child_path = (char *)malloc(size);
        if (child_path == NULL)
            return CL_EMEM;
        if (hnode->pathname[len - 1] == '/')
            snprintf(child_path, --size, "%s%s", hnode->pathname, curr->dirname);
        else
            snprintf(child_path, size, "%s/%s", hnode->pathname, curr->dirname);

        size_t child_len = strlen(child_path);
        if (CL_SUCCESS == onas_ht_get(ddd_ht, child_path, child_len, NULL)) {
            int status = onas_ddd_unwatch_hierarchy(child_path, child_len, fd, mask, type);
            free(child_path);
            if (CL_SUCCESS != status) return status;
            continue;
        }
        free(child_path);
    }

    return CL_SUCCESS;
}

/**
 * @brief Check whether a hash key is the root of, or lies below, a hierarchy.
 */
static bool onas_ddd_path_in_hierarchy(const char *path, const char *root)
{
    size_t len;

    if (NULL == root) return true;
    len = strlen(root);
    while (len > 1 && root[len - 1] == '/') len--;
    return 0 == strncmp(path, root, len) && (path[len] == '/' || path[len] == '\0');
}

/** @brief Return the other indexed spelling of a directory key. */
static char *onas_ddd_alternate_key(const char *key)
{
    size_t len;
    char *alternate;

    if (NULL == key) return NULL;
    len = strlen(key);
    if (len <= 1) return cli_safer_strdup(key);
    if (key[len - 1] == '/') return CLI_STRNDUP(key, len - 1);
    if (len >= SIZE_MAX - 1) return NULL;
    alternate = malloc(len + 2);
    if (alternate) snprintf(alternate, len + 2, "%s/", key);
    return alternate;
}

/**
 * @brief Record which configured roots a policy exclusion actually removed.
 *
 * Startup revalidation must not restore these roots, but should not suppress
 * a root merely because a regex matches an ancestor that was never indexed.
 */
static void onas_ddd_mark_includes_excluded(const char *path)
{
    struct onas_ddd_include_path *include;

    for (include = ddd_include_paths; include; include = include->next) {
        if (onas_ddd_path_in_hierarchy(include->key, path)) include->policy_excluded = true;
    }
}

/**
 * @brief Remove an excluded hierarchy without leaving live watch-table entries.
 *
 * A refreshed include may coexist with an independently included descendant
 * whose target is temporarily unavailable. Such a descendant retains its
 * watches and may no longer be linked to the refreshed parent's hash node.
 * Remove any included descendants explicitly before deleting the matching
 * path, then clear watches for the path itself. During startup, ctx is NULL
 * and no watches have been installed yet.
 */
static cl_error_t onas_ddd_remove_excluded_hierarchy(struct onas_context *ctx, const char *path)
{
    struct onas_ddd_include_path *include;

    if (ctx) {
        for (include = ddd_include_paths; include; include = include->next) {
            char *alternate;
            const char *keys[2];
            size_t i;

            if (!include->active || !onas_ddd_path_in_hierarchy(include->key, path)) continue;
            alternate = onas_ddd_alternate_key(include->key);
            if (NULL == alternate) return CL_EMEM;
            keys[0] = include->key;
            keys[1] = alternate;
            for (i = 0; i < 2; i++) {
                if (CL_SUCCESS == onas_ht_get(ddd_ht, keys[i], strlen(keys[i]), NULL) &&
                    (CL_SUCCESS != onas_ddd_unwatch(keys[i], ctx->fan_fd, ctx->fan_mask, onas_in_fd) ||
                     CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, keys[i], strlen(keys[i]), 0))) {
                    free(alternate);
                    return CL_EARG;
                }
            }
            free(alternate);
        }
    }
    if (CL_SUCCESS == onas_ht_get(ddd_ht, path, strlen(path), NULL) &&
        ((ctx && CL_SUCCESS != onas_ddd_unwatch(path, ctx->fan_fd, ctx->fan_mask, onas_in_fd)) ||
         CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, path, strlen(path), 0))) return CL_EARG;
    onas_ddd_mark_includes_excluded(path);
    return CL_SUCCESS;
}

/**
 * @brief Preserve still-watched include roots whose external targets are temporarily unavailable.
 *
 * A configured symlink descendant can be linked beneath an ancestor's hash
 * node. If its target is unavailable when that ancestor is moved or deleted,
 * the refresh pass cannot rebuild it. Detach it before recursively removing
 * the ancestor so its existing inotify and fanotify watches survive a later
 * restoration of the same target inode. During a refresh, use the selection
 * snapshot: a target may return between selection and teardown, but a skipped
 * include still will not be rebuilt by this pass.
 */
static cl_error_t onas_ddd_detach_unresolved_includes(const char *ancestor, bool use_refresh_snapshot)
{
    struct onas_ddd_include_path *include;

    for (include = ddd_include_paths; include; include = include->next) {
        struct stat st;
        char *alternate;
        const char *keys[2];
        size_t i;

        if (!include->active || include->policy_excluded ||
            !onas_ddd_path_in_hierarchy(include->key, ancestor) ||
            onas_ddd_same_path(include->key, ancestor)) continue;
        if (use_refresh_snapshot) {
            if (include->refresh) continue;
        } else if (stat(include->display, &st) == 0 && S_ISDIR(st.st_mode)) {
            continue;
        }
        alternate = onas_ddd_alternate_key(include->key);
        if (NULL == alternate) return CL_EMEM;
        keys[0] = include->key;
        keys[1] = alternate;
        for (i = 0; i < 2; i++) {
            if (CL_SUCCESS == onas_ht_get(ddd_ht, keys[i], strlen(keys[i]), NULL) &&
                CL_SUCCESS != onas_ht_detach_hierarchy(ddd_ht, keys[i], strlen(keys[i]))) {
                free(alternate);
                return CL_EARG;
            }
        }
        free(alternate);
    }
    return CL_SUCCESS;
}

/**
 * @brief Check whether either indexed spelling of an include still has live watches.
 *
 * @param key      Current include key.
 * @param watched  Set when an indexed root has both fanotify and inotify watches.
 * @return CL_SUCCESS, CL_ENULLARG, or CL_EMEM.
 */
static cl_error_t onas_ddd_include_has_live_watch(const char *key, bool *watched)
{
    struct onas_element *elem = NULL;
    char *alternate;

    if (NULL == key || NULL == watched) return CL_ENULLARG;
    *watched = false;
    if (CL_SUCCESS == onas_ht_get(ddd_ht, key, strlen(key), &elem) &&
        (elem->data->watched & (ONAS_FANWATCH | ONAS_INWATCH)) == (ONAS_FANWATCH | ONAS_INWATCH)) {
        *watched = true;
        return CL_SUCCESS;
    }
    alternate = onas_ddd_alternate_key(key);
    if (NULL == alternate) return CL_EMEM;
    if (CL_SUCCESS == onas_ht_get(ddd_ht, alternate, strlen(alternate), &elem) &&
        (elem->data->watched & (ONAS_FANWATCH | ONAS_INWATCH)) == (ONAS_FANWATCH | ONAS_INWATCH)) *watched = true;
    free(alternate);
    return CL_SUCCESS;
}

/**
 * @brief Removes every directory whose path matches an OnAccessExcludePath pattern from the DDD
 * hash table, together with everything under it.
 *
 * The matching paths are collected first and removed afterwards: removing a hierarchy frees table
 * elements, which can include the element the search would read next. A collected path that is no
 * longer in the table was under an earlier match and was removed with it.
 *
 * @param pattern   the OnAccessExcludePath value, a POSIX extended regular expression
 * @param scope     optional newly indexed hierarchy to filter, or NULL at startup
 * @return CL_SUCCESS, or an error if the pattern is invalid or a matching directory could not be removed
 */
static cl_error_t onas_ddd_exclude_regex(const char *pattern, const char *scope, struct onas_context *ctx)
{
    cl_error_t status       = CL_SUCCESS;
    char **matches          = NULL;
    char **tmp              = NULL;
    size_t nmatches         = 0;
    size_t capacity         = 0;
    size_t len              = 0;
    size_t i                = 0;
    struct onas_bucket *ob  = NULL;
    struct onas_element *oe = NULL;

    /* match_regex() returns 2 when the pattern does not compile. Reject it rather than silently
     * starting with different on-access coverage than the configuration requested. */
    if (NULL == pattern || '\0' == pattern[0] || 2 == match_regex("/", pattern)) {
        logg(LOGG_ERROR, "ClamInotif: OnAccessExcludePath '%s' is not a valid regular expression\n", pattern ? pattern : "(null)");
        return CL_EARG;
    }

    for (ob = ddd_ht->head; ob != NULL; ob = ob->next) {
        for (oe = ob->head; oe != NULL; oe = oe->next) {
            if (!onas_ddd_path_in_hierarchy(oe->key, scope) || 1 != match_regex(oe->key, pattern)) {
                continue;
            }

            if (nmatches == capacity) {
                size_t new_capacity;

                if (capacity > (SIZE_MAX / sizeof(*matches)) / 2) {
                    status = CL_EMEM;
                    goto done;
                }
                new_capacity = capacity ? capacity * 2 : 16;
                tmp          = cli_safer_realloc(matches, new_capacity * sizeof(*matches));
                if (NULL == tmp) {
                    status = CL_EMEM;
                    goto done;
                }
                matches  = tmp;
                capacity = new_capacity;
            }

            matches[nmatches] = cli_safer_strdup(oe->key);
            if (NULL == matches[nmatches]) {
                status = CL_EMEM;
                goto done;
            }
            nmatches++;
        }
    }

    for (i = 0; i < nmatches; i++) {
        len = strlen(matches[i]);

        if (CL_SUCCESS != onas_ht_get(ddd_ht, matches[i], len, NULL)) {
            /* Already removed with a matching directory above it. */
            continue;
        }

        if (CL_SUCCESS != onas_ddd_remove_excluded_hierarchy(ctx, matches[i])) {
            logg(LOGG_ERROR, "ClamInotif: can't exclude '%s'\n", matches[i]);
            status = CL_ERROR;
            goto done;
        }

        logg(LOGG_INFO, "ClamInotif: excluding '%s' (and all sub-directories)\n", matches[i]);
    }

done:
    for (i = 0; i < nmatches; i++) {
        free(matches[i]);
    }
    free(matches);

    return status;
}

/**
 * @brief Preserve regex matches against the original spelling of include roots.
 *
 * The hash table uses canonical paths, but a configured root may have ended in '/'.
 * Check that spelling too before concluding an exclusion pattern did not match.
 * If the root was indexed under both spellings during overlapping include
 * traversals, remove both so the ancestor watch cannot restore the exclusion.
 */
static cl_error_t onas_ddd_exclude_root_alias(const char *pattern, const char *configured_path, const char *indexed_key,
                                              struct onas_context *ctx)
{
    size_t len = strlen(configured_path);
    char *alternate;
    const char *keys[2];
    cl_error_t status = CL_SUCCESS;
    bool removed      = false;
    size_t i;

    if (len <= 1 || configured_path[len - 1] != '/' || 1 != match_regex(configured_path, pattern)) return CL_SUCCESS;
    alternate = onas_ddd_alternate_key(indexed_key);
    if (NULL == alternate) return CL_EMEM;
    keys[0] = indexed_key;
    keys[1] = alternate;
    onas_ddd_mark_includes_excluded(indexed_key);
    for (i = 0; i < 2; i++) {
        if (CL_SUCCESS != onas_ht_get(ddd_ht, keys[i], strlen(keys[i]), NULL)) continue;
        status = onas_ddd_remove_excluded_hierarchy(ctx, keys[i]);
        if (CL_SUCCESS != status) break;
        removed = true;
    }
    if (removed && CL_SUCCESS == status)
        logg(LOGG_INFO, "ClamInotif: excluding '%s' (and all sub-directories)\n", configured_path);
    free(alternate);
    return status;
}

/**
 * @brief Apply an exact-path exclusion to an unwatched subtree.
 *
 * An include root can retain its original hash key when a real directory
 * becomes a symlink (or the reverse). Check both spellings so recanonicalizing
 * the exclusion cannot silently miss the indexed root.
 */
static cl_error_t onas_ddd_exclude_exact_path(const char *path, const char *root, bool *removed,
                                              struct onas_context *ctx)
{
    char *canonical;
    char *alternate = NULL;
    const char *keys[2];
    size_t len;
    size_t i;
    cl_error_t status = CL_SUCCESS;

    if (removed) *removed = false;
    if (NULL == path) return CL_SUCCESS;
    canonical = onas_ddd_canonical_path(path);
    if (NULL == canonical) return CL_EMEM;
    len = strlen(canonical);
    if (!onas_ddd_path_in_hierarchy(canonical, root)) goto done;
    if (len > 1 && canonical[len - 1] == '/') {
        alternate = CLI_STRNDUP(canonical, len - 1);
    } else {
        alternate = malloc(len + 2);
        if (alternate) snprintf(alternate, len + 2, "%s/", canonical);
    }
    if (!alternate) {
        status = CL_EMEM;
        goto done;
    }
    keys[0] = canonical;
    keys[1] = alternate;
    for (i = 0; i < 2; i++) {
        size_t key_len = strlen(keys[i]);
        if (CL_SUCCESS != onas_ht_get(ddd_ht, keys[i], key_len, NULL)) continue;
        status = onas_ddd_remove_excluded_hierarchy(ctx, keys[i]);
        if (CL_SUCCESS != status) goto done;
        if (removed) *removed = true;
    }
done:
    free(alternate);
    free(canonical);
    return status;
}

/**
 * @brief Reapply setup exclusions before installing watches on a rebuilt root.
 *
 * Most old nodes have already been unwatched and removed. During a runtime
 * refresh, an independently included descendant may retain its watches;
 * exclusion removal must clear those watches before freeing its hash nodes.
 */
static cl_error_t onas_ddd_exclude_new_hierarchy(struct onas_context *ctx, const char *root, const char *display,
                                                 bool watches_installed)
{
    const struct optstruct *pt;
    size_t i;

    if ((pt = optget(ctx->clamdopts, "OnAccessExcludePath"))->enabled) {
        while (pt) {
            if (CL_SUCCESS != onas_ddd_exclude_regex(pt->strarg, root, watches_installed ? ctx : NULL) ||
                CL_SUCCESS != onas_ddd_exclude_root_alias(pt->strarg, display, root, watches_installed ? ctx : NULL)) return CL_EARG;
            pt = pt->nextarg;
        }
    }
    for (i = 0; ddd_exclude_paths && ddd_exclude_paths[i]; i++) {
        if (CL_SUCCESS != onas_ddd_exclude_exact_path(ddd_exclude_paths[i], root, NULL, watches_installed ? ctx : NULL)) return CL_EARG;
    }
    return onas_ddd_exclude_exact_path(ddd_clamd_tmpdir, root, NULL, watches_installed ? ctx : NULL);
}

/**
 * @brief Re-index configured roots pruned during overlapping startup passes.
 *
 * No watches have been installed yet. Retry only roots that currently resolve
 * to directories, then apply the same policy filters used for newly arriving
 * hierarchies before the watch-installation pass.
 */
static cl_error_t onas_ddd_revalidate_includes(struct onas_context *ctx)
{
    struct onas_ddd_include_path *include;

    for (include = ddd_include_paths; include; include = include->next) {
        char *current_key;
        struct stat st;
        if (include->policy_excluded ||
            CL_SUCCESS == onas_ht_get(ddd_ht, include->key, strlen(include->key), NULL)) continue;
        current_key = onas_ddd_canonical_path(include->display);
        if (!current_key) return CL_EMEM;
        if (stat(current_key, &st) != 0 || !S_ISDIR(st.st_mode)) {
            free(current_key);
            continue;
        }
        /* This root has no cached node; avoid pruning another explicit
         * root that changes while this final traversal runs. */
        if (CL_SUCCESS != onas_ht_add_hierarchy_skip_existing(ddd_ht, current_key)) {
            free(current_key);
            return CL_EARG;
        }
        free(include->key);
        include->key = current_key;
        if (CL_SUCCESS != onas_ddd_exclude_new_hierarchy(ctx, include->key, include->display, false)) return CL_EARG;
    }
    return CL_SUCCESS;
}

/**
 * @brief Arrivals and removals need processing through every watched alias.
 *
 * A non-directory arrival may be a symlink that restores a configured include
 * beneath an alias. Extra scans are queued only for the first alias.
 */
static bool onas_ddd_fan_out_event(uint32_t mask)
{
    return (mask & (IN_CREATE | IN_MOVED_TO)) ||
           ((mask & IN_ISDIR) && (mask & (IN_DELETE | IN_MOVED_FROM)));
}

/**
 * @brief Logs that the DDD thread could not finish setting up, and stops clamonacc.
 *
 * The DDD thread adds every inotify watch and fanotify mark for OnAccessIncludePath and
 * --watch-list only after this setup. If it returned early and clamonacc kept running, on-access
 * scanning would silently do nothing, so stop clamonacc instead, as the thread already does when
 * the kernel refuses its watches.
 *
 * @note A setup failure must terminate the process with a failure status;
 * returning from this thread leaves clamonacc apparently active without coverage.
 */
static void *onas_ddd_setup_failed(void)
{
    logg(LOGG_ERROR, "ClamInotif: could not set up the directories to watch; on-access scanning is not active\n");
    exit(EXIT_FAILURE);
}

cl_error_t onas_enable_inotif_ddd(struct onas_context **ctx)
{

    pthread_attr_t ddd_attr;
    int32_t thread_started = 1;

    if (!ctx || !*ctx) {
        logg(LOGG_ERROR, "ClamInotif: unable to start clamonacc. (bad context)\n");
        return CL_EARG;
    }

    if ((*ctx)->ddd_enabled) {
        do {
            if (pthread_attr_init(&ddd_attr)) break;
            pthread_attr_setdetachstate(&ddd_attr, PTHREAD_CREATE_JOINABLE);
            thread_started = pthread_create(&ddd_pid, &ddd_attr, onas_ddd_th, *ctx);
        } while (0);
    }

    if (0 != thread_started) {
        /* Failed to create thread */
        logg(LOGG_ERROR, "ClamInotif: Unable to start dynamic directory determination ... \n");
        return CL_ECREAT;
    }

    return CL_SUCCESS;
}

void *onas_ddd_th(void *arg)
{
    /* Set thread name for profiling and debugging */
    const char thread_name[] = "clamonacc-ddd";

#if defined(__linux__)
    /* Use prctl instead to prevent using _GNU_SOURCE flag and implicit declaration */
    prctl(PR_SET_NAME, thread_name);
#elif defined(__APPLE__) && defined(__MACH__)
    pthread_setname_np(thread_name);
#else
    logg(LOGG_WARNING, "ClamInotif: Setting of the thread name is currently not supported on this system\n");
#endif

    struct onas_context *ctx = (struct onas_context *)arg;
    sigset_t sigset;
    const struct optstruct *pt;
    const struct optstruct *pt_tmpdir;
    const char *clamd_tmpdir;
    uint64_t in_mask = ONAS_DDD_INOTIFY_MASK;
    fd_set rfds;
    char buf[4096];
    ssize_t bread;
    const struct inotify_event *event;
    int ret, len, idx;

    char **include_list = NULL;
    char **exclude_list = NULL;
    struct onas_ddd_include_path *include;
    int num_exdirs, num_indirs;
    cl_error_t err;
    bool watches_installed = false;

    /* ignore all signals */
    sigfillset(&sigset);
    sigdelset(&sigset, SIGUSR1);
    sigdelset(&sigset, SIGUSR2);
    /* The behavior of a process is undefined after it ignores a
     * SIGFPE, SIGILL, SIGSEGV, or SIGBUS signal */
    sigdelset(&sigset, SIGFPE);
    sigdelset(&sigset, SIGILL);
    sigdelset(&sigset, SIGSEGV);
    sigdelset(&sigset, SIGTERM);
    sigdelset(&sigset, SIGINT);
#ifdef SIGBUS
    sigdelset(&sigset, SIGBUS);
#endif
    pthread_sigmask(SIG_SETMASK, &sigset, NULL);

    logg(LOGG_DEBUG, "ClamInotif: starting inotify event loop ...\n");

    onas_in_fd = inotify_init1(IN_NONBLOCK);
    if (onas_in_fd == -1) {
        logg(LOGG_ERROR, "ClamInotif: could not init inotify\n");
        return onas_ddd_setup_failed();
    }

    ret = onas_ddd_init(0, ONAS_DEFAULT_HT_SIZE);
    if (ret) {
        logg(LOGG_ERROR, "ClamInotif: failed to initialize DDD system\n");
        return onas_ddd_setup_failed();
    }

    logg(LOGG_DEBUG, "ClamInotif: dynamically determining directory hierarchy...\n");
    /* Add provided paths recursively. */

    if (!optget(ctx->opts, "watch-list")->enabled && !optget(ctx->clamdopts, "OnAccessIncludePath")->enabled) {
        logg(LOGG_ERROR, "ClamInotif: Please specify at least one path with OnAccessIncludePath\n");
        return onas_ddd_setup_failed();
    }

    pt_tmpdir = optget(ctx->clamdopts, "TemporaryDirectory");
    if (pt_tmpdir->enabled) {
        clamd_tmpdir = pt_tmpdir->strarg;
    } else {
        clamd_tmpdir = cli_gettmpdir();
    }

    if ((pt = optget(ctx->clamdopts, "OnAccessIncludePath"))->enabled) {

        while (pt) {
            char *include_path = onas_ddd_canonical_path(pt->strarg);
            if (NULL == include_path) return onas_ddd_setup_failed();

            if (!strcmp(include_path, "/")) {
                logg(LOGG_ERROR, "ClamInotif: Not watching path '%s' while DDD is enabled\n", pt->strarg);
                logg(LOGG_ERROR, "ClamInotif: Please use the OnAccessMountPath option to watch '%s'\n", pt->strarg);
                free(include_path);
                pt = (struct optstruct *)pt->nextarg;
                continue;
            }

            if (onas_ddd_same_path(clamd_tmpdir, include_path)) {
                logg(LOGG_ERROR, "ClamInotif: Not watching path '%s'\n", pt->strarg);
                logg(LOGG_ERROR, "ClamInotif: ClamOnAcc should not watch the directory clamd is using for temp files\n");
                logg(LOGG_ERROR, "ClamInotif: Consider setting TemporaryDirectory in clamd.conf to a different directory.\n");
                free(include_path);
                pt = (struct optstruct *)pt->nextarg;
                continue;
            }

            /* A prior include may already have indexed this root. Traverse it
             * again: children can change before the watches are installed. */
            if (onas_ht_add_hierarchy_preserving_includes(ddd_ht, include_path, onas_ddd_preserve_symlink_include)) {
                logg(LOGG_ERROR, "ClamInotif: can't include '%s'\n", pt->strarg);
                free(include_path);
                return onas_ddd_setup_failed();
            }
            logg(LOGG_INFO, "ClamInotif: watching '%s' (and all sub-directories)\n", pt->strarg);

            if (CL_SUCCESS != onas_ddd_remember_include(pt->strarg, include_path)) {
                free(include_path);
                return onas_ddd_setup_failed();
            }
            pt = (struct optstruct *)pt->nextarg;
        }
    }

    if ((pt = optget(ctx->opts, "watch-list"))->enabled) {

        num_indirs = 0;
        err        = CL_SUCCESS;

        include_list = onas_get_opt_list(pt->strarg, &num_indirs, &err);
        if (NULL == include_list) {
            logg(LOGG_ERROR, "ClamInotif: could not parse include list (%s)\n", cl_strerror(err));
            return onas_ddd_setup_failed();
        }

        idx = 0;
        while (NULL != include_list[idx]) {
            char *include_path = onas_ddd_canonical_path(include_list[idx]);
            if (NULL == include_path) return onas_ddd_setup_failed();
            if (!strcmp(include_path, "/")) {
                logg(LOGG_ERROR, "ClamInotif: Not watching path '%s' while DDD is enabled\n", include_list[idx]);
                logg(LOGG_ERROR, "ClamInotif: Please use the OnAccessMountPath option to watch '%s'\n", include_list[idx]);
                free(include_path);
                idx++;
                continue;
            }

            if (onas_ddd_same_path(clamd_tmpdir, include_path)) {
                logg(LOGG_ERROR, "ClamInotif: Not watching path '%s'\n", include_list[idx]);
                logg(LOGG_ERROR, "ClamInotif: ClamOnAcc should not watch the directory clamd is using for temp files\n");
                logg(LOGG_ERROR, "ClamInotif: Consider setting TemporaryDirectory in clamd.conf to a different directory.\n");
                free(include_path);
                idx++;
                continue;
            }

            if (onas_ht_add_hierarchy_preserving_includes(ddd_ht, include_path, onas_ddd_preserve_symlink_include)) {
                logg(LOGG_ERROR, "ClamInotif: can't include '%s'\n", include_list[idx]);
                free(include_path);
                return onas_ddd_setup_failed();
            }
            logg(LOGG_INFO, "ClamInotif: watching '%s' (and all sub-directories)\n", include_list[idx]);

            if (CL_SUCCESS != onas_ddd_remember_include(include_list[idx], include_path)) {
                free(include_path);
                return onas_ddd_setup_failed();
            }
            idx++;
        }
    }

    /* Remove provided paths recursively. */
    if ((pt = optget(ctx->clamdopts, "OnAccessExcludePath"))->enabled) {
        while (pt) {
            if (CL_SUCCESS != onas_ddd_exclude_regex(pt->strarg, NULL, NULL)) {
                return onas_ddd_setup_failed();
            }
            for (include = ddd_include_paths; include; include = include->next) {
                if (CL_SUCCESS != onas_ddd_exclude_root_alias(pt->strarg, include->display, include->key, NULL))
                    return onas_ddd_setup_failed();
            }
            pt = (struct optstruct *)pt->nextarg;
        }
    }

    if ((pt = optget(ctx->opts, "exclude-list"))->enabled) {

        num_exdirs = 0;
        err        = CL_SUCCESS;

        exclude_list = onas_get_opt_list(pt->strarg, &num_exdirs, &err);
        if (NULL == exclude_list) {
            logg(LOGG_ERROR, "ClamInotif: could not parse exclude list (%s)\n", cl_strerror(err));
            return onas_ddd_setup_failed();
        }

        idx = 0;
        while (exclude_list[idx] != NULL) {
            bool removed = false;
            if (CL_SUCCESS != onas_ddd_exclude_exact_path(exclude_list[idx], NULL, &removed, NULL)) {
                logg(LOGG_ERROR, "ClamInotif: can't exclude '%s'\n", exclude_list[idx]);
                return onas_ddd_setup_failed();
            }
            if (removed) logg(LOGG_INFO, "ClamInotif: excluding '%s' (and all sub-directories)\n", exclude_list[idx]);

            idx++;
        }
    }

    /* Also remove the clamd temp directory, in case its parent directory was watched */
    logg(LOGG_DEBUG, "Excluding temp directory: %s\n", clamd_tmpdir);
    bool removed_tmpdir = false;
    if (CL_SUCCESS != onas_ddd_exclude_exact_path(clamd_tmpdir, NULL, &removed_tmpdir, NULL)) {
        logg(LOGG_ERROR, "ClamInotif: can't exclude temporary directory '%s'\n", clamd_tmpdir);
        return onas_ddd_setup_failed();
    }
    if (!removed_tmpdir) {
        logg(LOGG_DEBUG, "ClamInotif: NVM, didn't actually need to exclude '%s'\n", clamd_tmpdir);
    } else {
        logg(LOGG_INFO, "ClamInotif: excluding '%s' (and all sub-directories)\n", clamd_tmpdir);
    }

    ddd_exclude_paths = exclude_list;
    ddd_clamd_tmpdir  = clamd_tmpdir;

    /* A later overlapping include can prune an earlier root while that path
     * is temporarily absent. Revalidate it before disabling coverage. */
    if (CL_SUCCESS != onas_ddd_revalidate_includes(ctx)) return onas_ddd_setup_failed();

    /* Use the exact keys chosen while indexing or revalidating. */
    for (include = ddd_include_paths; include; include = include->next) {
        include->active = !include->policy_excluded;
        if (!include->active || CL_SUCCESS != onas_ht_get(ddd_ht, include->key, strlen(include->key), NULL)) continue;
        errno = 0;
        err   = onas_ddd_watch(include->key, ctx->fan_fd, ctx->fan_mask, onas_in_fd, in_mask);
        if (err) {
            if (0 == errno) {
                logg(LOGG_ERROR, "ClamInotif: could not watch path '%s', %s\n", include->display, cl_strerror(err));
            } else {
                logg(LOGG_ERROR, "ClamInotif: could not watch path '%s', %s\n", include->display, strerror(errno));
                if (errno == EINVAL && optget(ctx->clamdopts, "OnAccessPrevention")->enabled) {
                    logg(LOGG_DEBUG, "ClamInotif: when using the OnAccessPrevention option, please ensure your kernel\n\t\t\twas compiled with CONFIG_FANOTIFY_ACCESS_PERMISSIONS set to Y\n");
                }
                if (errno == ENOSPC) {
                    logg(LOGG_DEBUG, "ClamInotif: you likely do not have enough inotify watchpoints available ... run the follow command to increase available watchpoints and try again ...\n");
                    logg(LOGG_DEBUG, "\t $ echo fs.inotify.max_user_watches=524288 | sudo tee -a /etc/sysctl.conf && sudo sysctl -p\n");
                }
            }
            return onas_ddd_setup_failed();
        }
        watches_installed = true;
    }

    if (!watches_installed) {
        logg(LOGG_ERROR, "ClamInotif: no included directories remain to watch\n");
        return onas_ddd_setup_failed();
    }

    if (optget(ctx->clamdopts, "OnAccessExtraScanning")->enabled) {
        logg(LOGG_INFO, "ClamInotif: extra scanning on inotify events enabled\n");
    }

    FD_ZERO(&rfds);
    FD_SET(onas_in_fd, &rfds);

    pthread_cleanup_push(onas_ddd_exit, NULL);

    while (1) {
        do {
            ret = select(onas_in_fd + 1, &rfds, NULL, NULL, NULL);
        } while (ret == -1 && errno == EINTR);

        while ((bread = read(onas_in_fd, buf, sizeof(buf))) > 0) {
            pthread_testcancel();
            /* Handle events. */
            int wd;
            char *p           = buf;
            const char *path  = NULL;
            const char *child = NULL;
            for (; p < buf + bread; p += sizeof(struct inotify_event) + event->len) {

                event = (const struct inotify_event *)p;
                wd    = event->wd;
                path  = onas_ddd_path_for_wd(wd);
                child = event->name;

                if (path == NULL) {
                    logg(LOGG_DEBUG, "ClamInotif: watch descriptor (wd:%d) not found in lookup table ... skipping\n", wd);
                    continue;
                }

                if (event->mask & IN_UNMOUNT) {
                    logg(LOGG_ERROR, "ClamInotif: inotify event IN_UNMOUNT (mask:%d) occurred, clamonacc should be restarted because a filesystem monitored by inotify was umounted.\n", event->mask);
                } else if (event->mask & IN_Q_OVERFLOW) {
                    logg(LOGG_ERROR, "ClamInotif: inotify event IN_Q_OVERFLOW (mask:%d) occurred, clamonacc should be restarted because inotify events were dropped by the kernel and the internal clamonacc inotify data structures are likely invalid.\n", event->mask);
                } else if (event->mask & IN_IGNORED) {
                    // Ignore for debugging purposes
                } else {
                    char **alias_paths = NULL;
                    size_t alias_count = 0;
                    size_t event_paths = 1;
                    size_t alias_idx;
                    const char *selected_path = path;
                    bool directory_change     = onas_ddd_fan_out_event(event->mask);

                    if (directory_change && wd >= 0 && (size_t)wd < wdlt_len && wdlt[wd] && wdlt[wd]->wd_next) {
                        if (CL_SUCCESS != onas_ddd_alias_paths_for_wd(wd, &alias_paths, &alias_count)) {
                            logg(LOGG_ERROR, "ClamInotif: could not snapshot paths for a shared inotify watch\n");
                            exit(EXIT_FAILURE);
                        }
                        event_paths = alias_count;
                    }
                    for (alias_idx = 0; alias_idx < event_paths; alias_idx++) {
                        size_t size;
                        char *child_path;
                        path       = alias_paths ? alias_paths[alias_idx] : selected_path;
                        len        = strlen(path);
                        size       = strlen(child) + len + 2;
                        child_path = malloc(size);
                        if (child_path == NULL) {
                            logg(LOGG_ERROR, "ClamInotif: could not allocate space for child path\n");
                            exit(EXIT_FAILURE);
                        }

                        if (path[len - 1] == '/') {
                            snprintf(child_path, --size, "%s%s", path, child);
                        } else {
                            snprintf(child_path, size, "%s/%s", path, child);
                        }

                        if (event->mask & IN_DELETE) {
                            onas_ddd_handle_in_delete(ctx, path, child_path, event, wd);

                        } else if (event->mask & IN_MOVED_FROM) {
                            onas_ddd_handle_in_moved_from(ctx, path, child_path, event, wd);

                        } else if (event->mask & IN_CREATE) {
                            onas_ddd_handle_in_create(ctx, path, child_path, event, wd, in_mask, alias_idx == 0);

                        } else if (event->mask & IN_CLOSE_WRITE) {
                            onas_ddd_handle_in_close_write(ctx, child_path);

                        } else if (event->mask & IN_MOVED_TO) {
                            onas_ddd_handle_in_moved_to(ctx, path, child_path, event, wd, in_mask, alias_idx == 0);
                        }

                        free(child_path);
                    }
                    for (alias_idx = 0; alias_idx < alias_count; alias_idx++) free(alias_paths[alias_idx]);
                    free(alias_paths);
                }
            }
        }
    }

    logg(LOGG_DEBUG, "ClamInotif: exiting inotify event thread\n");
    pthread_cleanup_pop(1);
    return NULL;
}

static void onas_ddd_handle_in_delete(struct onas_context *ctx,
                                      const char *path, const char *child_path, const struct inotify_event *event, int wd)
{
    bool preserve_unavailable;

    /* IN_ISDIR describes the removed entry even if its path has since been reused. */
    if (!(event->mask & IN_ISDIR)) return;

    logg(LOGG_DEBUG, "ClamInotif: DELETE - removing %s from %s with wd:%d\n", child_path, path, wd);
    /* A replacement symlink is not an ordinary child of this physical
     * traversal. Explicitly included symlinks are rebuilt below. */
    if (onas_ddd_path_matches_marked_node(child_path, false)) return;
    /* A queued delete can arrive after the included root has become an
     * unavailable symlink, just as with a queued move-out. */
    if (CL_SUCCESS != onas_ddd_preserve_unavailable_include(child_path, &preserve_unavailable)) {
        logg(LOGG_ERROR, "ClamInotif: could not check unavailable include %s\n", child_path);
        exit(EXIT_FAILURE);
    }
    if (preserve_unavailable) return;
    if (CL_SUCCESS != onas_ddd_detach_unresolved_includes(child_path, false)) {
        logg(LOGG_ERROR, "ClamInotif: could not preserve unresolved includes beneath %s\n", child_path);
        exit(EXIT_FAILURE);
    }
    if (CL_SUCCESS == onas_ht_get(ddd_ht, child_path, strlen(child_path), NULL) &&
        (CL_SUCCESS != onas_ddd_unwatch(child_path, ctx->fan_fd, ctx->fan_mask, onas_in_fd) ||
         CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, child_path, strlen(child_path), 0))) {
        logg(LOGG_ERROR, "ClamInotif: could not stop watching deleted directory %s\n", child_path);
        exit(EXIT_FAILURE);
    }
    /* The removed directory may have been replaced by a symlink. Inotify
     * reports that replacement without IN_ISDIR, but an explicitly included
     * descendant can still resolve through it and needs its own watch. */
    if (CL_SUCCESS != onas_ddd_refresh_included_descendants(ctx, child_path, ONAS_DDD_INOTIFY_MASK, false)) {
        logg(LOGG_ERROR, "ClamInotif: could not refresh included paths under %s\n", child_path);
        exit(EXIT_FAILURE);
    }

    return;
}

static void onas_ddd_handle_in_moved_from(struct onas_context *ctx,
                                          const char *path, const char *child_path, const struct inotify_event *event, int wd)
{
    bool preserve_unavailable;

    /* IN_ISDIR describes the moved entry even if its old path has since been reused. */
    if (!(event->mask & IN_ISDIR)) return;

    logg(LOGG_DEBUG, "ClamInotif: MOVED_FROM - removing %s from %s with wd:%d\n", child_path, path, wd);
    /* A subsequent MOVED_TO may already have installed a replacement inode
     * at this name (notably during RENAME_EXCHANGE). Preserve a real directory's
     * watch, but not a symlink to the moved inode: physical traversal would
     * not have included it. Explicit symlink includes are rebuilt below. */
    if (onas_ddd_path_matches_marked_node(child_path, false)) return;
    /* An explicitly included root may be hidden by an unavailable symlink
     * after the move. Its inode can return through that alias without a new
     * arrival under the watched parent. */
    if (CL_SUCCESS != onas_ddd_preserve_unavailable_include(child_path, &preserve_unavailable)) {
        logg(LOGG_ERROR, "ClamInotif: could not check unavailable include %s\n", child_path);
        exit(EXIT_FAILURE);
    }
    if (preserve_unavailable) return;
    if (CL_SUCCESS != onas_ddd_detach_unresolved_includes(child_path, false)) {
        logg(LOGG_ERROR, "ClamInotif: could not preserve unresolved includes beneath %s\n", child_path);
        exit(EXIT_FAILURE);
    }
    if (CL_SUCCESS == onas_ht_get(ddd_ht, child_path, strlen(child_path), NULL) &&
        (CL_SUCCESS != onas_ddd_unwatch(child_path, ctx->fan_fd, ctx->fan_mask, onas_in_fd) ||
         CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, child_path, strlen(child_path), 0))) {
        logg(LOGG_ERROR, "ClamInotif: could not stop watching moved directory %s\n", child_path);
        exit(EXIT_FAILURE);
    }
    if (CL_SUCCESS != onas_ddd_refresh_included_descendants(ctx, child_path, ONAS_DDD_INOTIFY_MASK, false)) {
        logg(LOGG_ERROR, "ClamInotif: could not refresh included paths under %s\n", child_path);
        exit(EXIT_FAILURE);
    }

    return;
}

static void onas_ddd_handle_in_create(struct onas_context *ctx,
                                      const char *path, const char *child_path, const struct inotify_event *event,
                                      int wd, uint64_t in_mask, bool queue_scan)
{
    struct stat st;

    if (!(event->mask & IN_ISDIR)) {
        if (lstat(child_path, &st) == 0 && S_ISLNK(st.st_mode) &&
            CL_SUCCESS != onas_ddd_refresh_included_descendants(ctx, child_path, in_mask, true)) {
            logg(LOGG_ERROR, "ClamInotif: could not refresh included paths beneath symlink %s\n", child_path);
            exit(EXIT_FAILURE);
        }
        return;
    }

    if (queue_scan && optget(ctx->clamdopts, "OnAccessExtraScanning")->enabled) {
        logg(LOGG_DEBUG, "ClamInotif: CREATE - adding %s to %s with wd:%d\n", child_path, path, wd);
        onas_ddd_handle_extra_scanning(ctx, child_path, ONAS_SCTH_B_DIR);
    }

    if (CL_SUCCESS != onas_ddd_add_directory(ctx, child_path, in_mask)) {
        logg(LOGG_ERROR, "ClamInotif: could not watch created directory %s\n", child_path);
        exit(EXIT_FAILURE);
    }

    return;
}

static void onas_ddd_handle_in_close_write(struct onas_context *ctx, const char *child_path)
{
    struct stat s;

    if (optget(ctx->clamdopts, "OnAccessExtraScanning")->enabled) {
        if (stat(child_path, &s) == 0 && S_ISREG(s.st_mode)) {
            onas_ddd_handle_extra_scanning(ctx, child_path, ONAS_SCTH_B_FILE);
        }
    }

    return;
}

static void onas_ddd_handle_in_moved_to(struct onas_context *ctx,
                                        const char *path, const char *child_path, const struct inotify_event *event,
                                        int wd, uint64_t in_mask, bool queue_scan)
{
    struct stat s;
    if (!(event->mask & IN_ISDIR)) {
        if (lstat(child_path, &s) == 0 && S_ISLNK(s.st_mode) &&
            CL_SUCCESS != onas_ddd_refresh_included_descendants(ctx, child_path, in_mask, true)) {
            logg(LOGG_ERROR, "ClamInotif: could not refresh included paths beneath symlink %s\n", child_path);
            exit(EXIT_FAILURE);
        }
    }
    if (optget(ctx->clamdopts, "OnAccessExtraScanning")->enabled) {
        if (stat(child_path, &s) == 0 && S_ISREG(s.st_mode)) {
            if (queue_scan) onas_ddd_handle_extra_scanning(ctx, child_path, ONAS_SCTH_B_FILE);

        } else if (event->mask & IN_ISDIR) {
            logg(LOGG_DEBUG, "ClamInotif: MOVED_TO - adding %s to %s with wd:%d\n", child_path, path, wd);
            if (queue_scan) onas_ddd_handle_extra_scanning(ctx, child_path, ONAS_SCTH_B_DIR);

            if (CL_SUCCESS != onas_ddd_add_directory(ctx, child_path, in_mask)) {
                logg(LOGG_ERROR, "ClamInotif: could not watch moved directory %s\n", child_path);
                exit(EXIT_FAILURE);
            }
        }
    } else {
        if (stat(child_path, &s) == 0 && S_ISREG(s.st_mode)) return;
        if (!(event->mask & IN_ISDIR)) return;

        logg(LOGG_DEBUG, "ClamInotif: MOVED_TO - adding %s to %s with wd:%d\n", child_path, path, wd);
        if (CL_SUCCESS != onas_ddd_add_directory(ctx, child_path, in_mask)) {
            logg(LOGG_ERROR, "ClamInotif: could not watch moved directory %s\n", child_path);
            exit(EXIT_FAILURE);
        }
    }

    return;
}

/**
 * @brief Remove stale, independently included roots beneath an arriving tree.
 *
 * An included descendant can be indexed even when its parent was a symlink
 * and was never indexed. A live root watch also does not prove that its
 * cached descendants still name the same inodes. Rebuild these independently
 * included subtrees before the arriving parent is traversed, including when
 * a symlink still prevents the parent's FTS_PHYSICAL traversal from reaching
 * them. Limit this search to configured include roots rather than scanning
 * every hash entry for each directory creation event.
 *
 * @param ctx       On-access scan context.
 * @param pathname  Arriving directory or symlink path.
 * @param in_mask   Inotify mask used for new watches.
 * @param include_root  Also refresh an include matching pathname, for a
 *                      symlink arrival that has no IN_ISDIR flag.
 * @return CL_SUCCESS or an error while rebuilding a descendant hierarchy.
 */
static cl_error_t onas_ddd_refresh_included_descendants(struct onas_context *ctx, const char *pathname, uint64_t in_mask, bool include_root)
{
    struct onas_ddd_include_path *include;
    struct stat current_stat;
    struct stat physical_stat;
    size_t len = strlen(pathname);

    while (len > 1 && pathname[len - 1] == '/') len--;

    /* Select before removal: rebuilding an ancestor can remove an indexed
     * nested include, including one reached through a separate symlink.
     * Do not reintroduce an include removed by the exclusion policy. */
    for (include = ddd_include_paths; include; include = include->next) {
        size_t key_len   = strlen(include->key);
        include->refresh = include->active && !include->policy_excluded &&
                           ((key_len > len + 1 && strncmp(include->key, pathname, len) == 0 &&
                             include->key[len] == '/' && include->key[len + 1] != '\0') ||
                            (include_root && onas_ddd_same_path(include->key, pathname)));
        /* An independently included symlink target may be temporarily
         * unavailable while an ancestor is replaced. Keep its existing
         * inode watches until it can be rebuilt; restoring an external
         * target does not produce an arrival event under the watched tree. */
        if (include->refresh && (stat(include->display, &current_stat) < 0 || !S_ISDIR(current_stat.st_mode))) {
            bool preserve_unavailable = false;
            bool watched              = false;
            cl_error_t status;
            include->refresh = false;
            /* An arrival may already have removed this root before the
             * selection pass observes its temporarily missing symlink target.
             * That target can return without any event under the watched
             * parent, so do not continue with an unmonitored include. */
            status = onas_ddd_preserve_unavailable_include(include->key, &preserve_unavailable);
            if (CL_SUCCESS != status) return status;
            if (preserve_unavailable) {
                status = onas_ddd_include_has_live_watch(include->key, &watched);
                if (CL_SUCCESS != status) return status;
                if (!watched) return CL_EARG;
            }
        }
    }

    /* Remove every selected old watch before an FTS traversal can reuse an
     * independently indexed descendant that an ancestor's hash links omit. */
    for (include = ddd_include_paths; include; include = include->next) {
        const char *keys[3];
        char *current_key, *alternate_key;
        cl_error_t status = CL_SUCCESS;
        size_t i;

        if (!include->refresh) continue;
        /* A symlink include can change between slash-suffixed and ordinary
         * keys during an earlier arrival, then change back before this event.
         * Remove both spellings regardless of the current file type. */
        current_key = onas_ddd_canonical_path(include->display);
        if (NULL == current_key) return CL_EMEM;
        alternate_key = onas_ddd_alternate_key(current_key);
        if (NULL == alternate_key) {
            free(current_key);
            return CL_EMEM;
        }
        keys[0] = include->key;
        keys[1] = current_key;
        keys[2] = alternate_key;
        for (i = 0; i < 3; i++) {
            if (CL_SUCCESS == onas_ht_get(ddd_ht, keys[i], strlen(keys[i]), NULL) &&
                (CL_SUCCESS != onas_ddd_detach_unresolved_includes(keys[i], true) ||
                 CL_SUCCESS != onas_ddd_unwatch(keys[i], ctx->fan_fd, ctx->fan_mask, onas_in_fd) ||
                 CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, keys[i], strlen(keys[i]), 0))) {
                status = CL_EARG;
                break;
            }
        }
        free(alternate_key);
        free(current_key);
        if (CL_SUCCESS != status) return status;
    }

    for (include = ddd_include_paths; include; include = include->next) {
        char *current_key;
        size_t display_len;
        if (!include->refresh) continue;
        /* The final component may have changed between a real directory
         * and a symlink. Recompute the key from the configured spelling so
         * a trailing slash still requests traversal through that symlink. */
        current_key = onas_ddd_canonical_path(include->display);
        if (NULL == current_key) return CL_EMEM;
        free(include->key);
        include->key = current_key;
        /* FTS_PHYSICAL does not follow a final symlink for a configured
         * include without a trailing slash. Its old directory watches have
         * been removed; there is intentionally no replacement root to index. */
        display_len = strlen(include->display);
        if (display_len > 0 && include->display[display_len - 1] != '/' &&
            lstat(include->key, &physical_stat) == 0 && S_ISLNK(physical_stat.st_mode)) continue;
        /* The target can disappear after selection, when its old watches
         * have already been removed. Never continue with silently reduced
         * coverage; the caller must stop the on-access monitor. */
        if (stat(include->key, &current_stat) != 0 || !S_ISDIR(current_stat.st_mode)) return CL_EARG;
        if (CL_SUCCESS != onas_ht_add_hierarchy_with_removal_callback(
                              ddd_ht, include->key, onas_ddd_unwatch_pruned_hierarchy, ctx) ||
            CL_SUCCESS != onas_ht_get(ddd_ht, include->key, strlen(include->key), NULL)) return CL_EARG;
    }

    /* All selected trees are indexed but none are watched yet. Exclusions
     * may remove a nested include, so defer watch installation until after
     * every selected tree has been filtered. */
    for (include = ddd_include_paths; include; include = include->next) {
        if (include->refresh && CL_SUCCESS == onas_ht_get(ddd_ht, include->key, strlen(include->key), NULL) &&
            CL_SUCCESS != onas_ddd_exclude_new_hierarchy(ctx, include->key, include->display, true)) return CL_EARG;
    }
    for (include = ddd_include_paths; include; include = include->next) {
        if (include->refresh && CL_SUCCESS == onas_ht_get(ddd_ht, include->key, strlen(include->key), NULL) &&
            CL_SUCCESS != onas_ddd_watch(include->key, ctx->fan_fd, ctx->fan_mask, onas_in_fd, in_mask)) return CL_EARG;
    }
    return CL_SUCCESS;
}

/**
 * @brief Index and watch a newly created or moved-in directory.
 *
 * A rename from outside the monitored tree may replace an empty directory
 * without generating a delete event for its old inode. Remove that stale
 * node before reusing its pathname, or its old inotify descriptor will hide
 * the replacement directory and its descendants.
 *
 * @param ctx       On-access scan context.
 * @param pathname  Path reported by inotify.
 * @param in_mask   Inotify mask used for new watches.
 * @return CL_SUCCESS if the path was watched or has since disappeared.
 */
static cl_error_t onas_ddd_add_directory(struct onas_context *ctx, const char *pathname, uint64_t in_mask)
{
    struct onas_element *elem = NULL;
    char *slash_path          = NULL;
    struct stat current_stat;
    struct stat physical_stat;
    bool exists;
    bool preserve_unavailable;
    size_t len;

    if (NULL == ctx || NULL == pathname) return CL_ENULLARG;
    len    = strlen(pathname);
    exists = 0 == stat(pathname, &current_stat) && S_ISDIR(current_stat.st_mode);

    /* A queued directory arrival may be processed after a symlink in its
     * included root path becomes unavailable. Keep the old inode watches:
     * restoring an external target will not produce another arrival here. */
    if (!exists) {
        cl_error_t status = onas_ddd_preserve_unavailable_include(pathname, &preserve_unavailable);
        if (CL_SUCCESS != status) return status;
        if (preserve_unavailable) return CL_SUCCESS;
    }

    /* A symlink include root may have been indexed with a trailing slash.
     * If the symlink was replaced by a real directory, the arrival event
     * names the slash-free path while its old hierarchy still uses '/'. */
    if (len > 0 && pathname[len - 1] != '/') {
        slash_path = malloc(len + 2);
        if (NULL == slash_path) return CL_EMEM;
        snprintf(slash_path, len + 2, "%s/", pathname);
        if (CL_SUCCESS == onas_ht_get(ddd_ht, slash_path, len + 1, &elem)) {
            if (exists && onas_ddd_path_matches_marked_node(slash_path, true)) {
                /* The root inode can survive an alias disappearance while
                 * changes beneath it go unindexed. Reconcile its descendants
                 * even though its existing watch is still valid. */
                free(slash_path);
                return onas_ddd_refresh_included_descendants(ctx, pathname, in_mask, true);
            }
            if (CL_SUCCESS != onas_ddd_detach_unresolved_includes(slash_path, false) ||
                CL_SUCCESS != onas_ddd_unwatch(slash_path, ctx->fan_fd, ctx->fan_mask, onas_in_fd) ||
                CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, slash_path, len + 1, 0)) {
                free(slash_path);
                return CL_EARG;
            }
        }
        free(slash_path);
    }

    if (CL_SUCCESS == onas_ht_get(ddd_ht, pathname, len, &elem)) {
        /* Even an unchanged root inode can have unindexed descendants after
         * its pathname temporarily disappeared. Rebuild on arrival instead
         * of trusting the root's existing watch to imply full coverage. */
        if (CL_SUCCESS != onas_ddd_detach_unresolved_includes(pathname, false) ||
            CL_SUCCESS != onas_ddd_unwatch(pathname, ctx->fan_fd, ctx->fan_mask, onas_in_fd) ||
            CL_SUCCESS != onas_ht_rm_hierarchy(ddd_ht, pathname, len, 0)) return CL_EARG;
    }
    /* A queued IN_ISDIR arrival can now name a symlink or a regular file.
     * FTS_PHYSICAL deliberately does not index that replacement as an
     * ordinary child, so do not treat its absent hash node as a failure. */
    if (lstat(pathname, &physical_stat) != 0) return CL_SUCCESS;
    if (S_ISLNK(physical_stat.st_mode))
        return onas_ddd_refresh_included_descendants(ctx, pathname, in_mask, true);
    if (!S_ISDIR(physical_stat.st_mode)) return CL_SUCCESS;
    if (CL_SUCCESS != onas_ddd_refresh_included_descendants(ctx, pathname, in_mask, false)) return CL_EARG;
    if (CL_SUCCESS != onas_ht_add_hierarchy_skip_existing(ddd_ht, pathname)) return CL_EARG;
    if (CL_SUCCESS != onas_ht_get(ddd_ht, pathname, len, NULL)) {
        /* It may have changed again while FTS was traversing. */
        if (lstat(pathname, &physical_stat) != 0) return CL_SUCCESS;
        if (S_ISLNK(physical_stat.st_mode))
            return onas_ddd_refresh_included_descendants(ctx, pathname, in_mask, true);
        if (!S_ISDIR(physical_stat.st_mode)) return CL_SUCCESS;
        return CL_EARG;
    }
    return onas_ddd_watch(pathname, ctx->fan_fd, ctx->fan_mask, onas_in_fd, in_mask);
}

/**
 * @brief Whether a path still names the inode watched for its indexed node.
 *
 * @param pathname  Directory path reported by inotify.
 * @param follow_symlink  Whether the configured path intentionally follows a final symlink.
 * @return true only if its current inode matches the installed fanotify mark.
 */
static bool onas_ddd_path_matches_marked_node(const char *pathname, bool follow_symlink)
{
    struct onas_element *elem = NULL;
    struct stat current_stat;
    int current_wd;

    if (NULL == pathname || CL_SUCCESS != onas_ht_get(ddd_ht, pathname, strlen(pathname), &elem) ||
        !(elem->data->watched & ONAS_FANWATCH) || !(elem->data->watched & ONAS_INWATCH) ||
        (follow_symlink ? stat(pathname, &current_stat) : lstat(pathname, &current_stat)) < 0 ||
        !S_ISDIR(current_stat.st_mode) ||
        current_stat.st_dev != elem->data->fan_dev || current_stat.st_ino != elem->data->fan_ino) return false;

    /* Inode numbers can be recycled after the old watch has been discarded
     * by the kernel. A fresh inotify descriptor distinguishes that case. Do
     * not follow a replacement symlink when checking an ordinary child. */
    current_wd = inotify_add_watch(onas_in_fd, pathname,
                                   ONAS_DDD_INOTIFY_MASK | (follow_symlink ? 0 : IN_DONT_FOLLOW));
    if (current_wd < 0) return false;
    if (current_wd != elem->data->wd) {
        /* The replacement may already be watched through another alias. */
        if ((size_t)current_wd >= wdlt_len || NULL == wdlt[current_wd])
            inotify_rm_watch(onas_in_fd, current_wd);
        return false;
    }
    return true;
}

static void onas_ddd_handle_extra_scanning(struct onas_context *ctx, const char *pathname, int extra_options)
{

    struct onas_scan_event *event_data;

    event_data = (struct onas_scan_event *)calloc(1, sizeof(struct onas_scan_event));
    if (NULL == event_data) {
        logg(LOGG_ERROR, "ClamInotif: could not allocate memory for event data struct\n");
    }

    /* general mapping */
    onas_map_context_info_to_event_data(ctx, &event_data);
    event_data->pathname = cli_safer_strdup(pathname);
    event_data->bool_opts |= ONAS_SCTH_B_SCAN;

    /* inotify specific stuffs */
    event_data->bool_opts |= ONAS_SCTH_B_INOTIFY;
    extra_options &ONAS_SCTH_B_FILE ? event_data->bool_opts |= ONAS_SCTH_B_FILE : extra_options;
    extra_options &ONAS_SCTH_B_DIR ? event_data->bool_opts |= ONAS_SCTH_B_DIR : extra_options;

    logg(LOGG_DEBUG, "ClamInotif: attempting to feed consumer queue\n");
    /* feed consumer queue */
    if (CL_SUCCESS != onas_queue_event(event_data)) {
        logg(LOGG_ERROR, "ClamInotif: error occurred while feeding consumer queue extra event ... continuing ...\n");
        return;
    }

    return;
}

static void onas_ddd_exit(void *arg)
{
    struct onas_ddd_include_path *include;

    UNUSEDPARAM(arg);

    logg(LOGG_DEBUG, "ClamInotif: onas_ddd_exit()\n");

    if (onas_in_fd) {
        close(onas_in_fd);
    }
    onas_in_fd = 0;

    if (ddd_ht) {
        onas_free_ht(ddd_ht);
    }
    ddd_ht = NULL;

    if (wdlt) {
        free(wdlt);
    }
    wdlt = NULL;

    while ((include = ddd_include_paths)) {
        ddd_include_paths = include->next;
        free(include->key);
        free(include);
    }
    ddd_include_tail  = NULL;
    ddd_exclude_paths = NULL;
    ddd_clamd_tmpdir  = NULL;

    logg(LOGG_INFO, "ClamInotif: stopped\n");
}

#endif
