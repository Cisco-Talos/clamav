/*
 *  Unit tests for removing directories from clamonacc's DDD hash table, as
 *  OnAccessExcludePath and --exclude-list do. They need neither root, fanotify
 *  nor a running clamd.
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

#include "clamav-config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include "clamav.h"
#include "../clamonacc/inotif/hash.h"

#define NDIRS 6

static char dirs[NDIRS][512];
enum { ROOT,
       KEEP,
       EXCLUDED,
       SUB,
       DEEPER,
       OTHER };

static int present(struct onas_ht *ht, int d)
{
    return CL_SUCCESS == onas_ht_get(ht, dirs[d], strlen(dirs[d]), NULL);
}

static int has_child(struct onas_ht *ht, int d, const char *name)
{
    struct onas_element *elem = NULL;
    struct onas_lnode *child  = NULL;

    if (CL_SUCCESS != onas_ht_get(ht, dirs[d], strlen(dirs[d]), &elem)) return 0;
    for (child = elem->data->childhead->next; child != elem->data->childtail; child = child->next) {
        if (!strcmp(child->dirname, name)) return 1;
    }
    return 0;
}

/* Removing a directory must remove every directory under it too. Before the
 * fix, the subdirectories stayed in the table without their parent, and the
 * next pattern match on one of them failed ("can't exclude"). */
static int check_rm_subtree(void)
{
    struct onas_ht *ht = NULL;
    int ret            = 1;

    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT])) goto out;

    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[EXCLUDED], strlen(dirs[EXCLUDED]), 0)) {
        fprintf(stderr, "FAIL: could not remove %s\n", dirs[EXCLUDED]);
        goto out;
    }
    if (present(ht, EXCLUDED) || present(ht, SUB) || present(ht, DEEPER) || present(ht, OTHER)) {
        fprintf(stderr, "FAIL: directories under %s are still in the table\n", dirs[EXCLUDED]);
        goto out;
    }
    if (!present(ht, ROOT) || !present(ht, KEEP) || has_child(ht, ROOT, "excluded") || !has_child(ht, ROOT, "keep")) {
        fprintf(stderr, "FAIL: the rest of the hierarchy is wrong after removing %s\n", dirs[EXCLUDED]);
        goto out;
    }
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
}

/* An exclusion may match the top of a watched hierarchy, whose parent is not
 * in the table. Before the fix, removing it failed. */
static int check_rm_top(void)
{
    struct onas_ht *ht = NULL;
    int ret            = 1;
    int d;

    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT])) goto out;

    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[ROOT], strlen(dirs[ROOT]), 0)) {
        fprintf(stderr, "FAIL: could not remove the top of the hierarchy, %s\n", dirs[ROOT]);
        goto out;
    }
    for (d = 0; d < NDIRS; d++) {
        if (present(ht, d)) {
            fprintf(stderr, "FAIL: %s is still in the table\n", dirs[d]);
            goto out;
        }
    }
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
}

/* FTS_XDEV can list a mounted directory as a child without returning it from
 * fts_read(). Such a child must not be linked into the DDD hierarchy, or
 * recursive watch installation/removal will fail on a missing hash entry. */
static int check_cross_device_links(void)
{
#if defined(__linux__)
    struct stat dev_stat, shm_stat;
    struct onas_ht *ht = NULL;
    struct onas_bucket *bucket;
    struct onas_element *elem;
    struct onas_lnode *child;
    char path[1024];
    int ret = 1;

    if (stat("/dev", &dev_stat) || stat("/dev/shm", &shm_stat) || dev_stat.st_dev == shm_stat.st_dev) return 0;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, "/dev")) goto out;

    for (bucket = ht->head; bucket; bucket = bucket->next) {
        for (elem = bucket->head; elem; elem = elem->next) {
            for (child = elem->data->childhead->next; child != elem->data->childtail; child = child->next) {
                int len = snprintf(path, sizeof(path), "%s/%s", elem->data->pathname, child->dirname);
                if (len < 0 || (size_t)len >= sizeof(path) ||
                    CL_SUCCESS != onas_ht_get(ht, path, (size_t)len, NULL)) {
                    fprintf(stderr, "FAIL: linked child %s has no indexed node\n", child->dirname);
                    goto out;
                }
            }
        }
    }
    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, "/dev", strlen("/dev"), 0)) {
        fprintf(stderr, "FAIL: could not remove cross-device hierarchy\n");
        goto out;
    }
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
#else
    return 0;
#endif
}

/* A trailing slash on an include root must not disconnect its descendants. */
static int check_trailing_slash_root(void)
{
    struct onas_ht *ht             = NULL;
    struct onas_element *root_elem = NULL;
    struct onas_lnode *child;
    char root_slash[sizeof(dirs[ROOT]) + 2];
    int len, found_keep = 0, found_excluded = 0;
    int ret = 1;

    len = snprintf(root_slash, sizeof(root_slash), "%s/", dirs[ROOT]);
    if (len < 0 || (size_t)len >= sizeof(root_slash)) return 1;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, root_slash)) goto out;
    if (CL_SUCCESS != onas_ht_get(ht, root_slash, (size_t)len, &root_elem)) goto out;

    for (child = root_elem->data->childhead->next; child != root_elem->data->childtail; child = child->next) {
        if (!strcmp(child->dirname, "keep")) found_keep = 1;
        if (!strcmp(child->dirname, "excluded")) found_excluded = 1;
    }
    if (!found_keep || !found_excluded || !present(ht, KEEP) || !present(ht, DEEPER)) {
        fprintf(stderr, "FAIL: trailing-slash include root lost descendants\n");
        goto out;
    }
    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[EXCLUDED], strlen(dirs[EXCLUDED]), 0)) goto out;
    for (child = root_elem->data->childhead->next; child != root_elem->data->childtail; child = child->next) {
        if (!strcmp(child->dirname, "excluded")) {
            fprintf(stderr, "FAIL: removing a child left a link under a trailing-slash root\n");
            goto out;
        }
    }
    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, root_slash, (size_t)len, 0)) goto out;
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
}

/* FTS may supply an empty fts_name for a nested traversal root ending in '/'. */
static int check_nested_trailing_root(void)
{
    struct onas_ht *ht             = NULL;
    struct onas_element *root_elem = NULL;
    struct onas_lnode *child;
    char nested_slash[sizeof(dirs[EXCLUDED]) + 2];
    int len, ret = 1;

    len = snprintf(nested_slash, sizeof(nested_slash), "%s/", dirs[EXCLUDED]);
    if (len < 0 || (size_t)len >= sizeof(nested_slash)) return 1;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        onas_ht_add_hierarchy(ht, nested_slash)) goto out;
    if (CL_SUCCESS != onas_ht_get(ht, dirs[ROOT], strlen(dirs[ROOT]), &root_elem)) goto out;
    for (child = root_elem->data->childhead->next; child != root_elem->data->childtail; child = child->next) {
        if ('\0' == child->dirname[0]) {
            fprintf(stderr, "FAIL: nested trailing-slash root has an empty child link\n");
            goto out;
        }
    }
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
}

/* Overlapping include roots must not insert duplicate entries or leave an
 * excluded child reachable through the parent root. */
static int check_overlapping_roots(void)
{
    struct onas_ht *ht = NULL;
    int order;
    int ret = 1;

    for (order = 0; order < 2; order++) {
        if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE)) goto out;
        if (order == 0) {
            if (onas_ht_add_hierarchy(ht, dirs[ROOT]) || onas_ht_add_hierarchy(ht, dirs[EXCLUDED])) goto out;
        } else {
            if (onas_ht_add_hierarchy(ht, dirs[EXCLUDED]) || onas_ht_add_hierarchy(ht, dirs[ROOT])) goto out;
        }
        if (!has_child(ht, ROOT, "excluded") ||
            CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[EXCLUDED], strlen(dirs[EXCLUDED]), 0) ||
            has_child(ht, ROOT, "excluded") || present(ht, EXCLUDED) || present(ht, SUB) ||
            present(ht, DEEPER) || present(ht, OTHER)) {
            fprintf(stderr, "FAIL: overlapping roots left an excluded subtree indexed (order %d)\n", order);
            goto out;
        }
        onas_free_ht(ht);
        ht = NULL;
    }
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
}

/* A child created between indexing overlapping roots is not covered by an
 * inotify event yet. The ancestor pass must traverse through the previously
 * indexed root and discover it before startup watch installation. */
static int check_overlapping_root_new_child(void)
{
    struct onas_ht *ht = NULL;
    char child[sizeof(dirs[EXCLUDED]) + 16];
    int len, order, ret = 1;

    len = snprintf(child, sizeof(child), "%s/new-child", dirs[EXCLUDED]);
    if (len < 0 || (size_t)len >= sizeof(child)) return 1;
    for (order = 0; order < 2; order++) {
        if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) ||
            onas_ht_add_hierarchy(ht, order ? dirs[ROOT] : dirs[EXCLUDED]) ||
            mkdir(child, 0700) ||
            onas_ht_add_hierarchy(ht, order ? dirs[EXCLUDED] : dirs[ROOT])) goto out;
        if (CL_SUCCESS != onas_ht_get(ht, child, (size_t)len, NULL) ||
            !has_child(ht, EXCLUDED, "new-child")) {
            fprintf(stderr, "FAIL: overlapping root traversal missed a new child (order %d)\n", order);
            goto out;
        }
        onas_free_ht(ht);
        ht = NULL;
        rmdir(child);
    }
    ret = 0;

out:
    onas_free_ht(ht);
    rmdir(child);
    return ret;
}

/* A directory removed between two startup include passes must not remain in
 * the cached child list and make subsequent watch installation fail. */
static int check_overlapping_root_removed_child(void)
{
    struct onas_ht *ht = NULL;
    char child[sizeof(dirs[EXCLUDED]) + 16];
    int len, ret = 1;

    len = snprintf(child, sizeof(child), "%s/old-child", dirs[EXCLUDED]);
    if (len < 0 || (size_t)len >= sizeof(child) || mkdir(child, 0700)) return 1;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[EXCLUDED]) ||
        rmdir(child) || onas_ht_add_hierarchy(ht, dirs[ROOT])) goto out;
    if (CL_SUCCESS == onas_ht_get(ht, child, (size_t)len, NULL) ||
        has_child(ht, EXCLUDED, "old-child")) {
        fprintf(stderr, "FAIL: overlapping root traversal retained a removed child\n");
        goto out;
    }
    ret = 0;

out:
    onas_free_ht(ht);
    rmdir(child);
    return ret;
}

struct prune_callback_state {
    struct onas_ht *ht;
    const char *expected;
    unsigned calls;
    bool reject;
};

/** @brief Verify runtime pruning calls the owner before freeing an indexed child. */
static cl_error_t check_prune_callback(const char *pathname, void *context)
{
    struct prune_callback_state *state = context;

    if (NULL == state || 0 != strcmp(pathname, state->expected) ||
        CL_SUCCESS != onas_ht_get(state->ht, pathname, strlen(pathname), NULL)) return CL_EARG;
    state->calls++;
    return state->reject ? CL_EARG : CL_SUCCESS;
}

/** @brief A failed watch cleanup must stop pruning without freeing the watched node. */
static int check_runtime_pruning_callback(void)
{
    struct onas_ht *ht                = NULL;
    struct prune_callback_state state = {0};
    char child[sizeof(dirs[EXCLUDED]) + 16];
    int ret = 1;

    if (snprintf(child, sizeof(child), "%s/old-child", dirs[EXCLUDED]) >= (int)sizeof(child) ||
        mkdir(child, 0700)) return 1;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[EXCLUDED]) ||
        rmdir(child)) goto out;
    state.ht       = ht;
    state.expected = child;
    state.reject   = true;
    if (CL_SUCCESS == onas_ht_add_hierarchy_with_removal_callback(ht, dirs[ROOT], check_prune_callback, &state) ||
        state.calls != 1 || CL_SUCCESS != onas_ht_get(ht, child, strlen(child), NULL)) goto out;
    state.reject = false;
    if (CL_SUCCESS != onas_ht_add_hierarchy_with_removal_callback(ht, dirs[ROOT], check_prune_callback, &state) ||
        state.calls != 2 || CL_SUCCESS == onas_ht_get(ht, child, strlen(child), NULL)) goto out;
    ret = 0;

out:
    onas_free_ht(ht);
    rmdir(child);
    return ret;
}

/* Runtime arrival indexing reuses a separately rebuilt and filtered include
 * root. It must not re-traverse that root and restore an excluded child. */
static int check_runtime_reuses_filtered_root(void)
{
    struct onas_ht *ht = NULL;
    int ret            = 1;

    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[EXCLUDED]) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[SUB], strlen(dirs[SUB]), 0) ||
        onas_ht_add_hierarchy_skip_existing(ht, dirs[ROOT])) goto out;
    if (present(ht, SUB) || present(ht, DEEPER) || has_child(ht, EXCLUDED, "sub")) {
        fprintf(stderr, "FAIL: runtime traversal restored a filtered child\n");
        goto out;
    }
    ret = 0;

out:
    onas_free_ht(ht);
    return ret;
}

/* The slash on a symlink include root is needed both for FTS to traverse its
 * target and for the parent's link to find the indexed root. */
static int check_nested_symlink_root(void)
{
    struct onas_ht *ht = NULL;
    char link_path[sizeof(dirs[ROOT]) + 16];
    char link_slash[sizeof(dirs[ROOT]) + 17];
    int len, ret = 1;

    len = snprintf(link_path, sizeof(link_path), "%s/link", dirs[ROOT]);
    if (len < 0 || (size_t)len >= sizeof(link_path)) return 1;
    len = snprintf(link_slash, sizeof(link_slash), "%s/", link_path);
    if (len < 0 || (size_t)len >= sizeof(link_slash) || symlink(dirs[EXCLUDED], link_path)) return 1;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        onas_ht_add_hierarchy(ht, link_slash)) goto out;
    if (!has_child(ht, ROOT, "link/") ||
        CL_SUCCESS != onas_ht_get(ht, link_slash, strlen(link_slash), NULL) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, link_slash, strlen(link_slash), 0) ||
        has_child(ht, ROOT, "link/") || !present(ht, EXCLUDED)) {
        fprintf(stderr, "FAIL: nested symlink root lost its indexed path or parent link\n");
        goto out;
    }
    ret = 0;

out:
    onas_free_ht(ht);
    unlink(link_path);
    return ret;
}

/* An internal doubled separator in an explicit symlink include must not be
 * linked beneath a differently spelled, already indexed parent key. */
static int check_doubled_separator_symlink_root(void)
{
    struct onas_ht *ht          = NULL;
    struct onas_element *parent = NULL;
    struct onas_lnode *child;
    char link_path[sizeof(dirs[ROOT]) + 16] = {0};
    char link_slash[sizeof(link_path) + 2];
    char sub_path[sizeof(dirs[EXCLUDED]) + 16] = {0};
    char nested[sizeof(link_path) + 32];
    int ret = 1;

    if (snprintf(link_path, sizeof(link_path), "%s/link", dirs[ROOT]) >= (int)sizeof(link_path) ||
        snprintf(link_slash, sizeof(link_slash), "%s/", link_path) >= (int)sizeof(link_slash) ||
        snprintf(sub_path, sizeof(sub_path), "%s/sub-link", dirs[EXCLUDED]) >= (int)sizeof(sub_path) ||
        snprintf(nested, sizeof(nested), "%s//sub-link/", link_path) >= (int)sizeof(nested) ||
        symlink(dirs[EXCLUDED], link_path) || symlink(dirs[KEEP], sub_path)) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        onas_ht_add_hierarchy(ht, link_slash) || onas_ht_add_hierarchy(ht, nested) ||
        CL_SUCCESS != onas_ht_get(ht, link_slash, strlen(link_slash), &parent) ||
        CL_SUCCESS != onas_ht_get(ht, nested, strlen(nested), NULL)) goto out;
    for (child = parent->data->childhead->next; child != parent->data->childtail; child = child->next) {
        if (!strcmp(child->dirname, "sub-link/")) {
            fprintf(stderr, "FAIL: doubled-separator root linked under a different parent key\n");
            goto out;
        }
    }
    ret = 0;

out:
    onas_free_ht(ht);
    if (sub_path[0]) unlink(sub_path);
    if (link_path[0]) unlink(link_path);
    return ret;
}

/* Reusing a child after a symlink root becomes a directory can leave the
 * child linked under both parent-key spellings. Removing it must clear both. */
static int check_dual_parent_spelling_removal(void)
{
    struct onas_ht *ht          = NULL;
    struct onas_element *parent = NULL;
    struct onas_lnode *child;
    char link_path[sizeof(dirs[ROOT]) + 16] = {0};
    char link_slash[sizeof(link_path) + 2];
    char sub_path[sizeof(link_path) + 16] = {0};
    int ret                               = 1;
    int i;
    const char *parents[2];

    if (snprintf(link_path, sizeof(link_path), "%s/link", dirs[ROOT]) >= (int)sizeof(link_path) ||
        snprintf(link_slash, sizeof(link_slash), "%s/", link_path) >= (int)sizeof(link_slash) ||
        snprintf(sub_path, sizeof(sub_path), "%s/sub", link_path) >= (int)sizeof(sub_path) ||
        symlink(dirs[EXCLUDED], link_path)) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, link_slash) ||
        unlink(link_path) || mkdir(link_path, 0700) || mkdir(sub_path, 0700) ||
        onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        CL_SUCCESS != onas_ht_get(ht, sub_path, strlen(sub_path), NULL)) goto out;

    parents[0] = link_path;
    parents[1] = link_slash;
    for (i = 0; i < 2; i++) {
        int found = 0;
        if (CL_SUCCESS != onas_ht_get(ht, parents[i], strlen(parents[i]), &parent)) goto out;
        for (child = parent->data->childhead->next; child != parent->data->childtail; child = child->next)
            if (!strcmp(child->dirname, "sub")) found = 1;
        if (!found) goto out;
    }
    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, sub_path, strlen(sub_path), 0)) goto out;
    for (i = 0; i < 2; i++) {
        if (CL_SUCCESS != onas_ht_get(ht, parents[i], strlen(parents[i]), &parent)) goto out;
        for (child = parent->data->childhead->next; child != parent->data->childtail; child = child->next) {
            if (!strcmp(child->dirname, "sub")) {
                fprintf(stderr, "FAIL: removed child remains linked under %s\n", parents[i]);
                goto out;
            }
        }
    }
    ret = 0;

out:
    onas_free_ht(ht);
    if (sub_path[0]) rmdir(sub_path);
    if (link_path[0]) {
        unlink(link_path);
        rmdir(link_path);
    }
    return ret;
}

/** @brief Recursive removal must detach a shared grandchild from a surviving slash-keyed parent. */
static int check_recursive_alias_detachment(void)
{
    struct onas_ht *ht        = NULL;
    struct onas_element *elem = NULL;
    struct onas_lnode *child;
    char parent[sizeof(dirs[ROOT]) + 16];
    char sub[sizeof(parent) + 16];
    char sub_slash[sizeof(sub) + 2];
    char nested[sizeof(sub) + 16];
    int ret = 1;

    if (snprintf(parent, sizeof(parent), "%s/alias-parent", dirs[ROOT]) >= (int)sizeof(parent) ||
        snprintf(sub, sizeof(sub), "%s/sub", parent) >= (int)sizeof(sub) ||
        snprintf(sub_slash, sizeof(sub_slash), "%s/", sub) >= (int)sizeof(sub_slash) ||
        snprintf(nested, sizeof(nested), "%s/nested", sub) >= (int)sizeof(nested) ||
        mkdir(parent, 0700) || mkdir(sub, 0700) || mkdir(nested, 0700)) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, sub_slash) ||
        onas_ht_add_hierarchy(ht, parent) ||
        CL_SUCCESS != onas_ht_get(ht, sub_slash, strlen(sub_slash), &elem)) goto out;
    for (child = elem->data->childhead->next; child != elem->data->childtail; child = child->next)
        if (0 == strcmp(child->dirname, "nested")) break;
    if (child == elem->data->childtail ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, parent, strlen(parent), 0) ||
        CL_SUCCESS != onas_ht_get(ht, sub_slash, strlen(sub_slash), &elem) ||
        CL_SUCCESS == onas_ht_get(ht, nested, strlen(nested), NULL)) goto out;
    for (child = elem->data->childhead->next; child != elem->data->childtail; child = child->next)
        if (0 == strcmp(child->dirname, "nested")) goto out;
    ret = 0;

out:
    onas_free_ht(ht);
    rmdir(nested);
    rmdir(sub);
    rmdir(parent);
    return ret;
}

/** @brief Detaching an independently included symlink root must preserve it through ancestor removal. */
static int check_detached_include_survives_ancestor_removal(void)
{
    struct onas_ht *ht = NULL;
    char ancestor[sizeof(dirs[ROOT]) + 16];
    char link[sizeof(ancestor) + 16];
    char link_slash[sizeof(link) + 2];
    int ret = 1;

    if (snprintf(ancestor, sizeof(ancestor), "%s/ancestor", dirs[ROOT]) >= (int)sizeof(ancestor) ||
        snprintf(link, sizeof(link), "%s/link", ancestor) >= (int)sizeof(link) ||
        snprintf(link_slash, sizeof(link_slash), "%s/", link) >= (int)sizeof(link_slash) ||
        mkdir(ancestor, 0700) || symlink(dirs[EXCLUDED], link)) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        onas_ht_add_hierarchy(ht, link_slash) ||
        CL_SUCCESS != onas_ht_detach_hierarchy(ht, link_slash, strlen(link_slash)) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, ancestor, strlen(ancestor), 0) ||
        CL_SUCCESS != onas_ht_get(ht, link_slash, strlen(link_slash), NULL) ||
        CL_SUCCESS == onas_ht_get(ht, ancestor, strlen(ancestor), NULL)) goto out;
    ret = 0;

out:
    onas_free_ht(ht);
    unlink(link);
    rmdir(ancestor);
    return ret;
}

/** @brief A nested include must survive removal of its selected parent hierarchy. */
static int check_detached_nested_include_survives_parent_removal(void)
{
    struct onas_ht *ht = NULL;
    char link[sizeof(dirs[ROOT]) + 16];
    char sub[sizeof(link) + 16];
    char ext_path[sizeof(dirs[SUB]) + 16];
    char ext_slash[sizeof(sub) + 16];
    int ret = 1;

    if (snprintf(link, sizeof(link), "%s/link", dirs[ROOT]) >= (int)sizeof(link) ||
        snprintf(sub, sizeof(sub), "%s/sub", link) >= (int)sizeof(sub) ||
        snprintf(ext_path, sizeof(ext_path), "%s/ext", dirs[SUB]) >= (int)sizeof(ext_path) ||
        snprintf(ext_slash, sizeof(ext_slash), "%s/ext/", sub) >= (int)sizeof(ext_slash) ||
        symlink(dirs[EXCLUDED], link) || symlink(dirs[KEEP], ext_path)) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        onas_ht_add_hierarchy(ht, sub) || onas_ht_add_hierarchy(ht, ext_slash) ||
        CL_SUCCESS != onas_ht_detach_hierarchy(ht, ext_slash, strlen(ext_slash)) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, sub, strlen(sub), 0) ||
        CL_SUCCESS != onas_ht_get(ht, ext_slash, strlen(ext_slash), NULL) ||
        CL_SUCCESS == onas_ht_get(ht, sub, strlen(sub), NULL)) goto out;
    ret = 0;

out:
    onas_free_ht(ht);
    unlink(ext_path);
    unlink(link);
    return ret;
}

/* A slash-free relative include root belongs to the current directory, not
 * to itself. A self-link would make watch installation look up watch/watch. */
static int check_relative_root(void)
{
    struct onas_ht *ht             = NULL;
    struct onas_element *root_elem = NULL;
    struct onas_lnode *child;
    char relative[sizeof(dirs[ROOT]) + 16];
    char descendant[sizeof(relative) + 16];
    int cwd_fd = -1, ret = 1;

    relative[0]   = '\0';
    descendant[0] = '\0';
    if (snprintf(relative, sizeof(relative), "%s/relative", dirs[ROOT]) >= (int)sizeof(relative) ||
        snprintf(descendant, sizeof(descendant), "%s/sub", relative) >= (int)sizeof(descendant) ||
        mkdir(relative, 0700) || mkdir(descendant, 0700)) goto out;
    cwd_fd = open(".", O_RDONLY | O_DIRECTORY);
    if (cwd_fd < 0 || chdir(dirs[ROOT])) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, "relative")) goto out;
    if (CL_SUCCESS != onas_ht_get(ht, "relative", strlen("relative"), &root_elem)) goto out;
    for (child = root_elem->data->childhead->next; child != root_elem->data->childtail; child = child->next) {
        if (!strcmp(child->dirname, "relative")) {
            fprintf(stderr, "FAIL: relative root linked to itself\n");
            goto out;
        }
    }
    if (CL_SUCCESS != onas_ht_get(ht, "relative/sub", strlen("relative/sub"), NULL) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, "relative", strlen("relative"), 0)) {
        fprintf(stderr, "FAIL: relative root lost its child\n");
        goto out;
    }
    ret = 0;

out:
    if (cwd_fd >= 0) {
        if (fchdir(cwd_fd)) ret = 1;
        close(cwd_fd);
    }
    onas_free_ht(ht);
    if (descendant[0]) rmdir(descendant);
    if (relative[0]) rmdir(relative);
    return ret;
}

/* Canonicalizing "a/" produces a one-character root key with no parent link.
 * An exclusion must still remove it without disturbing another included root. */
static int check_one_character_relative_root(void)
{
    struct onas_ht *ht = NULL;
    char relative[sizeof(dirs[ROOT]) + 4];
    char descendant[sizeof(relative) + 8];
    int cwd_fd = -1, ret = 1;

    relative[0] = descendant[0] = '\0';
    if (snprintf(relative, sizeof(relative), "%s/a", dirs[ROOT]) >= (int)sizeof(relative) ||
        snprintf(descendant, sizeof(descendant), "%s/sub", relative) >= (int)sizeof(descendant) ||
        mkdir(relative, 0700) || mkdir(descendant, 0700)) goto out;
    cwd_fd = open(".", O_RDONLY | O_DIRECTORY);
    if (cwd_fd < 0 || chdir(dirs[ROOT])) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, "a") ||
        onas_ht_add_hierarchy(ht, dirs[KEEP]) ||
        CL_SUCCESS != onas_ht_get(ht, "a", 1, NULL) ||
        CL_SUCCESS != onas_ht_get(ht, "a/sub", strlen("a/sub"), NULL) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, "a", 1, 0) ||
        CL_SUCCESS == onas_ht_get(ht, "a", 1, NULL) ||
        CL_SUCCESS == onas_ht_get(ht, "a/sub", strlen("a/sub"), NULL) ||
        !present(ht, KEEP)) goto out;
    ret = 0;

out:
    if (cwd_fd >= 0) {
        if (fchdir(cwd_fd)) ret = 1;
        close(cwd_fd);
    }
    onas_free_ht(ht);
    if (descendant[0]) rmdir(descendant);
    if (relative[0]) rmdir(relative);
    return ret;
}

/* "./relative" and "relative" name the same directory but are distinct
 * hash keys. Only the former may own the child link under ".". */
static int check_relative_aliases(void)
{
    struct onas_ht *ht       = NULL;
    struct onas_element *dot = NULL;
    struct onas_lnode *child;
    char relative[sizeof(dirs[ROOT]) + 16];
    int cwd_fd = -1, order, count, ret = 1;

    relative[0] = '\0';
    if (snprintf(relative, sizeof(relative), "%s/relative", dirs[ROOT]) >= (int)sizeof(relative) ||
        mkdir(relative, 0700)) goto out;
    cwd_fd = open(".", O_RDONLY | O_DIRECTORY);
    if (cwd_fd < 0 || chdir(dirs[ROOT])) goto out;

    for (order = 0; order < 2; order++) {
        if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE)) goto out;
        if (order == 0) {
            if (onas_ht_add_hierarchy(ht, ".") || onas_ht_add_hierarchy(ht, "relative")) goto out;
        } else {
            if (onas_ht_add_hierarchy(ht, "relative") || onas_ht_add_hierarchy(ht, ".")) goto out;
        }
        if (CL_SUCCESS != onas_ht_get(ht, ".", 1, &dot)) goto out;
        count = 0;
        for (child = dot->data->childhead->next; child != dot->data->childtail; child = child->next) {
            if (!strcmp(child->dirname, "relative")) count++;
        }
        if (count != 1 ||
            CL_SUCCESS != onas_ht_rm_hierarchy(ht, "relative", strlen("relative"), 0) ||
            CL_SUCCESS != onas_ht_get(ht, "./relative", strlen("./relative"), NULL) ||
            CL_SUCCESS != onas_ht_rm_hierarchy(ht, "./relative", strlen("./relative"), 0)) {
            fprintf(stderr, "FAIL: relative aliases left an invalid parent link (order %d)\n", order);
            goto out;
        }
        for (child = dot->data->childhead->next; child != dot->data->childtail; child = child->next) {
            if (!strcmp(child->dirname, "relative")) {
                fprintf(stderr, "FAIL: relative alias link survived removal (order %d)\n", order);
                goto out;
            }
        }
        onas_free_ht(ht);
        ht = NULL;
    }
    ret = 0;

out:
    if (cwd_fd >= 0) {
        if (fchdir(cwd_fd)) ret = 1;
        close(cwd_fd);
    }
    onas_free_ht(ht);
    if (relative[0]) rmdir(relative);
    return ret;
}

/* FTS may chdir into a relative parent during a reused-root traversal. A
 * pruning check must still resolve its children from the original cwd. */
static int check_relative_nested_symlink_root(void)
{
    struct onas_ht *ht = NULL;
    char relative[sizeof(dirs[ROOT]) + 16];
    char nested[sizeof(relative) + 16];
    char link[sizeof(nested) + 16];
    int cwd_fd = -1, ret = 1;

    relative[0] = nested[0] = link[0] = '\0';
    if (snprintf(relative, sizeof(relative), "%s/relative", dirs[ROOT]) >= (int)sizeof(relative) ||
        snprintf(nested, sizeof(nested), "%s/sub", relative) >= (int)sizeof(nested) ||
        snprintf(link, sizeof(link), "%s/link", nested) >= (int)sizeof(link) ||
        mkdir(relative, 0700) || mkdir(nested, 0700) || symlink(dirs[KEEP], link)) goto out;
    cwd_fd = open(".", O_RDONLY | O_DIRECTORY);
    if (cwd_fd < 0 || chdir(dirs[ROOT])) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) ||
        onas_ht_add_hierarchy(ht, "./relative/sub") ||
        onas_ht_add_hierarchy(ht, "./relative/sub/link/") ||
        onas_ht_add_hierarchy(ht, "./relative") ||
        CL_SUCCESS != onas_ht_get(ht, "./relative/sub/link/", strlen("./relative/sub/link/"), NULL)) {
        fprintf(stderr, "FAIL: relative overlapping include lost its symlink root\n");
        goto out;
    }
    ret = 0;

out:
    if (cwd_fd >= 0) {
        if (fchdir(cwd_fd)) ret = 1;
        close(cwd_fd);
    }
    onas_free_ht(ht);
    if (link[0]) unlink(link);
    if (nested[0]) rmdir(nested);
    if (relative[0]) rmdir(relative);
    return ret;
}

static const char *preserved_include_path;

static bool preserve_explicit_include(const char *pathname)
{
    return preserved_include_path && !strcmp(pathname, preserved_include_path);
}

/* A configured trailing-slash root must survive if a directory is replaced
 * by a symlink to that same directory between overlapping startup passes. */
static int check_replaced_trailing_include(void)
{
    struct onas_ht *ht = NULL;
    char include[sizeof(dirs[ROOT]) + 20];
    char moved[sizeof(dirs[ROOT]) + 20];
    char leaf[sizeof(include) + 16];
    char moved_leaf[sizeof(moved) + 16];
    int ret = 1;

    include[0] = moved[0] = leaf[0] = moved_leaf[0] = '\0';
    if (snprintf(include, sizeof(include), "%s/explicit", dirs[ROOT]) >= (int)sizeof(include) ||
        snprintf(moved, sizeof(moved), "%s/moved", dirs[ROOT]) >= (int)sizeof(moved) ||
        snprintf(leaf, sizeof(leaf), "%s/leaf", include) >= (int)sizeof(leaf) ||
        snprintf(moved_leaf, sizeof(moved_leaf), "%s/leaf", moved) >= (int)sizeof(moved_leaf) ||
        mkdir(include, 0700) || mkdir(leaf, 0700)) goto out;
    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, include) ||
        rename(include, moved) || symlink(moved, include)) goto out;
    preserved_include_path = include;
    if (onas_ht_add_hierarchy_preserving_includes(ht, dirs[ROOT], preserve_explicit_include) ||
        CL_SUCCESS != onas_ht_get(ht, include, strlen(include), NULL) ||
        CL_SUCCESS != onas_ht_get(ht, leaf, strlen(leaf), NULL)) {
        fprintf(stderr, "FAIL: startup pruning lost a trailing-slash include\n");
        goto out;
    }
    ret = 0;

out:
    preserved_include_path = NULL;
    onas_free_ht(ht);
    if (leaf[0]) rmdir(leaf);
    if (moved_leaf[0]) rmdir(moved_leaf);
    if (include[0]) unlink(include);
    if (moved[0]) rmdir(moved);
    if (include[0]) rmdir(include);
    return ret;
}

int main(void)
{
    static const char *suffixes[NDIRS] = {
        "", "/keep", "/excluded", "/excluded/sub", "/excluded/sub/deeper", "/excluded/other"};
    const char *tmpdir = getenv("TMPDIR");
    char root[512];
    int len;
    int ret = 1;
    int d;

    if (NULL == tmpdir || '\0' == tmpdir[0]) tmpdir = "/tmp";
    len = snprintf(root, sizeof(root), "%s/clamav-onacc-ddd-XXXXXX", tmpdir);
    if (len < 0 || (size_t)len >= sizeof(root) - 32) {
        fprintf(stderr, "FAIL: test temporary directory path is too long\n");
        return 1;
    }
    if (NULL == mkdtemp(root)) {
        perror("mkdtemp");
        return 1;
    }
    for (d = ROOT; d < NDIRS; d++) {
        len = snprintf(dirs[d], sizeof(dirs[d]), "%s%s", root, suffixes[d]);
        if (len < 0 || (size_t)len >= sizeof(dirs[d])) {
            fprintf(stderr, "FAIL: test directory path is too long\n");
            goto out;
        }
    }

    for (d = KEEP; d < NDIRS; d++) {
        if (mkdir(dirs[d], 0700)) {
            perror(dirs[d]);
            goto out;
        }
    }

    ret = check_rm_subtree();
    ret |= check_rm_top();
    ret |= check_cross_device_links();
    ret |= check_trailing_slash_root();
    ret |= check_nested_trailing_root();
    ret |= check_overlapping_roots();
    ret |= check_overlapping_root_new_child();
    ret |= check_overlapping_root_removed_child();
    ret |= check_runtime_pruning_callback();
    ret |= check_runtime_reuses_filtered_root();
    ret |= check_nested_symlink_root();
    ret |= check_doubled_separator_symlink_root();
    ret |= check_dual_parent_spelling_removal();
    ret |= check_recursive_alias_detachment();
    ret |= check_detached_include_survives_ancestor_removal();
    ret |= check_detached_nested_include_survives_parent_removal();
    ret |= check_relative_root();
    ret |= check_one_character_relative_root();
    ret |= check_relative_aliases();
    ret |= check_relative_nested_symlink_root();
    ret |= check_replaced_trailing_include();
    if (0 == ret) printf("PASS: clamonacc DDD hierarchy removal\n");

out:
    for (d = NDIRS - 1; d >= 0; d--) {
        rmdir(dirs[d]);
    }
    return ret;
}
