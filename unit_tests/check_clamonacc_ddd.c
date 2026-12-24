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

/* FTS can visit a child after its parent's child-list snapshot. Removing
 * that indexed child must still succeed when the parent has no link to it. */
static int check_rm_unlinked_child(void)
{
    struct onas_ht *ht          = NULL;
    struct onas_element *parent = NULL;
    int ret                     = 1;

    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        CL_SUCCESS != onas_ht_get(ht, dirs[EXCLUDED], strlen(dirs[EXCLUDED]), &parent) ||
        CL_SUCCESS != onas_rm_listnode(parent->data->childhead, "sub")) goto out;

    if (CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[SUB], strlen(dirs[SUB]), 0) ||
        present(ht, SUB) || present(ht, DEEPER) || !present(ht, EXCLUDED) ||
        !present(ht, OTHER)) {
        fprintf(stderr, "FAIL: could not remove indexed child without a parent link\n");
        goto out;
    }
    ret = 0;
out:
    onas_free_ht(ht);
    return ret;
}

/* A rename-over destination is removed and then indexed again. The parent
 * link and descendant entries must reflect only the replacement hierarchy. */
static int check_replace_child(void)
{
    struct onas_ht *ht = NULL;
    int ret            = 1;

    if (onas_ht_init(&ht, ONAS_DEFAULT_HT_SIZE) || onas_ht_add_hierarchy(ht, dirs[ROOT]) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[EXCLUDED], strlen(dirs[EXCLUDED]), 0) ||
        onas_ht_add_hierarchy(ht, dirs[EXCLUDED])) goto out;
    if (!has_child(ht, ROOT, "excluded") || !present(ht, SUB) || !present(ht, DEEPER) ||
        CL_SUCCESS != onas_ht_rm_hierarchy(ht, dirs[EXCLUDED], strlen(dirs[EXCLUDED]), 0) ||
        has_child(ht, ROOT, "excluded") || present(ht, EXCLUDED) || present(ht, SUB) ||
        present(ht, DEEPER)) {
        fprintf(stderr, "FAIL: replacement directory left inconsistent hierarchy links\n");
        goto out;
    }
    ret = 0;
out:
    onas_free_ht(ht);
    return ret;
}

int main(void)
{
    char root[256];
    const char *tmpdir = getenv("TMPDIR");
    int ret            = 1;
    int d;

    if (NULL == tmpdir || '\0' == tmpdir[0]) tmpdir = "/tmp";
    if (snprintf(root, sizeof(root), "%s/clamav-onacc-ddd-XXXXXX", tmpdir) >= (int)sizeof(root)) {
        fprintf(stderr, "FAIL: temporary directory path is too long\n");
        return 1;
    }
    if (NULL == mkdtemp(root)) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(dirs[ROOT], sizeof(dirs[ROOT]), "%s", root);
    snprintf(dirs[KEEP], sizeof(dirs[KEEP]), "%s/keep", root);
    snprintf(dirs[EXCLUDED], sizeof(dirs[EXCLUDED]), "%s/excluded", root);
    snprintf(dirs[SUB], sizeof(dirs[SUB]), "%s/excluded/sub", root);
    snprintf(dirs[DEEPER], sizeof(dirs[DEEPER]), "%s/excluded/sub/deeper", root);
    snprintf(dirs[OTHER], sizeof(dirs[OTHER]), "%s/excluded/other", root);

    for (d = KEEP; d < NDIRS; d++) {
        if (mkdir(dirs[d], 0700)) {
            perror(dirs[d]);
            goto out;
        }
    }

    ret = check_rm_subtree();
    ret |= check_rm_top();
    ret |= check_rm_unlinked_child();
    ret |= check_replace_child();
    if (0 == ret) printf("PASS: clamonacc DDD hierarchy removal\n");

out:
    for (d = NDIRS - 1; d >= 0; d--) {
        rmdir(dirs[d]);
    }
    return ret;
}
