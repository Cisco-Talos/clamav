/*
 * Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Scan CAB and CHM members extracted by the Rust archive parsers.
 */

#ifdef HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "clamav.h"
#include "fmap.h"
#include "others.h"
#include "scanners.h"
#include "clamav_rust.h"

struct microsoft_archive_scan {
    cli_ctx *ctx;
    int fd;
    char *path;
    char *name;
    size_t position;
    uint32_t metadata_index;
    uint64_t written;
};

/** Release one scanner-owned temporary file and its member name. */
static cl_error_t microsoft_archive_cleanup(struct microsoft_archive_scan *scan)
{
    cl_error_t status = CL_SUCCESS;

    if (scan->fd >= 0) {
        close(scan->fd);
        scan->fd = -1;
    }
    if (scan->path != NULL) {
        if (!scan->ctx->engine->keeptmp && cli_unlink(scan->path) != CL_SUCCESS) {
            status = CL_EUNLINK;
        }
        free(scan->path);
        scan->path = NULL;
    }
    free(scan->name);
    scan->name = NULL;
    scan->written = 0;
    return status;
}

/** Copy a length-delimited archive name for the existing C scanner APIs. */
static char *microsoft_archive_copy_name(const uint8_t *name, size_t length)
{
    char *copy;

    if (name == NULL || length == SIZE_MAX) {
        return NULL;
    }
    copy = malloc(length + 1);
    if (copy != NULL) {
        memcpy(copy, name, length);
        copy[length] = '\0';
    }
    return copy;
}

static cl_error_t microsoft_archive_metadata(void *context, size_t position,
                                              const uint8_t *name, size_t length,
                                              uint64_t declared_size)
{
    struct microsoft_archive_scan *scan = context;
    cl_error_t status;
    char *filename;
    size_t size;

    (void)position;
    status = cli_checktimelimit(scan->ctx);
    if (status != CL_SUCCESS) {
        return status;
    }
    filename = microsoft_archive_copy_name(name, length);
    if (filename == NULL) {
        return CL_EMEM;
    }
    size = declared_size > SIZE_MAX ? SIZE_MAX : (size_t)declared_size;
    status = cli_matchmeta(scan->ctx, filename, 0, size, 0, scan->metadata_index, 0);
    if (scan->metadata_index != UINT32_MAX) {
        scan->metadata_index++;
    }
    free(filename);
    return status;
}

static cl_error_t microsoft_archive_begin(void *context, size_t position,
                                           const uint8_t *name, size_t length,
                                           uint64_t expected_length)
{
    struct microsoft_archive_scan *scan = context;
    cl_error_t status;

    (void)expected_length;
    if (scan->fd >= 0 || scan->path != NULL || scan->name != NULL) {
        return CL_ESTATE;
    }
    status = cli_checklimits("Microsoft archive", scan->ctx, 0, 0, 0);
    if (status != CL_SUCCESS) {
        if (status == CL_EMAXSIZE || status == CL_EMAXFILES) {
            scan->ctx->fmap->dont_cache_flag = true;
        }
        return status;
    }
    scan->name = microsoft_archive_copy_name(name, length);
    if (scan->name == NULL) {
        return CL_EMEM;
    }
    scan->position = position;
    status = cli_gentempfd(scan->ctx->this_layer_tmpdir, &scan->path, &scan->fd);
    if (status != CL_SUCCESS) {
        (void)microsoft_archive_cleanup(scan);
    }
    return status;
}

static cl_error_t microsoft_archive_write(void *context, const uint8_t *bytes, size_t length)
{
    struct microsoft_archive_scan *scan = context;
    cl_error_t status;
    size_t allowed = length;

    if (scan->fd < 0 || (bytes == NULL && length != 0)) {
        return CL_EARG;
    }
    if (length > UINT64_MAX - scan->written) {
        return CL_EMAXSIZE;
    }
    status = cli_checklimits("Microsoft archive", scan->ctx, scan->written + length, 0, 0);
    if (status == CL_EMAXSIZE) {
        uint64_t remaining;

        /* Keep the largest permitted prefix for a partial nested scan. */
        if (scan->ctx->engine->maxfilesize != 0) {
            remaining = scan->written < scan->ctx->engine->maxfilesize ?
                            scan->ctx->engine->maxfilesize - scan->written : 0;
            if (remaining < allowed) {
                allowed = (size_t)remaining;
            }
        }
        if (scan->ctx->engine->maxscansize != 0) {
            remaining = scan->ctx->scansize < scan->ctx->engine->maxscansize ?
                            scan->ctx->engine->maxscansize - scan->ctx->scansize : 0;
            remaining = scan->written < remaining ? remaining - scan->written : 0;
            if (remaining < allowed) {
                allowed = (size_t)remaining;
            }
        }
        scan->ctx->fmap->dont_cache_flag = true;
    } else if (status != CL_SUCCESS) {
        if (status == CL_EMAXFILES) {
            scan->ctx->fmap->dont_cache_flag = true;
        }
        return status;
    }
    if (allowed != 0 && cli_writen(scan->fd, bytes, allowed) != allowed) {
        return CL_EWRITE;
    }
    scan->written += allowed;
    return status;
}

static cl_error_t microsoft_archive_discard(void *context, size_t position)
{
    struct microsoft_archive_scan *scan = context;
    if (scan->fd < 0 || scan->position != position) {
        return CL_ESTATE;
    }
    return microsoft_archive_cleanup(scan);
}

static cl_error_t microsoft_archive_finish(void *context, size_t position,
                                            uint64_t length, bool complete)
{
    struct microsoft_archive_scan *scan = context;
    cl_error_t status;
    cl_error_t cleanup_status;

    if (scan->fd < 0 || scan->position != position || scan->written != length) {
        return CL_ESTATE;
    }
    if (!complete) {
        scan->ctx->fmap->dont_cache_flag = true;
    }
    if (lseek(scan->fd, 0, SEEK_SET) == -1) {
        status = CL_ESEEK;
    } else {
        status = cli_magic_scan_desc(scan->fd, scan->path, scan->ctx, scan->name,
                                     LAYER_ATTRIBUTES_NONE);
    }
    cleanup_status = microsoft_archive_cleanup(scan);
    return status != CL_SUCCESS ? status : cleanup_status;
}

/** Record an incomplete archive scan and prevent a clean-cache entry. */
static void microsoft_archive_limit(void *context, uint32_t kind)
{
    struct microsoft_archive_scan *scan = context;
    char *name;

    switch (kind) {
        case 1:
            name = "Heuristics.Limits.Exceeded.MaxFileSize";
            break;
        case 2:
            name = "Heuristics.Limits.Exceeded.MaxScanSize";
            break;
        case 3:
            name = "Heuristics.Limits.Exceeded.MaxFiles";
            break;
        default:
            name = "Heuristics.Limits.Exceeded.MicrosoftArchiveWork";
            break;
    }
    scan->ctx->fmap->dont_cache_flag = true;
    cli_append_potentially_unwanted_if_heur_exceedsmax(scan->ctx, name);
}

/** Do not cache a clean verdict for an incompletely parsed archive. */
static void microsoft_archive_incomplete(void *context)
{
    struct microsoft_archive_scan *scan = context;
    scan->ctx->fmap->dont_cache_flag = true;
}

/** Scan the members of a Microsoft archive with scanner-derived budgets. */
static cl_error_t microsoft_archive_scan(cli_ctx *ctx, size_t offset, bool cab)
{
    struct microsoft_archive_scan scan = {0};
    struct ArchiveStreamCallbacks callbacks = {0};
    struct ArchiveScanLimits limits = {0};
    cl_error_t status;
    cl_error_t cleanup_status;

    if (ctx == NULL || ctx->engine == NULL || ctx->fmap == NULL) {
        return CL_EARG;
    }
    scan.ctx = ctx;
    scan.fd = -1;
    callbacks.context = &scan;
    callbacks.metadata = microsoft_archive_metadata;
    callbacks.begin = microsoft_archive_begin;
    callbacks.write = microsoft_archive_write;
    callbacks.discard = microsoft_archive_discard;
    callbacks.finish = microsoft_archive_finish;
    callbacks.limit = microsoft_archive_limit;
    callbacks.incomplete = microsoft_archive_incomplete;
    limits.child_size = ctx->engine->maxfilesize == 0 ? UINT64_MAX : ctx->engine->maxfilesize;
    limits.total_size = ctx->engine->maxscansize == 0 ? UINT64_MAX :
        (ctx->scansize >= ctx->engine->maxscansize ? 0 : ctx->engine->maxscansize - ctx->scansize);
    limits.children = ctx->engine->maxfiles == 0 ? SIZE_MAX :
        (ctx->scannedfiles >= ctx->engine->maxfiles ? 0 : ctx->engine->maxfiles - ctx->scannedfiles);
    /* Each selected member may require decoding a whole frame around it. */
    {
        uint64_t frames = limits.children < 1024 ? limits.children : 1024;
        uint64_t overhead = frames * 32768;
        limits.decoded_work = limits.total_size > UINT64_MAX - overhead ? UINT64_MAX :
                              limits.total_size + overhead;
    }
    limits.compressed_frame_input = 64 * 1024;

    status = cab ? cli_rust_scan_cab(ctx->fmap, ctx, offset, &limits, &callbacks) :
                   cli_rust_scan_chm(ctx->fmap, ctx, &limits, &callbacks);
    if (status != CL_SUCCESS) {
        ctx->fmap->dont_cache_flag = true;
    }
    if (status == CL_EMAXSIZE && scan.fd >= 0 && scan.written != 0) {
        cl_error_t partial_status = microsoft_archive_finish(&scan, scan.position, scan.written, false);
        if (partial_status != CL_SUCCESS) {
            status = partial_status;
        }
    }
    cleanup_status = microsoft_archive_cleanup(&scan);
    return status != CL_SUCCESS ? status : cleanup_status;
}

cl_error_t cli_mscab_header_check(cli_ctx *ctx, size_t offset, size_t *size)
{
    if (ctx == NULL || size == NULL) {
        return CL_EARG;
    }
    return cli_rust_cab_size(ctx->fmap, ctx, offset, size);
}

cl_error_t cli_scanmscab(cli_ctx *ctx, size_t offset)
{
    return microsoft_archive_scan(ctx, offset, true);
}

cl_error_t cli_scanmschm(cli_ctx *ctx)
{
    return microsoft_archive_scan(ctx, 0, false);
}
