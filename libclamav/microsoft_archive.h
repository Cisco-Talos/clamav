/* Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
 * SPDX-License-Identifier: GPL-2.0-only
 */

#ifndef CLAMAV_MICROSOFT_ARCHIVE_H
#define CLAMAV_MICROSOFT_ARCHIVE_H

/** Validate an embedded CAB and return its size. */
cl_error_t cli_mscab_header_check(cli_ctx *ctx, size_t offset, size_t *size);

/** Extract and scan CAB and CHM members. */
cl_error_t cli_scanmscab(cli_ctx *ctx, size_t offset);
cl_error_t cli_scanmschm(cli_ctx *ctx);

#endif
