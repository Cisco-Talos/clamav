/*
 *  Optional Hyperscan / Vectorscan pre-filter for body-based signatures.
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

#ifndef __MATCHER_HS_H
#define __MATCHER_HS_H

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#ifdef HAVE_VECTORSCAN

#include "clamav.h"
#include "matcher.h"

/** The AC matcher must be run on the buffer. */
#define CLI_HS_NEED_AC 0x1
/** The BM matcher must be run on the buffer. */
#define CLI_HS_NEED_BM 0x2

/**
 * @brief Result of cli_hs_prefilter() for one buffer.
 *
 * Must be released with cli_hs_release() once the AC matcher is done with it.
 */
struct cli_hs_result {
    /** CLI_HS_NEED_* flags of the matchers that must run on the buffer. */
    unsigned int need;
    /** If CLI_HS_NEED_AC is set: number of ranges for cli_ac_scanbuff_ranges(),
     *  or 0 to run cli_ac_scanbuff() on the whole buffer. */
    uint32_t nranges;
    /** The ranges, sorted and disjoint. */
    struct cli_ac_range *ranges;
    /** Private: scratch space and range storage checked out of the pool. */
    const struct cli_matcher *root;
    void *job;
};

/**
 * @brief Build the pre-filter databases for every matcher root of the engine.
 *
 * Called from cl_engine_compile() after the AC tries have been built.
 * Failure to build a database for a root is not fatal: that root is simply
 * scanned without the pre-filter.
 *
 * @param engine    The engine.
 * @return cl_error_t CL_SUCCESS, or CL_EMEM.
 */
cl_error_t cli_hs_build(struct cl_engine *engine);

/**
 * @brief Free all pre-filter databases and scratch space of the engine.
 *
 * @param engine    The engine.
 */
void cli_hs_free(struct cl_engine *engine);

/**
 * @brief Decide which matchers of a root must run on a buffer, and where.
 *
 * A matcher whose CLI_HS_NEED_* flag is not set in result->need is guaranteed
 * not to report anything nor to change any match state for this buffer, and
 * cli_ac_scanbuff_ranges() with the returned ranges behaves exactly like
 * cli_ac_scanbuff() on the whole buffer (see matcher-hs.c). On any error,
 * everything must run on the whole buffer.
 *
 * @param root      The matcher root.
 * @param buffer    The buffer that will be given to the AC and BM matchers.
 * @param length    Length of the buffer.
 * @param offset    Offset of the buffer within the file.
 * @param[in,out] backoff Per-file state: number of upcoming buffers for which
 *                  the pre-filter is not worth running (initially 0).
 * @param[out] result The result, to release with cli_hs_release().
 */
void cli_hs_prefilter(const struct cli_matcher *root, const unsigned char *buffer, uint32_t length, uint32_t offset, uint32_t *backoff, struct cli_hs_result *result);

/**
 * @brief Give back what cli_hs_prefilter() checked out. Safe to call more than once.
 *
 * @param result    The result of cli_hs_prefilter().
 */
void cli_hs_release(struct cli_hs_result *result);

/**
 * @brief Adjust AC ranges after the first `pos` bytes of the buffer were cut off.
 *
 * @param ranges    The ranges, modified in place.
 * @param nranges   Number of ranges.
 * @param pos       Number of bytes cut from the start of the buffer.
 * @return uint32_t The new number of ranges (may be 0).
 */
uint32_t cli_hs_ranges_shift(struct cli_ac_range *ranges, uint32_t nranges, uint32_t pos);

#endif /* HAVE_VECTORSCAN */

#endif /* __MATCHER_HS_H */
