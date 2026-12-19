/*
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

/*
 * Static approximate-membership filter ("binary fuse filter", 3-wise, 8-bit
 * fingerprints) as described in:
 *
 *   T. M. Graf, D. Lemire, "Binary Fuse Filters: Fast and Smaller Than Xor
 *   Filters", ACM Journal of Experimental Algorithmics 27 (2022),
 *   https://doi.org/10.1145/3510449
 *
 * This is an independent implementation written for ClamAV. It never reports
 * a false negative for a key that was present at construction time; a key
 * that was not present is reported as present with probability ~1/256.
 * It uses about 9 bits per key for large key sets.
 */

#ifndef __FUSEFILTER_H
#define __FUSEFILTER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "clamav.h"

struct cli_fuse8 {
    uint64_t seed;
    uint32_t segment_length;
    uint32_t segment_length_mask;
    uint32_t segment_count_length;
    uint32_t array_length;
    uint8_t *fingerprints;
    bool empty; /* built from zero keys */
};

/**
 * @brief Callback returning the seeded 64-bit hash of key number `idx`.
 *
 * Keys must be distinct, and the hash must change with the seed so that a
 * retry with a new seed can succeed.
 */
typedef uint64_t (*cli_fuse8_key_cb)(void *ctx, size_t idx, uint64_t seed);

/**
 * @brief Build a filter over `nkeys` keys produced by `key_cb`.
 *
 * @return CL_SUCCESS, CL_EMEM, or CL_EARG if no working seed was found
 *         (practically impossible for distinct keys; the caller may then
 *         simply run without a filter).
 */
cl_error_t cli_fuse8_build(struct cli_fuse8 *filter, size_t nkeys, cli_fuse8_key_cb key_cb, void *ctx);

/**
 * @brief Test a key hash (computed with filter->seed) for membership.
 */
bool cli_fuse8_contain(const struct cli_fuse8 *filter, uint64_t hash);

/**
 * @brief Size of the fingerprint array in bytes.
 */
size_t cli_fuse8_size(const struct cli_fuse8 *filter);

void cli_fuse8_free(struct cli_fuse8 *filter);

/**
 * @brief 64-bit finalizer (from MurmurHash3's fmix64, public domain), exported
 * so that callers can derive seeded key hashes the same way.
 */
static inline uint64_t cli_fuse8_mix(uint64_t h)
{
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    h *= UINT64_C(0xc4ceb9fe1a85ec53);
    h ^= h >> 33;
    return h;
}

#endif
