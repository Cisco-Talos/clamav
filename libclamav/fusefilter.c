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
 * Binary fuse filter (3-wise, 8-bit fingerprints). See fusefilter.h for the
 * reference to the published algorithm.
 *
 * Every key maps to three slots, one in each of three consecutive segments of
 * a fingerprint array. Construction "peels" the 3-hypergraph formed by the
 * keys: a slot used by exactly one remaining key fixes that key's fingerprint
 * last. Assigning fingerprints in reverse peeling order then makes the XOR of
 * a key's three slots equal its 8-bit fingerprint.
 *
 * To keep the transient memory low, the construction stores key indices
 * (uint32_t) rather than 64-bit hashes and recomputes a key's hash from its
 * index through the callback when needed (~15 bytes per key while building).
 */

#include <math.h>
#include <stdlib.h>
#include <string.h>

#include "fusefilter.h"
#include "others.h"

#define FUSE_ARITY 3
#define FUSE_MAX_TRIES 64
#define FUSE_MAX_SEGMENT_LENGTH 262144

static uint32_t fuse_segment_length(size_t n)
{
    double l;
    if (n <= 1)
        return 4;
    l = floor(log((double)n) / log(3.33) + 2.25);
    if (l < 2)
        l = 2;
    if (l > 18)
        l = 18;
    return (uint32_t)1 << (uint32_t)l;
}

static double fuse_size_factor(size_t n)
{
    double f;
    if (n <= 1)
        return 2.0;
    f = 0.875 + 0.25 * log(1000000.0) / log((double)n);
    return f < 1.125 ? 1.125 : f;
}

static inline void fuse_positions(const struct cli_fuse8 *f, uint64_t hash, uint32_t pos[FUSE_ARITY])
{
    uint64_t h2 = cli_fuse8_mix(hash);
    uint32_t h0 = (uint32_t)(((hash >> 32) * (uint64_t)f->segment_count_length) >> 32);

    pos[0] = h0;
    pos[1] = (h0 + f->segment_length) ^ ((uint32_t)h2 & f->segment_length_mask);
    pos[2] = (h0 + 2 * f->segment_length) ^ ((uint32_t)(h2 >> 32) & f->segment_length_mask);
}

static inline uint8_t fuse_fingerprint(uint64_t hash)
{
    return (uint8_t)(hash ^ (hash >> 8));
}

static uint64_t fuse_next_seed(uint64_t *state)
{
    /* splitmix64 step */
    uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
    z          = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z          = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

cl_error_t cli_fuse8_build(struct cli_fuse8 *f, size_t nkeys, cli_fuse8_key_cb key_cb, void *ctx)
{
    cl_error_t status   = CL_EMEM;
    uint8_t *t2count    = NULL; /* (count << 2) | xor of the slot's position number (0..2) */
    uint32_t *t2idx     = NULL; /* xor of the key indices using the slot */
    uint32_t *queue     = NULL;
    uint32_t *order_idx = NULL;
    uint8_t *order_pos  = NULL;
    uint64_t seed_state = UINT64_C(0x6a09e667f3bcc909);
    uint32_t segment_count, capacity;
    size_t i;
    int tries;

    memset(f, 0, sizeof(*f));
    if (!key_cb || nkeys > UINT32_MAX / 2)
        return CL_EARG;
    if (nkeys == 0) {
        f->empty = true; /* nothing is a member */
        return CL_SUCCESS;
    }

    f->segment_length = fuse_segment_length(nkeys);
    if (f->segment_length > FUSE_MAX_SEGMENT_LENGTH)
        f->segment_length = FUSE_MAX_SEGMENT_LENGTH;
    f->segment_length_mask  = f->segment_length - 1;
    capacity                = (uint32_t)(nkeys * fuse_size_factor(nkeys) + 0.5);
    segment_count           = (capacity + f->segment_length - 1) / f->segment_length;
    segment_count           = segment_count <= FUSE_ARITY - 1 ? 1 : segment_count - (FUSE_ARITY - 1);
    f->array_length         = (segment_count + FUSE_ARITY - 1) * f->segment_length;
    f->segment_count_length = segment_count * f->segment_length;

    f->fingerprints = cli_max_calloc(f->array_length, 1);
    t2count         = cli_max_malloc(f->array_length);
    t2idx           = cli_max_malloc((size_t)f->array_length * sizeof(uint32_t));
    queue           = cli_max_malloc((size_t)f->array_length * sizeof(uint32_t));
    order_idx       = cli_max_malloc(nkeys * sizeof(uint32_t));
    order_pos       = cli_max_malloc(nkeys);
    if (!f->fingerprints || !t2count || !t2idx || !queue || !order_idx || !order_pos)
        goto done;

    status = CL_EARG;
    for (tries = 0; tries < FUSE_MAX_TRIES; tries++) {
        size_t qhead = 0, qtail = 0, stacked = 0;
        bool overflow = false;
        uint32_t pos[FUSE_ARITY];
        uint64_t hash;
        uint32_t p;
        int j;

        f->seed = fuse_next_seed(&seed_state);
        memset(t2count, 0, f->array_length);
        memset(t2idx, 0, (size_t)f->array_length * sizeof(uint32_t));

        for (i = 0; i < nkeys && !overflow; i++) {
            hash = key_cb(ctx, i, f->seed);
            fuse_positions(f, hash, pos);
            for (j = 0; j < FUSE_ARITY; j++) {
                if (t2count[pos[j]] >= 0xfc) {
                    overflow = true; /* more than 62 keys on one slot: pick another seed */
                    break;
                }
                t2count[pos[j]] = (uint8_t)((t2count[pos[j]] + 4) ^ j);
                t2idx[pos[j]] ^= (uint32_t)i;
            }
        }
        if (overflow)
            continue;

        for (p = 0; p < f->array_length; p++)
            if ((t2count[p] >> 2) == 1)
                queue[qtail++] = p;

        while (qhead < qtail) {
            uint32_t slot = queue[qhead++];
            uint32_t idx;
            int which;

            if ((t2count[slot] >> 2) != 1)
                continue; /* already peeled through another slot */

            idx   = t2idx[slot];
            which = t2count[slot] & 3;
            hash  = key_cb(ctx, idx, f->seed);
            fuse_positions(f, hash, pos);

            order_idx[stacked] = idx;
            order_pos[stacked] = (uint8_t)which;
            stacked++;

            for (j = 0; j < FUSE_ARITY; j++) {
                uint32_t q = pos[j];
                t2count[q] = (uint8_t)((t2count[q] - 4) ^ j);
                t2idx[q] ^= idx;
                if (j != which && (t2count[q] >> 2) == 1)
                    queue[qtail++] = q;
            }
        }

        if (stacked == nkeys) {
            /* assign in reverse peeling order */
            while (stacked--) {
                uint32_t idx = order_idx[stacked];
                int which    = order_pos[stacked];
                hash         = key_cb(ctx, idx, f->seed);
                fuse_positions(f, hash, pos);
                f->fingerprints[pos[which]] = (uint8_t)(fuse_fingerprint(hash) ^
                                                        f->fingerprints[pos[(which + 1) % 3]] ^
                                                        f->fingerprints[pos[(which + 2) % 3]]);
            }
            status = CL_SUCCESS;
            break;
        }
        memset(f->fingerprints, 0, f->array_length);
    }

done:
    free(t2count);
    free(t2idx);
    free(queue);
    free(order_idx);
    free(order_pos);
    if (status != CL_SUCCESS) {
        free(f->fingerprints);
        memset(f, 0, sizeof(*f));
    }
    return status;
}

bool cli_fuse8_contain(const struct cli_fuse8 *f, uint64_t hash)
{
    uint32_t pos[FUSE_ARITY];

    if (f->empty)
        return false;
    if (!f->fingerprints)
        return true; /* no filter: everything may be present */

    fuse_positions(f, hash, pos);
    return fuse_fingerprint(hash) == (uint8_t)(f->fingerprints[pos[0]] ^ f->fingerprints[pos[1]] ^ f->fingerprints[pos[2]]);
}

size_t cli_fuse8_size(const struct cli_fuse8 *f)
{
    return f->fingerprints ? f->array_length : 0;
}

void cli_fuse8_free(struct cli_fuse8 *f)
{
    free(f->fingerprints);
    memset(f, 0, sizeof(*f));
}
