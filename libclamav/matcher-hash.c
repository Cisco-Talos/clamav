/*
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2010-2013 Sourcefire, Inc.
 *
 *  Authors: aCaB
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

#include <errno.h>
#include <string.h>
#include <stdlib.h>

#include "matcher.h"
#include "others.h"
#include "str.h"
#include "fusefilter.h"

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif
#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
#include <sys/mman.h>
#endif

const char *cli_hash_name(cli_hash_type_t type)
{
    switch (type) {
        case CLI_HASH_MD5:
            return "md5";
        case CLI_HASH_SHA1:
            return "sha1";
        case CLI_HASH_SHA2_256:
            return "sha2-256";
        case CLI_HASH_SHA2_384:
            return "sha2-384";
        case CLI_HASH_SHA2_512:
            return "sha2-512";
        default:
            return "unknown";
    }
}

const char *to_openssl_alg(const char *alg) {
    cl_error_t ret;
    cli_hash_type_t type;

    ret = cli_hash_type_from_name(alg, &type);
    if (CL_SUCCESS != ret) {
        cli_dbgmsg("to_openssl_alg: unknown hash type %s\n", alg);
        return NULL;
    }

    switch (type) {
        case CLI_HASH_MD5:
            return "md5";
        case CLI_HASH_SHA1:
            return "sha1";
#if OPENSSL_VERSION_MAJOR >= 3
        case CLI_HASH_SHA2_256:
            return "sha2-256";
        case CLI_HASH_SHA2_384:
            return "sha2-384";
        case CLI_HASH_SHA2_512:
            return "sha2-512";
#else
        case CLI_HASH_SHA2_256:
            return "sha256";
        case CLI_HASH_SHA2_384:
            return "sha384";
        case CLI_HASH_SHA2_512:
            return "sha512";
#endif
        default:
            cli_dbgmsg("to_openssl_alg: unknown hash type %d\n", type);
            return NULL; // Unsupported hash type
    }
}

size_t cli_hash_len(cli_hash_type_t type)
{
    switch (type) {
        case CLI_HASH_MD5:
            return MD5_HASH_SIZE;
        case CLI_HASH_SHA1:
            return SHA1_HASH_SIZE;
        case CLI_HASH_SHA2_256:
            return SHA256_HASH_SIZE;
        case CLI_HASH_SHA2_384:
            return SHA384_HASH_SIZE;
        case CLI_HASH_SHA2_512:
            return SHA512_HASH_SIZE;
        default:
            return 0; // Invalid type
    }
}

cl_error_t cli_hash_type_from_name(const char *name, cli_hash_type_t *type_out)
{
    if (!name || !type_out) {
        return CL_ENULLARG;
    }

    if (strcasecmp(name, "md5") == 0) {
        *type_out = CLI_HASH_MD5;
    } else if (strcasecmp(name, "sha1") == 0) {
        *type_out = CLI_HASH_SHA1;
    } else if ((strcasecmp(name, "sha2-256") == 0) || (strcasecmp(name, "sha256") == 0)) {
        *type_out = CLI_HASH_SHA2_256;
    } else if ((strcasecmp(name, "sha2-384") == 0) || (strcasecmp(name, "sha384") == 0)) {
        *type_out = CLI_HASH_SHA2_384;
    } else if ((strcasecmp(name, "sha2-512") == 0) || (strcasecmp(name, "sha512") == 0)) {
        *type_out = CLI_HASH_SHA2_512;
    } else {
        return CL_EARG; // Unknown hash type name
    }

    return CL_SUCCESS;
}

cl_error_t hm_addhash_str(struct cl_engine *engine, hash_purpose_t purpose, const char *strhash, uint32_t size, const char *virusname)
{
    cli_hash_type_t type;
    char binhash[SHA256_HASH_SIZE];
    size_t hlen;

    if (!engine || !strhash) {
        cli_errmsg("hm_addhash_str: NULL engine or hash\n");
        return CL_ENULLARG;
    }

    /* size 0 here is now a wildcard size match */
    if (size == (uint32_t)-1) {
        cli_errmsg("hm_addhash_str: null or invalid size (%u)\n", size);
        return CL_EARG;
    }

    hlen = strlen(strhash);
    switch (hlen) {
        case (MD5_HASH_SIZE * 2):
            type = CLI_HASH_MD5;
            break;
        case (SHA1_HASH_SIZE * 2):
            type = CLI_HASH_SHA1;
            break;
        case (SHA256_HASH_SIZE * 2):
            type = CLI_HASH_SHA2_256;
            break;
        default:
            cli_errmsg("hm_addhash_str: invalid hash %s -- FIXME!\n", strhash);
            return CL_EARG;
    }

    if (cli_hex2str_to(strhash, (char *)binhash, hlen)) {
        cli_errmsg("hm_addhash_str: invalid hash %s\n", strhash);
        return CL_EARG;
    }

    return hm_addhash_bin(engine, purpose, binhash, type, size, virusname);
}

/*
 * Hash signature store
 * --------------------
 *
 * All hashes of one cli_matcher (hm_hdb, hm_mdb, hm_imp, hm_fp) live in one
 * struct cli_hm_store:
 *
 *  - one packed array of fixed-size records per hash type:
 *        uint32_t size;   file / section size, 0 = wildcard ("*")
 *        uint32_t name;   offset of the signature name in the name arena
 *        uint8_t  digest[cli_hash_len(type)];
 *    sorted by size, and within one size in the order the previous
 *    per-size arrays were sorted in (same algorithm, same tie handling), so
 *    lookups return exactly the same signature names as before, even for
 *    duplicate hashes;
 *  - per hash type, a sorted array of the distinct sizes with the index of
 *    their first record, with a small filter in front of it, for
 *    cli_hm_have_size() and to find a size group;
 *  - one name arena holding all NUL-terminated signature names;
 *  - a binary fuse filter over (type, size, digest) of every record, which
 *    answers "certainly not present" for ~99.6% of the hashes of clean
 *    files without touching the tables.
 *
 * By default the tables and the arena are plain heap allocations. With
 * CL_ENGINE_HASH_STORE_MMAP they are written to an unlinked, owner-only
 * temporary file and mapped read-only, so that only the filter and the pages
 * touched by lookups need to stay resident.
 *
 * Records are appended while the databases load and are sorted once, by
 * hm_flush(), when the engine is compiled.
 */

#define HM_REC_HDR 8u                    /* size + name offset */
#define HM_NAME_NULL ((uint32_t)1 << 31) /* record has no name (e.g. trusted certificate hashes) */
#define HM_NAME_MAX (HM_NAME_NULL - 1)
#define HM_FILE_BUFSIZE (64 * 1024)
#define HM_FILTER_KEYS (256 * 1024) /* target number of keys per filter */

struct cli_hm_table {
    uint8_t *recs;
    size_t count;
    size_t capacity;
    size_t nwild;
    uint32_t *gsize;  /* distinct sizes, ascending (always in memory) */
    uint32_t *gstart; /* records of gsize[i] are [gstart[i], gstart[i + 1]) */
    size_t ngroups;
    struct cli_fuse8 size_filter; /* over gsize[], for cli_hm_have_size() */
    size_t file_off;              /* mmap backing: offset of this table in the file */
    uint32_t stride;
};

struct cli_hm_store {
    struct cli_hm_table tables[CLI_HASH_AVAIL_TYPES];
    char *names;
    size_t names_len;
    size_t names_cap;
    struct cli_fuse8 *filters; /* filter_mask + 1 filters, selected by the last digest byte */
    uint32_t filter_mask;
    bool finalized;
    bool use_file;
    int fd;
    uint8_t *wbuf;
    size_t wbuf_len;
    void *map;
    size_t map_len;
};

static inline uint32_t hm_rec_size(const uint8_t *rec)
{
    return ((const uint32_t *)rec)[0];
}

static inline uint32_t hm_rec_name(const uint8_t *rec)
{
    return ((const uint32_t *)rec)[1];
}

static inline const char *hm_name_ptr(const struct cli_hm_store *store, const uint8_t *rec)
{
    uint32_t off = hm_rec_name(rec);
    return (off & HM_NAME_NULL) ? NULL : store->names + off;
}

/* 64-bit key of (type, size, digest); the filters mix it with their seed. */
static uint64_t hm_key_hash(cli_hash_type_t type, uint32_t size, const uint8_t *digest, size_t hlen)
{
    uint64_t h = cli_fuse8_mix(((uint64_t)size << 8) ^ (uint64_t)type);
    uint64_t w;
    size_t i;

    for (i = 0; i + 8 <= hlen; i += 8) {
        memcpy(&w, digest + i, 8);
        h = cli_fuse8_mix(h ^ w);
    }
    if (i < hlen) {
        w = 0;
        memcpy(&w, digest + i, hlen - i);
        h = cli_fuse8_mix(h ^ w);
    }
    return h;
}

static cl_error_t hm_store_flush_wbuf(struct cli_hm_store *store)
{
    size_t done = 0;

    while (done < store->wbuf_len) {
        ssize_t w = write(store->fd, store->wbuf + done, store->wbuf_len - done);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            cli_errmsg("hm_store: failed to write hash store file: %s\n", strerror(errno));
            return CL_EWRITE;
        }
        done += (size_t)w;
    }
    store->wbuf_len = 0;
    return CL_SUCCESS;
}

static cl_error_t hm_store_write(struct cli_hm_store *store, const void *data, size_t len)
{
    const uint8_t *p = data;

    while (len) {
        size_t n = HM_FILE_BUFSIZE - store->wbuf_len;
        if (n > len)
            n = len;
        memcpy(store->wbuf + store->wbuf_len, p, n);
        store->wbuf_len += n;
        p += n;
        len -= n;
        if (store->wbuf_len == HM_FILE_BUFSIZE) {
            cl_error_t ret = hm_store_flush_wbuf(store);
            if (CL_SUCCESS != ret)
                return ret;
        }
    }
    return CL_SUCCESS;
}

static struct cli_hm_store *hm_store_new(const struct cl_engine *engine)
{
    struct cli_hm_store *store = cli_max_calloc(1, sizeof(*store));
    cli_hash_type_t type;

    if (!store)
        return NULL;

    store->fd = -1;
    for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++)
        store->tables[type].stride = (uint32_t)(HM_REC_HDR + cli_hash_len(type));

    if (engine->engine_options & ENGINE_OPTIONS_HASH_STORE_MMAP) {
#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
        char *path = NULL;
        if (CL_SUCCESS == cli_gentempfd_with_prefix(engine->tmpdir, "hashstore", &path, &store->fd)) {
            /* Nobody needs the name: the mapping keeps the data alive. */
            if (unlink(path))
                cli_warnmsg("hm_store: failed to unlink %s\n", path);
            free(path);
            store->wbuf = cli_max_malloc(HM_FILE_BUFSIZE);
            if (store->wbuf) {
                store->use_file = true;
            } else {
                close(store->fd);
                store->fd = -1;
            }
        }
        if (!store->use_file)
            cli_warnmsg("hm_store: can't create the hash store file, keeping hash signatures in memory\n");
#else
        cli_warnmsg("hm_store: memory mapped hash store not supported on this platform, keeping hash signatures in memory\n");
#endif
    }
    return store;
}

static cl_error_t hm_store_add_name(struct cli_hm_store *store, const char *virusname, uint32_t *off)
{
    /* A NULL name still takes one byte so that name offsets keep the insertion order. */
    size_t len = virusname ? strlen(virusname) + 1 : 1;

    if (store->names_len + len > HM_NAME_MAX) {
        cli_errmsg("hm_store: too many hash signature names\n");
        return CL_EMEM;
    }
    *off = (uint32_t)store->names_len | (virusname ? 0 : HM_NAME_NULL);

    if (store->use_file) {
        cl_error_t ret = hm_store_write(store, virusname ? virusname : "", len);
        if (CL_SUCCESS != ret)
            return ret;
    } else {
        if (store->names_len + len > store->names_cap) {
            size_t ncap = store->names_cap ? store->names_cap + store->names_cap / 2 : 4096;
            char *n;
            while (ncap < store->names_len + len)
                ncap += ncap / 2;
            if (ncap > HM_NAME_MAX)
                ncap = HM_NAME_MAX;
            if (!(n = cli_safer_realloc(store->names, ncap)))
                return CL_EMEM;
            store->names     = n;
            store->names_cap = ncap;
        }
        memcpy(store->names + store->names_len, virusname ? virusname : "", len);
    }
    store->names_len += len;
    return CL_SUCCESS;
}

cl_error_t hm_addhash_bin(struct cl_engine *engine, hash_purpose_t purpose, const void *binhash, cli_hash_type_t type, uint32_t size, const char *virusname)
{
    struct cli_matcher *root = NULL;
    struct cli_hm_store *store;
    struct cli_hm_table *t;
    uint8_t *rec;
    uint32_t name_off;
    cl_error_t ret;

    if (type >= CLI_HASH_AVAIL_TYPES) {
        cli_errmsg("hm_addhash_bin: unsupported hash type %d\n", type);
        return CL_EARG;
    }

    if (purpose == HASH_PURPOSE_PE_SECTION_DETECT) {
        root = engine->hm_mdb;
    } else if (purpose == HASH_PURPOSE_WHOLE_FILE_DETECT) {
        root = engine->hm_hdb;
    } else if (purpose == HASH_PURPOSE_PE_IMPORT_DETECT) {
        root = engine->hm_imp;
    } else if (purpose == HASH_PURPOSE_WHOLE_FILE_FP_CHECK) {
        if ((type == CLI_HASH_MD5 || type == CLI_HASH_SHA1) &&
            (engine->engine_options & ENGINE_OPTIONS_FIPS_LIMITS)) {
            return CL_SUCCESS; // No error, just skip adding MD5/SHA1 FP hashes in FIPS mode
        }
        root = engine->hm_fp;
    }

    if (NULL == root) {
        if (NULL == (root = MPOOL_CALLOC(engine->mempool, 1, sizeof(*root)))) {
            return CL_EMEM;
        }
#ifdef USE_MPOOL
        root->mempool = engine->mempool;
#endif
        if (purpose == HASH_PURPOSE_WHOLE_FILE_DETECT) {
            engine->hm_hdb = root;
        } else if (purpose == HASH_PURPOSE_PE_SECTION_DETECT) {
            engine->hm_mdb = root;
        } else if (purpose == HASH_PURPOSE_PE_IMPORT_DETECT) {
            engine->hm_imp = root;
        } else if (purpose == HASH_PURPOSE_WHOLE_FILE_FP_CHECK) {
            engine->hm_fp = root;
        }
    }

    if (NULL == (store = root->hm.store)) {
        if (NULL == (store = root->hm.store = hm_store_new(engine))) {
            cli_errmsg("hm_addhash_bin: failed to allocate hash store\n");
            return CL_EMEM;
        }
    }
    if (store->finalized) {
        cli_errmsg("hm_addhash_bin: can't add hash signatures after the engine was compiled\n");
        return CL_EARG;
    }

    t = &store->tables[type];
    if (t->count == t->capacity) {
        size_t ncap = t->capacity ? t->capacity + t->capacity / 2 : 64;
        uint8_t *n  = NULL;
        /* Signature databases are trusted input: grow without the CLI_MAX_ALLOCATION cap meant for
         * scanned data, so that large hash databases keep loading (only overflow is checked). */
        if (ncap <= SIZE_MAX / t->stride)
            n = cli_safer_realloc(t->recs, ncap * t->stride);
        if (!n) {
            cli_errmsg("hm_addhash_bin: failed to grow hash table to %zu entries\n", ncap);
            return CL_EMEM;
        }
        t->recs     = n;
        t->capacity = ncap;
    }

    if (CL_SUCCESS != (ret = hm_store_add_name(store, virusname, &name_off)))
        return ret;

    rec                  = t->recs + t->count * t->stride;
    ((uint32_t *)rec)[0] = size; /* size 0 = wildcard */
    ((uint32_t *)rec)[1] = name_off;
    memcpy(rec + HM_REC_HDR, binhash, cli_hash_len(type));
    t->count++;
    if (!size)
        t->nwild++;

    /* The name was copied into the store. */
    MPOOL_FREE(engine->mempool, (void *)virusname);

    return CL_SUCCESS;
}

static inline int hm_cmp(const uint8_t *itm, const uint8_t *ref, unsigned int keylen)
{
#if WORDS_BIGENDIAN == 0
    uint32_t i, r;
    memcpy(&i, itm, sizeof(i));
    memcpy(&r, ref, sizeof(r));
    if (i != r)
        return (i < r) * 2 - 1;
    return memcmp(&itm[4], &ref[4], keylen - 4);
#else
    return memcmp(itm, ref, keylen);
#endif
}

#define HM_DIGEST(base, stride, i) ((base) + (size_t)(i) * (stride) + HM_REC_HDR)

static inline void hm_swap(uint8_t *base, uint32_t stride, size_t a, size_t b)
{
    uint8_t tmp[HM_REC_HDR + CLI_HASHLEN_MAX];
    memcpy(tmp, base + a * stride, stride);
    memcpy(base + a * stride, base + b * stride, stride);
    memcpy(base + b * stride, tmp, stride);
}

/* Sort the records of one size group by digest. This is the same quicksort as
 * the one previously applied to the per-size arrays, so records with equal
 * digests end up in the same order as before. */
static void hm_sort(uint8_t *base, uint32_t stride, size_t l, size_t r, unsigned int keylen)
{
    uint8_t piv[CLI_HASHLEN_MAX];
    size_t l1, r1;

    if (l + 1 >= r)
        return;

    l1 = l + 1, r1 = r;

    memcpy(piv, HM_DIGEST(base, stride, l), keylen);
    while (l1 < r1) {
        if (hm_cmp(HM_DIGEST(base, stride, l1), piv, keylen) > 0) {
            r1--;
            if (l1 == r1) break;
            hm_swap(base, stride, l1, r1);
        } else
            l1++;
    }

    l1--;
    if (l1 != l)
        hm_swap(base, stride, l1, l);

    hm_sort(base, stride, l, l1, keylen);
    hm_sort(base, stride, r1, r, keylen);
}

/* Order records by size, then by digest (unless keylen is 0), then by
 * insertion order (= name offset, unique). */
static inline int hm_rec_cmp(const uint8_t *a, const uint8_t *b, unsigned int keylen)
{
    uint32_t sa = hm_rec_size(a), sb = hm_rec_size(b);
    uint32_t na, nb;

    if (sa != sb)
        return sa < sb ? -1 : 1;
    if (keylen) {
        int c = hm_cmp(a + HM_REC_HDR, b + HM_REC_HDR, keylen);
        if (c)
            return c;
    }
    na = hm_rec_name(a) & HM_NAME_MAX;
    nb = hm_rec_name(b) & HM_NAME_MAX;
    return na < nb ? -1 : (na > nb);
}

static void hm_heapsort_recs(uint8_t *base, uint32_t stride, size_t n, unsigned int keylen)
{
    size_t start = n / 2, end = n;

    while (end > 1) {
        size_t root, child;
        if (start > 0) {
            start--;
        } else {
            end--;
            hm_swap(base, stride, 0, end);
        }
        for (root = start; (child = 2 * root + 1) < end; root = child) {
            if (child + 1 < end && hm_rec_cmp(base + child * stride, base + (child + 1) * stride, keylen) < 0)
                child++;
            if (hm_rec_cmp(base + root * stride, base + child * stride, keylen) >= 0)
                break;
            hm_swap(base, stride, root, child);
        }
    }
}

/* In-place introsort with hm_rec_cmp(); unlike qsort() it never allocates a
 * temporary copy of the (possibly large) array. */
static void hm_sort_recs(uint8_t *base, uint32_t stride, size_t n, unsigned int keylen, unsigned int depth)
{
    while (n > 16) {
        size_t i, j, m = n / 2;

        if (!depth--) {
            hm_heapsort_recs(base, stride, n, keylen);
            return;
        }
        /* median of three, moved to position 0 as the pivot */
        if (hm_rec_cmp(base + m * stride, base, keylen) < 0)
            hm_swap(base, stride, m, 0);
        if (hm_rec_cmp(base + (n - 1) * stride, base, keylen) < 0)
            hm_swap(base, stride, n - 1, 0);
        if (hm_rec_cmp(base + (n - 1) * stride, base + m * stride, keylen) < 0)
            hm_swap(base, stride, n - 1, m);
        hm_swap(base, stride, 0, m);

        i = 0;
        j = n;
        for (;;) {
            do {
                i++;
            } while (i < n && hm_rec_cmp(base + i * stride, base, keylen) < 0);
            do {
                j--;
            } while (hm_rec_cmp(base + j * stride, base, keylen) > 0);
            if (i >= j)
                break;
            hm_swap(base, stride, i, j);
        }
        hm_swap(base, stride, 0, j);

        /* recurse into the smaller part, loop on the larger one */
        if (j < n - j - 1) {
            hm_sort_recs(base, stride, j, keylen, depth);
            base += (j + 1) * stride;
            n -= j + 1;
        } else {
            hm_sort_recs(base + (j + 1) * stride, stride, n - j - 1, keylen, depth);
            n = j;
        }
    }
    {
        size_t i, k;
        for (i = 1; i < n; i++)
            for (k = i; k > 0 && hm_rec_cmp(base + (k - 1) * stride, base + k * stride, keylen) > 0; k--)
                hm_swap(base, stride, k - 1, k);
    }
}

/* Find the records of one size: [*lo, *hi). */
static bool hm_find_size(const struct cli_hm_table *t, uint32_t size, size_t *lo, size_t *hi)
{
    size_t l = 0, r = t->ngroups;

    while (l < r) {
        size_t m = l + (r - l) / 2;
        if (t->gsize[m] < size)
            l = m + 1;
        else
            r = m;
    }
    if (l == t->ngroups || t->gsize[l] != size)
        return false;
    *lo = t->gstart[l];
    *hi = t->gstart[l + 1];
    return true;
}

static uint64_t hm_size_key(void *ctx, size_t idx, uint64_t seed)
{
    return cli_fuse8_mix(((const uint32_t *)ctx)[idx] ^ seed);
}

/* Index the size groups of a sorted table. */
static cl_error_t hm_index_sizes(struct cli_hm_table *t)
{
    size_t i, g;

    for (i = 0, g = 0; i < t->count; i++)
        if (i == 0 || hm_rec_size(t->recs + i * t->stride) != hm_rec_size(t->recs + (i - 1) * t->stride))
            g++;
    if (t->count > UINT32_MAX ||
        !(t->gsize = cli_max_malloc(g * sizeof(*t->gsize))) ||
        !(t->gstart = cli_max_malloc((g + 1) * sizeof(*t->gstart))))
        return CL_EMEM;
    for (i = 0, g = 0; i < t->count; i++) {
        uint32_t size = hm_rec_size(t->recs + i * t->stride);
        if (i == 0 || size != t->gsize[g - 1]) {
            t->gsize[g]  = size;
            t->gstart[g] = (uint32_t)i;
            g++;
        }
    }
    t->gstart[g] = (uint32_t)t->count;
    t->ngroups   = g;

    /* Sizes are distinct and the mix is a bijection, so keys are distinct. */
    if (CL_EMEM == cli_fuse8_build(&t->size_filter, g, hm_size_key, t->gsize))
        return CL_EMEM;
    return CL_SUCCESS;
}

static uint64_t hm_filter_key(void *ctx, size_t idx, uint64_t seed)
{
    return cli_fuse8_mix(((const uint64_t *)ctx)[idx] ^ seed);
}

/* Build the filters. Records are split by the last digest byte into groups
 * of about HM_FILTER_KEYS keys, which keeps the memory needed to build them
 * small (~23 bytes per key of the current group). Equal records (same size
 * and digest) get one key. */
static cl_error_t hm_build_filters(struct cli_hm_store *store, size_t total)
{
    uint64_t *keys    = NULL;
    size_t *counts    = NULL;
    uint32_t nfilters = 1, part;
    cl_error_t ret    = CL_EMEM;
    int pass;

    while (nfilters < 256 && total / nfilters > HM_FILTER_KEYS)
        nfilters *= 2;
    if (!(store->filters = cli_max_calloc(nfilters, sizeof(*store->filters))) ||
        !(counts = cli_max_calloc(nfilters, sizeof(*counts))))
        goto done;
    store->filter_mask = nfilters - 1;

    /* pass 0 counts the keys of every filter, pass 1 builds one filter per
     * scan of the (sequentially read) tables */
    for (pass = 0, part = 0; part < nfilters; pass = 1) {
        size_t n = 0;
        cli_hash_type_t type;

        if (pass == 1) {
            free(keys);
            if (!(keys = cli_max_malloc((counts[part] ? counts[part] : 1) * sizeof(*keys))))
                goto done;
        }
        for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
            const struct cli_hm_table *t = &store->tables[type];
            size_t hlen                  = cli_hash_len(type), i;

            for (i = 0; i < t->count; i++) {
                const uint8_t *rec = t->recs + i * t->stride;
                uint32_t p         = rec[HM_REC_HDR + hlen - 1] & store->filter_mask;

                if (pass == 1 && p != part)
                    continue;
                if (i > 0 && memcmp(rec - t->stride, rec, 4) == 0 &&
                    memcmp(rec - t->stride + HM_REC_HDR, rec + HM_REC_HDR, hlen) == 0)
                    continue;
                if (pass == 0)
                    counts[p]++;
                else
                    keys[n++] = hm_key_hash(type, hm_rec_size(rec), rec + HM_REC_HDR, hlen);
            }
        }
        if (pass == 0)
            continue;

        ret = cli_fuse8_build(&store->filters[part], n, hm_filter_key, keys);
        if (CL_EMEM == ret)
            goto done;
        if (CL_SUCCESS != ret) /* only if two keys share a 64-bit hash */
            cli_dbgmsg("hm_flush: no filter for part %u, using the tables only\n", part);
        part++;
    }
    ret = CL_SUCCESS;

done:
    free(keys);
    free(counts);
    return ret;
}

#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
static cl_error_t hm_store_map(struct cli_hm_store *store)
{
    static const uint8_t zeros[8] = {0};
    cli_hash_type_t type;
    size_t off;
    void *map;
    cl_error_t ret;

    off = store->names_len;
    if (off % 8) {
        if (CL_SUCCESS != (ret = hm_store_write(store, zeros, 8 - off % 8)))
            return ret;
        off += 8 - off % 8;
    }
    for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
        struct cli_hm_table *t = &store->tables[type];
        t->file_off            = off;
        if (t->count) {
            if (CL_SUCCESS != (ret = hm_store_write(store, t->recs, t->count * t->stride)))
                return ret;
            off += t->count * t->stride;
        }
        free(t->recs);
        t->recs     = NULL;
        t->capacity = 0;
    }
    if (CL_SUCCESS != (ret = hm_store_flush_wbuf(store)))
        return ret;
    free(store->wbuf);
    store->wbuf = NULL;

    if (off) {
        map = mmap(NULL, off, PROT_READ, MAP_SHARED, store->fd, 0);
        if (MAP_FAILED == map) {
            cli_errmsg("hm_store: failed to map hash store file: %s\n", strerror(errno));
            return CL_EMAP;
        }
        store->map     = map;
        store->map_len = off;
        store->names   = map;
        for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
            struct cli_hm_table *t = &store->tables[type];
            if (t->count)
                t->recs = (uint8_t *)map + t->file_off;
        }
    }
    close(store->fd);
    store->fd = -1;
    return CL_SUCCESS;
}
#endif

/* sort the tables, build the filter and (optionally) move the store to its file */
cl_error_t hm_flush(struct cli_matcher *root)
{
    struct cli_hm_store *store;
    size_t total = 0;
    cli_hash_type_t type;
    cl_error_t ret;

    if (!root || !(store = root->hm.store) || store->finalized)
        return CL_SUCCESS;

    for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
        struct cli_hm_table *t = &store->tables[type];
        unsigned int keylen    = (unsigned int)cli_hash_len(type);
        size_t lo, hi;

        total += t->count;
        if (!t->count)
            continue;

        /* Sort by (size, digest). Records without an equal digest of the same
         * size then sit exactly where the previous per-size sort put them.
         * Size groups with duplicate digests are put back in insertion order
         * and sorted with the previous algorithm, so that lookups return the
         * same one of the duplicates as before. */
        hm_sort_recs(t->recs, t->stride, t->count, keylen, 2 * 64);
        for (lo = 0; lo < t->count; lo = hi) {
            uint32_t size = hm_rec_size(t->recs + lo * t->stride);
            bool dups     = false;
            for (hi = lo + 1; hi < t->count && hm_rec_size(t->recs + hi * t->stride) == size; hi++)
                if (!dups && 0 == hm_cmp(HM_DIGEST(t->recs, t->stride, hi - 1), HM_DIGEST(t->recs, t->stride, hi), keylen))
                    dups = true;
            if (dups) {
                hm_sort_recs(t->recs + lo * t->stride, t->stride, hi - lo, 0, 2 * 64);
                hm_sort(t->recs + lo * t->stride, t->stride, 0, hi - lo, keylen);
            }
        }

        if (CL_SUCCESS != (ret = hm_index_sizes(t)))
            return ret;

        if (!store->use_file && t->count < t->capacity) {
            uint8_t *n = cli_safer_realloc(t->recs, t->count * t->stride);
            if (n) {
                t->recs     = n;
                t->capacity = t->count;
            }
        }
    }

    if (total && CL_SUCCESS != (ret = hm_build_filters(store, total)))
        return ret;

    if (store->use_file) {
#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
        if (CL_SUCCESS != (ret = hm_store_map(store)))
            return ret;
#endif
    } else if (store->names_len && store->names_len < store->names_cap) {
        char *n = cli_safer_realloc(store->names, store->names_len);
        if (n) {
            store->names     = n;
            store->names_cap = store->names_len;
        }
    }

    if (cli_debug_flag) {
        size_t fsize = 0, i;
        for (i = 0; store->filters && i <= store->filter_mask; i++)
            fsize += cli_fuse8_size(&store->filters[i]);
        cli_dbgmsg("hm_flush: %zu hashes, %zu bytes of names, %zu bytes in %u filters%s\n",
                   total, store->names_len, fsize, store->filters ? store->filter_mask + 1 : 0,
                   store->use_file ? ", tables memory mapped" : "");
    }
    store->finalized = true;
    return CL_SUCCESS;
}

static inline const struct cli_hm_table *hm_table(const struct cli_matcher *root, cli_hash_type_t type)
{
    if (!root || !root->hm.store || type >= CLI_HASH_AVAIL_TYPES || !root->hm.store->finalized)
        return NULL;
    return &root->hm.store->tables[type];
}

bool cli_hm_have_size(const struct cli_matcher *root, cli_hash_type_t type, uint32_t size)
{
    const struct cli_hm_table *t = hm_table(root, type);
    size_t lo, hi;

    if (!size || size == 0xffffffff || !t || !t->count)
        return false;
    if (!cli_fuse8_contain(&t->size_filter, cli_fuse8_mix(size ^ t->size_filter.seed)))
        return false;
    return hm_find_size(t, size, &lo, &hi);
}

bool cli_hm_have_wild(const struct cli_matcher *root, cli_hash_type_t type)
{
    const struct cli_hm_table *t = hm_table(root, type);

    return (t && t->nwild);
}

bool cli_hm_have_any(const struct cli_matcher *root, cli_hash_type_t type)
{
    const struct cli_hm_table *t = hm_table(root, type);

    return (t && t->count);
}

static cl_error_t hm_scan(const uint8_t *digest, uint32_t size, const char **virname, const struct cli_matcher *root, cli_hash_type_t type)
{
    const struct cli_hm_store *store;
    const struct cli_hm_table *t = hm_table(root, type);
    unsigned int keylen;
    const uint8_t *base;
    size_t lo, hi, l, r;

    if (!digest || !t || !t->count)
        return CL_CLEAN;

    store  = root->hm.store;
    keylen = (unsigned int)cli_hash_len(type);

    if (store->filters) {
        const struct cli_fuse8 *f = &store->filters[digest[keylen - 1] & store->filter_mask];
        if (!cli_fuse8_contain(f, cli_fuse8_mix(hm_key_hash(type, size, digest, keylen) ^ f->seed)))
            return CL_CLEAN;
    }

    if (!hm_find_size(t, size, &lo, &hi))
        return CL_CLEAN;

    /* Same bisection as before over the records of this size. */
    base = t->recs + lo * t->stride;
    l    = 0;
    r    = hi - lo - 1;
    while (l <= r) {
        size_t c = (l + r) / 2;
        int res  = hm_cmp(digest, HM_DIGEST(base, t->stride, c), keylen);

        if (res < 0) {
            if (!c)
                break;
            r = c - 1;
        } else if (res > 0)
            l = c + 1;
        else {
            if (virname)
                *virname = hm_name_ptr(store, base + c * t->stride);
            return CL_VIRUS;
        }
    }
    return CL_CLEAN;
}

/* cli_hm_scan will scan only size-specific hashes, if any */
cl_error_t cli_hm_scan(const uint8_t *digest, uint32_t size, const char **virname, const struct cli_matcher *root, cli_hash_type_t type)
{
    if (!size || size == 0xffffffff)
        return CL_CLEAN;

    return hm_scan(digest, size, virname, root, type);
}

/* cli_hm_scan_wild will scan only size-agnostic hashes, if any */
cl_error_t cli_hm_scan_wild(const uint8_t *digest, const char **virname, const struct cli_matcher *root, cli_hash_type_t type)
{
    if (!cli_hm_have_wild(root, type))
        return CL_CLEAN;

    return hm_scan(digest, 0, virname, root, type);
}

/* free both size-specific and agnostic hash sets */
void hm_free(struct cli_matcher *root)
{
    struct cli_hm_store *store;
    cli_hash_type_t type;

    if (!root || !(store = root->hm.store))
        return;

#if defined(HAVE_MMAP) && defined(HAVE_SYS_MMAN_H)
    if (store->map)
        munmap(store->map, store->map_len);
    if (store->fd >= 0)
        close(store->fd);
#endif
    for (type = CLI_HASH_MD5; type < CLI_HASH_AVAIL_TYPES; type++) {
        if (!store->map)
            free(store->tables[type].recs);
        free(store->tables[type].gsize);
        cli_fuse8_free(&store->tables[type].size_filter);
        free(store->tables[type].gstart);
    }
    if (!store->map)
        free(store->names);
    free(store->wbuf);
    if (store->filters) {
        uint32_t i;
        for (i = 0; i <= store->filter_mask; i++)
            cli_fuse8_free(&store->filters[i]);
        free(store->filters);
    }
    free(store);
    root->hm.store = NULL;
}
