/*
 *  Optional Vectorscan / Hyperscan pre-filter for body-based signatures.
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

/*
 * Overview
 * ========
 *
 * The body-signature matchers (Aho-Corasick in matcher-ac.c and Boyer-Moore
 * in matcher-bm.c) dominate the scan time of large files that are not
 * containers (model weights, big executables, ...). On such data they almost
 * never find anything, but the AC automaton still walks every byte through a
 * very large trie. This module lets matcher_run() do less of that work while
 * producing exactly the same results.
 *
 * Build time
 * ----------
 * For every matcher root, for every AC sub-pattern and every BM pattern, we
 * pick a "required literal": a byte string that every match the matcher can
 * report necessarily contains, at a known distance from where the matcher
 * finds it:
 *
 *  - BM patterns are plain byte strings; the literal is the pattern itself.
 *  - For an AC sub-pattern, cli_ac_patt_required_literal() picks the longest
 *    run of exact (or ASCII-case-insensitive) bytes among the units that
 *    cli_ac_scanbuff() is guaranteed to have compared against bytes inside
 *    the buffer before it reports a match. Such a run always exists, because
 *    the trie part of the pattern (its first 2..ac_maxdepth bytes) qualifies.
 *    It also returns the range of possible distances between the literal and
 *    the start of the trie part of the match.
 *
 * All the distinct literals of a root go into one Hyperscan block-mode
 * literal database.
 *
 * Scan time
 * ---------
 * Before running BM and AC on a buffer, matcher_run() runs the database over
 * the whole buffer:
 *
 *  - BM: if no BM literal occurs, cli_bm_scanbuff() can't report anything and
 *    keeps no state between buffers (outside of offset mode, which is never
 *    skipped), so it is skipped.
 *
 *  - AC: cli_ac_scanbuff() looks up candidate sub-patterns at each buffer
 *    position i (where the trie part of a sub-pattern ends). Every change it
 *    makes to the match state (partial signature offsets, logical signature
 *    counters, results, file types, ...) and every early return happens only
 *    after ac_findmatch() has verified a sub-pattern there. At a position
 *    where no sub-pattern can be verified, the list walk, the offset checks
 *    and the `partno > min_partno` short cut only read state, so skipping
 *    such a position changes nothing.
 *    Each literal occurrence tells us the positions at which the sub-patterns
 *    using that literal can possibly be verified. We run the unmodified AC
 *    loop body, on the unmodified trie, only at those candidate positions, in
 *    increasing order, with ac_findmatch() still seeing the whole buffer (see
 *    cli_ac_scanbuff_ranges()). The sequence of state changes is therefore
 *    identical to that of a full scan, and so are the results.
 *    The only other thing to get right is the automaton state at a candidate
 *    position. For ac_maxdepth <= 3 (the default is 3) the automaton built by
 *    ac_maketrans() is the standard Aho-Corasick automaton: after reading byte
 *    i its state is the trie node of the longest suffix of the input that is
 *    in the trie, i.e. it only depends on the last ac_maxdepth bytes.
 *    Restarting it from the root ac_maxdepth - 1 bytes before a candidate
 *    position reproduces the state of a full scan. (For deeper tries,
 *    ac_maketrans() redirects the fail links of leaves and the state may
 *    depend on older input, so we then scan the whole buffer as soon as any
 *    AC literal occurs in it.)
 *
 * Hits of literals whose sub-patterns are all restricted to absolute offsets
 * outside of the buffer are ignored, mirroring the offset checks that
 * cli_ac_scanbuff() does before changing any state.
 *
 * If no AC literal occurs at all, cli_ac_scanbuff() is not called: on a
 * buffer where it verifies nothing it changes no state and returns CL_CLEAN
 * (CL_TYPE_ANY, which is also 0, in file type mode), which is what
 * matcher_run() then uses.
 *
 * A literal hit is only a necessary condition: it just means the normal code
 * runs there. So the pre-filter can cost time but never change results.
 * Errors (database build failure, scratch allocation failure, scan failure)
 * and pathological inputs (too many hits) fall back to scanning the whole
 * buffer.
 *
 * Cost control: data where candidate positions are dense (e.g. text) gets no
 * benefit, so cli_hs_prefilter() gives up on a buffer early when the ranges
 * cover more than half of what it has seen, and then skips the next few
 * buffers of the same file. Roots with a huge number of sub-patterns (the PE
 * root of the official database) get no pre-filter at all, see
 * CLI_HS_MAX_AC_PATTERNS. These are pure performance decisions.
 *
 * Hyperscan's literal API rejects literals that start with a NUL byte, so
 * leading NUL bytes are dropped from the searched literal (the positions are
 * adjusted accordingly), and the few literals made only of NUL bytes are
 * found by a simple scan for runs of NUL bytes instead.
 *
 * Hyperscan scratch space is not thread-safe, so the engine keeps a small
 * mutex-protected pool of "jobs" (a scratch space, cloned from a prototype
 * that is large enough for all the root databases, plus the array that holds
 * the candidate ranges). One is checked out from cli_hs_prefilter() until
 * cli_hs_release(), i.e. while one buffer is matched, so the pool only grows
 * to the number of concurrent scans.
 */

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <ctype.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#if defined(HAVE_MALLOC_H) && defined(__GLIBC__)
#include <malloc.h>
#endif
#ifdef CL_THREAD_SAFE
#include <pthread.h>
#endif

#include <hs.h>

#include "clamav.h"
#include "others.h"
#include "matcher.h"
#include "matcher-ac.h"
#include "matcher-bm.h"
#include "matcher-hs.h"
#include "str.h"

/* Literals are cut to this length; longer ones are hardly more selective. */
#define CLI_HS_MAX_LITERAL 32

/*
 * Roots with more AC sub-patterns than this don't get a pre-filter. With the
 * official signatures, this only excludes the PE root (about 1.4 million
 * sub-patterns): its literal database takes most of the build time and memory
 * (about 45 s, a 2.4 GB peak and 120 MB once built), and it does not pay off,
 * because with that many short sub-patterns most buffer positions remain
 * candidates, and the large database evicts the AC trie from the CPU caches.
 */
#define CLI_HS_MAX_AC_PATTERNS 500000

/* Must match the hash table size used by matcher-bm.c */
#define CLI_HS_BM_HASH_SIZE (211 * 255 + 37 * 255 + 255 + 1)

/* Candidate ranges closer than this are merged (walking a few extra bytes is
 * cheaper than restarting the automaton). */
#define CLI_HS_MERGE_GAP 16

/* Scan the whole buffer if there are more literal hits than length / 16. */
#define CLI_HS_MAX_HITS_SHIFT 4

/* Once the first length / 8 bytes have been looked at, give up on the
 * pre-filter for the buffer if the candidate ranges cover more than half of
 * what was seen so far. */
#define CLI_HS_GIVE_UP_SHIFT 3

/* After giving up on a buffer, don't run the pre-filter on the next
 * CLI_HS_BACKOFF buffers of the same file for the same matcher root. */
#define CLI_HS_BACKOFF 7

/* Literal flags */
#define LIT_AC 0x1     /* used by AC sub-patterns */
#define LIT_BM 0x2     /* used by BM patterns */
#define LIT_WINDOW 0x4 /* every AC sub-pattern using it is restricted to [win_lo, win_hi] */

struct cli_hs_literal {
    int32_t rel_lo;  /* AC: first possible trie end position, relative to the literal start */
    int32_t rel_hi;  /* AC: last possible trie end position, relative to the literal start */
    uint32_t win_lo; /* AC: absolute offset window of the match start (if LIT_WINDOW) */
    uint32_t win_hi;
    uint8_t len;
    uint8_t flags;
};

struct cli_hs_job {
    hs_scratch_t *scratch;
    struct cli_ac_range *hits; /* candidate trie end positions [start, end) */
    uint32_t nhits;
    uint32_t capacity;
};

struct cli_hs_pool {
#ifdef CL_THREAD_SAFE
    pthread_mutex_t mutex;
#endif
    hs_scratch_t *prototype; /* large enough for every root database */
    struct cli_hs_job **free;
    size_t nfree;
    size_t capacity;
};

struct cli_hs_engine {
    struct cli_hs_pool pool;
};

struct cli_hs_matcher {
    hs_database_t *db;
    struct cli_hs_pool *pool;
    struct cli_hs_literal *lit; /* indexed by Hyperscan id */
    uint32_t nlit;
    uint32_t *zero; /* ids of the literals made only of NUL bytes, see below */
    uint32_t nzero;
    uint32_t zero_min; /* length of the shortest of them */
    unsigned int want; /* CLI_HS_NEED_* flags of the matchers present in the root */
    bool narrow;       /* AC can be narrowed to candidate positions */
};

struct cli_hs_scan_state {
    const struct cli_hs_matcher *m;
    struct cli_hs_job *job;
    uint32_t offset;
    uint32_t length;
    uint32_t maxhits;
    unsigned int need;
    bool ac_whole;        /* run AC on the whole buffer */
    bool give_up;         /* run everything on the whole buffer */
    uint32_t covered_end; /* estimate of the part of the buffer the AC ranges cover so far */
    uint32_t covered;
};

/* Build-time literal entry, before de-duplication. */
struct literal_entry {
    struct cli_hs_literal info;
    bool caseless;
    bool unbounded; /* AC: the sub-pattern has no absolute offset window */
    uint8_t bytes[CLI_HS_MAX_LITERAL];
};

struct literal_entries {
    struct literal_entry *e;
    size_t count;
    size_t capacity;
};

/*
 * Get the absolute offset window of the match start of an AC sub-pattern,
 * mirroring the offset checks that cli_ac_scanbuff() does before it changes
 * any state. Returns false if the sub-pattern is not restricted to an absolute
 * window (relative offsets such as EP+n are not used here). An empty window
 * (lo > hi) means the sub-pattern can never match.
 */
static bool ac_patt_abs_window(const struct cli_ac_patt *patt, uint32_t *lo, uint32_t *hi)
{
    if (patt->offdata[0] == CLI_OFF_VERSION || patt->offdata[0] == CLI_OFF_MACRO)
        return false;
    if (patt->offset_min == CLI_OFF_ANY)
        return false;
    if (patt->sigid && patt->partno != 1)
        return false;
    if (patt->offset_min == CLI_OFF_NONE) {
        *lo = 1;
        *hi = 0;
        return true;
    }
    if (patt->offdata[0] != CLI_OFF_ABSOLUTE)
        return false;

    *lo = patt->offset_min;
    *hi = patt->offset_max;
    return true;
}

static uint8_t ascii_fold(uint8_t c)
{
    return (c >= 'A' && c <= 'Z') ? c + 0x20 : c;
}

/*
 * Can a CLI_MATCH_NOCASE unit with (lower-cased) value `val` be represented
 * by an ASCII-case-insensitive literal byte? ac_forward_match_branch()
 * compares CLI_NOCASE(byte) == val using tolower(), which depends on the
 * locale (LC_CTYPE). Only accept values where every byte that can match is
 * either `val` or its ASCII case-swapped twin.
 *
 * Returns false if the ASCII letters themselves don't fold like ASCII (e.g.
 * in some single-byte Turkish locales); the trie relies on toupper() for
 * those, so the pre-filter is not used at all then.
 */
static bool build_nocase_table(uint8_t nocase_ok[256])
{
    unsigned int val, b;
    bool ascii_ok = true;

    for (val = 0; val < 256; val++) {
        unsigned int twin = val;

        if (val >= 'a' && val <= 'z')
            twin = val - 0x20;
        else if (val >= 'A' && val <= 'Z')
            twin = val + 0x20;

        nocase_ok[val] = 1;
        for (b = 0; b < 256; b++) {
            if ((unsigned int)CLI_NOCASE(b) == val && b != val && b != twin)
                nocase_ok[val] = 0;
        }

        if (val >= 'a' && val <= 'z') {
            if (!nocase_ok[val] || (unsigned int)CLI_NOCASEI(val) != twin)
                ascii_ok = false;
        }
    }

    return ascii_ok;
}

static cl_error_t entries_add(struct literal_entries *set, const uint8_t *bytes, size_t len, bool caseless, uint8_t flags,
                              int32_t rel_lo, int32_t rel_hi, bool window, uint32_t win_lo, uint32_t win_hi)
{
    struct literal_entry *e;

    if (set->count == set->capacity) {
        size_t newcap                 = set->capacity ? set->capacity * 2 : 4096;
        struct literal_entry *entries = realloc(set->e, newcap * sizeof(*entries));
        if (!entries)
            return CL_EMEM;
        set->e        = entries;
        set->capacity = newcap;
    }

    if (len > CLI_HS_MAX_LITERAL)
        len = CLI_HS_MAX_LITERAL;

    e = &set->e[set->count++];
    memset(e, 0, sizeof(*e));
    memcpy(e->bytes, bytes, len);
    e->info.len    = (uint8_t)len;
    e->info.flags  = flags;
    e->info.rel_lo = rel_lo;
    e->info.rel_hi = rel_hi;
    e->info.win_lo = 1; /* empty window */
    e->info.win_hi = 0;
    e->caseless    = caseless;
    if (flags & LIT_AC) {
        if (window) {
            e->info.win_lo = win_lo;
            e->info.win_hi = win_hi;
        } else {
            e->unbounded = true;
        }
    }

    return CL_SUCCESS;
}

/* Order literals so that the ones Hyperscan treats as equal are adjacent. */
static int entry_cmp(const void *a, const void *b)
{
    const struct literal_entry *ea = *(const struct literal_entry *const *)a;
    const struct literal_entry *eb = *(const struct literal_entry *const *)b;
    size_t i;

    if (ea->caseless != eb->caseless)
        return ea->caseless ? 1 : -1;
    if (ea->info.len != eb->info.len)
        return ea->info.len < eb->info.len ? -1 : 1;
    if (!ea->caseless)
        return memcmp(ea->bytes, eb->bytes, ea->info.len);

    for (i = 0; i < ea->info.len; i++) {
        uint8_t ca = ascii_fold(ea->bytes[i]), cb = ascii_fold(eb->bytes[i]);
        if (ca != cb)
            return ca < cb ? -1 : 1;
    }
    return 0;
}

/* Merge a literal entry into the de-duplicated literal it belongs to. */
static void literal_merge(struct cli_hs_literal *lit, bool *unbounded, const struct literal_entry *e)
{
    if (e->info.flags & LIT_AC) {
        if (lit->flags & LIT_AC) {
            if (e->info.rel_lo < lit->rel_lo)
                lit->rel_lo = e->info.rel_lo;
            if (e->info.rel_hi > lit->rel_hi)
                lit->rel_hi = e->info.rel_hi;
        } else {
            lit->rel_lo = e->info.rel_lo;
            lit->rel_hi = e->info.rel_hi;
        }

        if (e->unbounded) {
            *unbounded = true;
        } else if (e->info.win_lo <= e->info.win_hi) {
            if (lit->win_lo > lit->win_hi) {
                lit->win_lo = e->info.win_lo;
                lit->win_hi = e->info.win_hi;
            } else {
                if (e->info.win_lo < lit->win_lo)
                    lit->win_lo = e->info.win_lo;
                if (e->info.win_hi > lit->win_hi)
                    lit->win_hi = e->info.win_hi;
            }
        }
    }
    lit->flags |= e->info.flags;
}

static void hs_matcher_free(struct cli_hs_matcher *m)
{
    if (!m)
        return;
    if (m->db)
        hs_free_database(m->db);
    free(m->lit);
    free(m->zero);
    free(m);
}

/*
 * Build the pre-filter for one matcher root. Returns CL_SUCCESS without
 * setting root->hs if it can't be built.
 */
static cl_error_t hs_build_root(struct cli_matcher *root, struct cli_hs_pool *pool, const uint8_t nocase_ok[256])
{
    cl_error_t ret                 = CL_SUCCESS;
    struct cli_hs_matcher *m       = NULL;
    struct literal_entries entries = {0};
    struct literal_entry **sorted  = NULL;
    const char **expr              = NULL;
    size_t *lens                   = NULL;
    unsigned int *flags = NULL, *ids = NULL;
    uint8_t *literal         = NULL;
    hs_compile_error_t *cerr = NULL;
    size_t i, hs_count, dbsize = 0;
    uint32_t nlit = 0, ac_total = 0, ac_short = 0, bm_total = 0;
    bool unbounded = false;

    if (root->ac_patterns > CLI_HS_MAX_AC_PATTERNS) {
        cli_dbgmsg("cli_hs_build: %s: %u AC sub-patterns, too many for the pre-filter to pay off\n",
                   cli_mtargets[root->type].name, root->ac_patterns);
        return CL_SUCCESS;
    }

    m = calloc(1, sizeof(*m));
    if (!m) {
        ret = CL_EMEM;
        goto done;
    }
    m->pool   = pool;
    m->narrow = (root->ac_maxdepth <= 3);

    if (root->ac_root && root->ac_patterns)
        m->want |= CLI_HS_NEED_AC;
    if (!root->ac_only && root->bm_shift && root->bm_suffix)
        m->want |= CLI_HS_NEED_BM;

    /* AC sub-patterns */
    if (m->want & CLI_HS_NEED_AC) {
        literal = malloc(2 * (size_t)UINT16_MAX + 2);
        if (!literal) {
            ret = CL_EMEM;
            goto done;
        }

        for (i = 0; i < root->ac_patterns; i++) {
            const struct cli_ac_patt *patt = root->ac_pattable[i];
            bool caseless                  = false, window;
            int32_t start_min, start_max;
            uint32_t win_lo = 0, win_hi = 0;
            size_t len = cli_ac_patt_required_literal(patt, nocase_ok, literal, &caseless, &start_min, &start_max);

            ac_total++;
            if (len == 0) {
                /* Can't happen for a valid sub-pattern. Don't use the pre-filter for this root. */
                cli_dbgmsg("cli_hs_build: %s: no literal for an AC sub-pattern, pre-filter disabled\n", cli_mtargets[root->type].name);
                goto done;
            }
            if (len < 4)
                ac_short++;

            window = ac_patt_abs_window(patt, &win_lo, &win_hi);

            /*
             * A literal starting at offset s means the trie part of the match
             * starts in [s - start_max, s - start_min], so cli_ac_scanbuff()
             * looks the sub-pattern up at a position in
             * [s - start_max + depth - 1, s - start_min + depth - 1].
             */
            ret = entries_add(&entries, literal, len, caseless, LIT_AC,
                              -start_max + patt->depth - 1, -start_min + patt->depth - 1,
                              window, win_lo, win_hi);
            if (ret != CL_SUCCESS)
                goto done;
        }
    }

    /* BM patterns: each is an exact byte string, prefix + pattern. */
    if (m->want & CLI_HS_NEED_BM) {
        for (i = 0; i < CLI_HS_BM_HASH_SIZE; i++) {
            const struct cli_bm_patt *patt;

            for (patt = root->bm_suffix[i]; patt; patt = patt->next) {
                const unsigned char *start = patt->prefix ? patt->prefix : patt->pattern;
                size_t len                 = (size_t)patt->prefix_length + patt->length;

                bm_total++;
                if (len == 0) {
                    cli_dbgmsg("cli_hs_build: %s: empty BM pattern, pre-filter disabled\n", cli_mtargets[root->type].name);
                    goto done;
                }
                ret = entries_add(&entries, start, len, false, LIT_BM, 0, 0, false, 0, 0);
                if (ret != CL_SUCCESS)
                    goto done;
            }
        }
    }

    if (entries.count == 0)
        goto done;

    /* De-duplicate the literals. */
    sorted = malloc(entries.count * sizeof(*sorted));
    if (!sorted) {
        ret = CL_EMEM;
        goto done;
    }
    for (i = 0; i < entries.count; i++)
        sorted[i] = &entries.e[i];
    cli_qsort(sorted, entries.count, sizeof(*sorted), entry_cmp);

    m->lit = calloc(entries.count, sizeof(*m->lit));
    expr   = calloc(entries.count, sizeof(*expr));
    lens   = calloc(entries.count, sizeof(*lens));
    flags  = calloc(entries.count, sizeof(*flags));
    ids    = calloc(entries.count, sizeof(*ids));
    if (!m->lit || !expr || !lens || !flags || !ids) {
        ret = CL_EMEM;
        goto done;
    }

    for (i = 0; i < entries.count; i++) {
        if (i == 0 || entry_cmp(&sorted[i - 1], &sorted[i]) != 0) {
            if (nlit > 0 && !unbounded && (m->lit[nlit - 1].flags & LIT_AC))
                m->lit[nlit - 1].flags |= LIT_WINDOW;

            m->lit[nlit] = sorted[i]->info;
            unbounded    = sorted[i]->unbounded;
            expr[nlit]   = (const char *)sorted[i]->bytes;
            lens[nlit]   = sorted[i]->info.len;
            flags[nlit]  = sorted[i]->caseless ? HS_FLAG_CASELESS : 0;
            ids[nlit]    = nlit;
            nlit++;
        } else {
            literal_merge(&m->lit[nlit - 1], &unbounded, sorted[i]);
        }
    }
    if (nlit > 0 && !unbounded && (m->lit[nlit - 1].flags & LIT_AC))
        m->lit[nlit - 1].flags |= LIT_WINDOW;
    m->nlit = nlit;

    m->zero = malloc(nlit * sizeof(*m->zero));
    if (!m->zero) {
        ret = CL_EMEM;
        goto done;
    }
    for (i = 0, hs_count = 0; i < nlit; i++) {
        size_t nul = 0;

        /*
         * Hyperscan 5.4 rejects literals that start with a NUL byte ("Pure
         * literal API doesn't support empty string."). Search for the rest of
         * the literal instead: it is just as required, and since the
         * positions are computed from the reported literal start, only the
         * relative trie end positions need to move. A literal made only of
         * NUL bytes is searched for by hs_scan_zero_runs() instead.
         */
        while (nul < lens[i] && expr[i][nul] == 0)
            nul++;
        if (nul == lens[i]) {
            if (m->nzero == 0 || lens[i] < m->zero_min)
                m->zero_min = (uint32_t)lens[i];
            m->zero[m->nzero++] = (uint32_t)i;
            continue;
        }
        m->lit[i].rel_lo -= (int32_t)nul;
        m->lit[i].rel_hi -= (int32_t)nul;
        m->lit[i].len -= (uint8_t)nul;

        /* A literal only used by BM patterns only needs to be reported once. */
        if (!(m->lit[i].flags & LIT_AC))
            flags[i] |= HS_FLAG_SINGLEMATCH;

        expr[hs_count]  = expr[i] + nul;
        lens[hs_count]  = lens[i] - nul;
        flags[hs_count] = flags[i];
        ids[hs_count]   = (unsigned int)i;
        hs_count++;
    }

    if (hs_count == 0) {
        cli_dbgmsg("cli_hs_build: %s: only NUL literals, pre-filter disabled\n", cli_mtargets[root->type].name);
        goto done;
    }

    if (hs_compile_lit_multi(expr, flags, ids, lens, (unsigned int)hs_count, HS_MODE_BLOCK, NULL, &m->db, &cerr) != HS_SUCCESS) {
        cli_warnmsg("cli_hs_build: %s: can't compile literal database: %s\n",
                    cli_mtargets[root->type].name, cerr && cerr->message ? cerr->message : "unknown error");
        hs_free_compile_error(cerr);
        m->db = NULL;
        goto done;
    }

    if (hs_alloc_scratch(m->db, &pool->prototype) != HS_SUCCESS) {
        cli_warnmsg("cli_hs_build: %s: can't allocate scratch space\n", cli_mtargets[root->type].name);
        goto done;
    }

    hs_database_size(m->db, &dbsize);
    cli_dbgmsg("cli_hs_build: %s: %u AC sub-patterns (%u with a literal shorter than 4 bytes), %u BM patterns, %u distinct literals, database size %zu bytes%s\n",
               cli_mtargets[root->type].name, ac_total, ac_short, bm_total, nlit, dbsize,
               m->narrow ? "" : " (AC trie deeper than 3: no narrowing)");

    root->hs = m;
    m        = NULL;

done:
    free(literal);
    free(sorted);
    free(expr);
    free(lens);
    free(flags);
    free(ids);
    free(entries.e);
    hs_matcher_free(m);
    return ret;
}

cl_error_t cli_hs_build(struct cl_engine *engine)
{
    cl_error_t ret = CL_SUCCESS;
    struct cli_hs_engine *hse;
    uint8_t nocase_ok[256];
    unsigned int i;
    bool any            = false;
    size_t scratch_size = 0;

    /* In case the engine is compiled more than once. */
    cli_hs_free(engine);

    if ((engine->engine_options & ENGINE_OPTIONS_DISABLE_VECTORSCAN) || !engine->root)
        return CL_SUCCESS;

    if (hs_valid_platform() != HS_SUCCESS) {
        cli_dbgmsg("cli_hs_build: Vectorscan/Hyperscan is not supported on this CPU, pre-filter disabled\n");
        return CL_SUCCESS;
    }

    if (!build_nocase_table(nocase_ok)) {
        cli_dbgmsg("cli_hs_build: the current locale does not fold ASCII letters like ASCII, pre-filter disabled\n");
        return CL_SUCCESS;
    }

    hse = calloc(1, sizeof(*hse));
    if (!hse)
        return CL_EMEM;
#ifdef CL_THREAD_SAFE
    if (pthread_mutex_init(&hse->pool.mutex, NULL)) {
        free(hse);
        return CL_EMEM;
    }
#endif
    engine->hs = hse;

    for (i = 0; i < CLI_MTARGETS; i++) {
        struct cli_matcher *root = engine->root[i];

        if (!root)
            continue;

        if (CL_SUCCESS != (ret = hs_build_root(root, &hse->pool, nocase_ok))) {
            cli_hs_free(engine);
            return ret;
        }
        if (root->hs)
            any = true;
    }

    if (!any) {
        cli_hs_free(engine);
        return CL_SUCCESS;
    }

#if defined(HAVE_MALLOC_H) && defined(__GLIBC__)
    /*
     * Compiling the databases allocates and frees a lot of small blocks
     * (about 140 MB with the official signatures). glibc would otherwise keep
     * most of that memory, and a long-running process like clamd would stay
     * that much larger than without the pre-filter.
     */
    malloc_trim(0);
#endif

    hs_scratch_size(hse->pool.prototype, &scratch_size);
    cli_dbgmsg("cli_hs_build: using Vectorscan/Hyperscan %s, scratch size %zu bytes per concurrent scan\n", hs_version(), scratch_size);

    return CL_SUCCESS;
}

static void job_free(struct cli_hs_job *job)
{
    if (!job)
        return;
    if (job->scratch)
        hs_free_scratch(job->scratch);
    free(job->hits);
    free(job);
}

void cli_hs_free(struct cl_engine *engine)
{
    struct cli_hs_engine *hse;
    unsigned int i;
    size_t j;

    if (!engine || !engine->hs)
        return;
    hse = engine->hs;

    if (engine->root) {
        for (i = 0; i < CLI_MTARGETS; i++) {
            if (engine->root[i]) {
                hs_matcher_free(engine->root[i]->hs);
                engine->root[i]->hs = NULL;
            }
        }
    }

    for (j = 0; j < hse->pool.nfree; j++)
        job_free(hse->pool.free[j]);
    free(hse->pool.free);
    if (hse->pool.prototype)
        hs_free_scratch(hse->pool.prototype);
#ifdef CL_THREAD_SAFE
    pthread_mutex_destroy(&hse->pool.mutex);
#endif
    free(hse);
    engine->hs = NULL;
}

static struct cli_hs_job *job_get(struct cli_hs_pool *pool)
{
    struct cli_hs_job *job = NULL;

#ifdef CL_THREAD_SAFE
    pthread_mutex_lock(&pool->mutex);
#endif
    if (pool->nfree)
        job = pool->free[--pool->nfree];
#ifdef CL_THREAD_SAFE
    pthread_mutex_unlock(&pool->mutex);
#endif

    if (!job) {
        job = calloc(1, sizeof(*job));
        if (!job)
            return NULL;
        if (hs_clone_scratch(pool->prototype, &job->scratch) != HS_SUCCESS) {
            cli_dbgmsg("cli_hs_prefilter: can't clone scratch space\n");
            free(job);
            return NULL;
        }
    }

    job->nhits = 0;
    return job;
}

static void job_put(struct cli_hs_pool *pool, struct cli_hs_job *job)
{
#ifdef CL_THREAD_SAFE
    pthread_mutex_lock(&pool->mutex);
#endif
    if (pool->nfree == pool->capacity) {
        size_t newcap               = pool->capacity ? pool->capacity * 2 : 8;
        struct cli_hs_job **newfree = realloc(pool->free, newcap * sizeof(*newfree));
        if (newfree) {
            pool->free     = newfree;
            pool->capacity = newcap;
        }
    }
    if (pool->nfree < pool->capacity) {
        pool->free[pool->nfree++] = job;
        job                       = NULL;
    }
#ifdef CL_THREAD_SAFE
    pthread_mutex_unlock(&pool->mutex);
#endif

    job_free(job);
}

/*
 * Record that the literal `lit` occurs in the buffer, starting anywhere in
 * [s_lo, s_hi]. Returns non-zero once there is nothing more to learn from
 * this buffer.
 */
static int hs_literal_found(struct cli_hs_scan_state *state, const struct cli_hs_literal *lit, int64_t s_lo, int64_t s_hi)
{
    struct cli_hs_job *job = state->job;

    if (lit->flags & LIT_BM)
        state->need |= CLI_HS_NEED_BM;

    if ((lit->flags & LIT_AC) && !state->ac_whole) {
        int64_t lo, hi;

        if ((lit->flags & LIT_WINDOW) &&
            (lit->win_lo > lit->win_hi || lit->win_lo >= (uint64_t)state->offset + state->length || lit->win_hi < state->offset)) {
            /* All the sub-patterns using this literal are restricted to
             * absolute offsets outside of this buffer. */
            goto check_done;
        }

        if (!state->m->narrow || job->nhits >= state->maxhits) {
            state->need |= CLI_HS_NEED_AC;
            state->ac_whole = true;
            goto check_done;
        }

        lo = s_lo + lit->rel_lo;
        hi = s_hi + lit->rel_hi;
        if (lo < 0)
            lo = 0;
        if (hi >= (int64_t)state->length)
            hi = (int64_t)state->length - 1;
        if (lo > hi)
            goto check_done;

        if (job->nhits == job->capacity) {
            uint32_t newcap              = job->capacity ? job->capacity * 2 : 256;
            struct cli_ac_range *newhits = realloc(job->hits, newcap * sizeof(*newhits));
            if (!newhits) {
                state->need |= CLI_HS_NEED_AC;
                state->ac_whole = true;
                goto check_done;
            }
            job->hits     = newhits;
            job->capacity = newcap;
        }
        job->hits[job->nhits].walk  = (uint32_t)lo;
        job->hits[job->nhits].start = (uint32_t)lo;
        job->hits[job->nhits].end   = (uint32_t)hi + 1;
        job->nhits++;
        state->need |= CLI_HS_NEED_AC;

        /*
         * On dense data (e.g. text, where many short sub-patterns occur all
         * the time) the ranges end up covering most of the buffer, so AC is
         * not cheaper, and scanning the rest of the buffer just to find out
         * whether BM can be skipped costs more than running BM. Estimate the
         * coverage as we go (hits arrive nearly in order) and give up early.
         */
        if ((uint64_t)lo > (uint64_t)state->covered_end + CLI_HS_MERGE_GAP) {
            state->covered += (uint32_t)(hi + 1 - lo);
            state->covered_end = (uint32_t)hi + 1;
        } else if ((uint64_t)hi + 1 > state->covered_end) {
            state->covered += (uint32_t)(hi + 1 - state->covered_end);
            state->covered_end = (uint32_t)hi + 1;
        }
        if (state->covered_end >= (state->length >> CLI_HS_GIVE_UP_SHIFT) &&
            state->covered > (state->covered_end >> 1)) {
            state->give_up = true;
            return 1;
        }
    }

check_done:
    return ((state->need & state->m->want) == state->m->want) &&
           (state->ac_whole || !(state->m->want & CLI_HS_NEED_AC));
}

static int hs_on_match(unsigned int id, unsigned long long from, unsigned long long to, unsigned int flags, void *context)
{
    struct cli_hs_scan_state *state  = (struct cli_hs_scan_state *)context;
    const struct cli_hs_literal *lit = &state->m->lit[id];
    int64_t start                    = (int64_t)to - lit->len;

    UNUSEDPARAM(from);
    UNUSEDPARAM(flags);

    /* Non-zero stops the scan. */
    return hs_literal_found(state, lit, start, start);
}

/*
 * Find the literals made only of NUL bytes, which Hyperscan's literal API
 * can't search for. A run of r >= len NUL bytes starting at p contains such a
 * literal at every start position in [p, p + r - len]. Any run of at least
 * zero_min NUL bytes contains one of the bytes at positions
 * k * zero_min - 1, so only those need to be looked at first.
 */
static void hs_scan_zero_runs(struct cli_hs_scan_state *state, const unsigned char *buffer, uint32_t length)
{
    const struct cli_hs_matcher *m = state->m;
    uint32_t step                  = m->zero_min;
    uint32_t i, j, p, e;

    i = step - 1;
    while (i < length) {
        if (buffer[i]) {
            i += step;
            continue;
        }

        p = i;
        while (p > 0 && !buffer[p - 1])
            p--;
        e = i + 1;
        while (e < length && !buffer[e])
            e++;

        for (j = 0; j < m->nzero; j++) {
            const struct cli_hs_literal *lit = &m->lit[m->zero[j]];

            if (e - p >= lit->len &&
                hs_literal_found(state, lit, p, (int64_t)e - lit->len))
                return;
        }

        /* buffer[e] is not NUL: the next run starts after it. */
        i = e + 1;
        i += (step - 1 - i % step) % step;
    }
}

static int range_cmp(const void *a, const void *b)
{
    const struct cli_ac_range *ra = (const struct cli_ac_range *)a;
    const struct cli_ac_range *rb = (const struct cli_ac_range *)b;

    if (ra->start != rb->start)
        return ra->start < rb->start ? -1 : 1;
    return 0;
}

void cli_hs_prefilter(const struct cli_matcher *root, const unsigned char *buffer, uint32_t length, uint32_t offset, uint32_t *backoff, struct cli_hs_result *result)
{
    const struct cli_hs_matcher *m = root->hs;
    struct cli_hs_scan_state state;
    struct cli_hs_job *job;
    struct cli_ac_range *ranges;
    hs_error_t err;
    uint32_t i, depth, n = 0;

    /* Default: run everything on the whole buffer. */
    result->need    = CLI_HS_NEED_AC | CLI_HS_NEED_BM;
    result->nranges = 0;
    result->ranges  = NULL;
    result->root    = root;
    result->job     = NULL;

    if (!m)
        return;

    if (*backoff) {
        /* An earlier buffer of this file was too dense, see below. */
        (*backoff)--;
        return;
    }

    job = job_get(m->pool);
    if (!job)
        return;
    job->nhits = 0;

    state.m           = m;
    state.job         = job;
    state.offset      = offset;
    state.length      = length;
    state.maxhits     = (length >> CLI_HS_MAX_HITS_SHIFT) + 16;
    state.need        = 0;
    state.ac_whole    = false;
    state.give_up     = false;
    state.covered_end = 0;
    state.covered     = 0;

    err = hs_scan(m->db, (const char *)buffer, length, 0, job->scratch, hs_on_match, &state);
    if (err != HS_SUCCESS && err != HS_SCAN_TERMINATED) {
        cli_dbgmsg("cli_hs_prefilter: hs_scan() failed: %d\n", err);
        job_put(m->pool, job);
        return;
    }

    if (m->nzero && err != HS_SCAN_TERMINATED)
        hs_scan_zero_runs(&state, buffer, length);

    if (state.give_up) {
        /* Data like this tends to go on: don't try again for a while. */
        *backoff = CLI_HS_BACKOFF;
        job_put(m->pool, job);
        return;
    }

    /* Matchers that are not present in the root are no-ops anyway. */
    result->need = state.need | (~m->want & (CLI_HS_NEED_AC | CLI_HS_NEED_BM));

    if (!(state.need & CLI_HS_NEED_AC) || state.ac_whole) {
        job_put(m->pool, job);
        return;
    }

    /*
     * Merge the candidate positions into sorted, disjoint ranges, in place.
     * Hits arrive in order of literal end offset, so they are nearly sorted.
     */
    ranges = job->hits;
    for (i = 1; i < job->nhits; i++) {
        if (ranges[i].start < ranges[i - 1].start) {
            qsort(ranges, job->nhits, sizeof(ranges[0]), range_cmp);
            break;
        }
    }

    depth = root->ac_maxdepth ? root->ac_maxdepth : 1;
    for (i = 0; i < job->nhits; i++) {
        uint32_t start = ranges[i].start, end = ranges[i].end;

        if (n > 0 && start <= (uint64_t)ranges[n - 1].end + CLI_HS_MERGE_GAP) {
            if (end > ranges[n - 1].end)
                ranges[n - 1].end = end;
            continue;
        }
        ranges[n].start = start;
        ranges[n].walk  = start >= depth - 1 ? start - (depth - 1) : 0;
        ranges[n].end   = end;
        n++;
    }

    result->nranges = n;
    result->ranges  = ranges;
    result->job     = job;
}

void cli_hs_release(struct cli_hs_result *result)
{
    if (result->job) {
        job_put(result->root->hs->pool, (struct cli_hs_job *)result->job);
        result->job     = NULL;
        result->ranges  = NULL;
        result->nranges = 0;
    }
}

uint32_t cli_hs_ranges_shift(struct cli_ac_range *ranges, uint32_t nranges, uint32_t pos)
{
    uint32_t i, n = 0;

    if (pos == 0)
        return nranges;

    for (i = 0; i < nranges; i++) {
        if (ranges[i].end <= pos)
            continue;
        ranges[n].walk  = (ranges[i].walk > pos ? ranges[i].walk : pos) - pos;
        ranges[n].start = (ranges[i].start > pos ? ranges[i].start : pos) - pos;
        ranges[n].end   = ranges[i].end - pos;
        n++;
    }

    return n;
}
