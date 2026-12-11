/*
 *  Required-literal prefilter for PCRE subsignatures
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
 * The extractor reads the regex the way PCRE2 does (8-bit, no UTF/UCP, default character
 * tables, no extended syntax) and computes, for every part of it, either
 *  - the exact string it always matches (only literal characters, possibly inside groups
 *    and with fixed repeat counts), or
 *  - a set of strings, at least one of which every match of that part contains.
 * Literal characters that follow each other directly form a run; a run is required when it
 * isn't inside an optional part. Anything that isn't a literal character (classes, '.',
 * \d and friends, assertions, variable repeats) ends the run. Required groups contribute
 * their own requirement, and an alternation contributes the set of its branches'
 * requirements when every branch has one.
 *
 * It gives up (no prefilter for that regex) on everything else, including backreferences,
 * lookarounds, conditionals, recursion, (*VERB)s, \Q...\E, \p, \c, \o, \x{} above 0xff,
 * octal/backreference ambiguity (\1-\9), inline option settings other than a leading (?i),
 * '{' that isn't a plain {n}, {n,} or {n,m} quantifier, stacked quantifiers, POSIX classes
 * other than [:name:], and unknown escapes. The caller gives up on the x flag and UTF/UCP.
 *
 * With CASELESS, literal letters compare ASCII case-insensitively (the default PCRE2 tables
 * only fold A-Z/a-z without UTF/UCP); bytes >= 0x80 are treated like any other non-literal.
 */

#include <stdlib.h>
#include <string.h>

#include "matcher-pcre-lit.h"

#define LIT_MAXDEPTH 32
#define LIT_HBITS 18

struct lit_node {
    int exact; /* every match of this part is exactly ex[0..exlen) */
    uint16_t exlen;
    unsigned char ex[CLI_PCRE_LIT_MAXLEN];
    struct cli_pcre_lit_req best; /* best requirement (best.n == 0: none) */
};

struct lit_parser {
    const unsigned char *p;
    size_t i, len;
    int caseless;
    const char *why;
};

#define BAIL(P, W)      \
    do {                \
        (P)->why = (W); \
        return -1;      \
    } while (0)

static int is_alnum(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static int is_hex(int c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f');
}

static int hexval(int c)
{
    return (c <= '9') ? c - '0' : (c | 0x20) - 'a' + 10;
}

static int fold(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

static int peek(const struct lit_parser *P, size_t k)
{
    return (P->i + k < P->len) ? P->p[P->i + k] : -1;
}

static unsigned int req_score(const struct cli_pcre_lit_req *r)
{
    unsigned int k, m = 0xffff;
    for (k = 0; k < r->n; k++)
        if (r->len[k] < m)
            m = r->len[k];
    return r->n ? m : 0;
}

static int lit_cmp(const unsigned char *a, unsigned int la, const unsigned char *b, unsigned int lb)
{
    int c = memcmp(a, b, la < lb ? la : lb);
    if (c)
        return c;
    if (la != lb)
        return (la < lb) ? -1 : 1;
    return 0;
}

/* {n} {n,} {n,m}: returns 1 and sets min/max (max = -1: unbounded), 0 if not a quantifier */
static int brace_quant(struct lit_parser *P, long *mn, long *mx)
{
    size_t j = P->i + 1, k = j, k2;
    long a = 0, b = 0;

    while (k < P->len && P->p[k] >= '0' && P->p[k] <= '9' && k - j < 6)
        a = a * 10 + (P->p[k++] - '0');
    if (k == j || (k < P->len && P->p[k] >= '0' && P->p[k] <= '9'))
        return 0;
    if (k < P->len && P->p[k] == '}') {
        P->i = k + 1;
        *mn = *mx = a;
        return (a > 65535) ? -1 : 1;
    }
    if (k >= P->len || P->p[k] != ',')
        return 0;
    k2 = ++k;
    while (k2 < P->len && P->p[k2] >= '0' && P->p[k2] <= '9' && k2 - k < 6)
        b = b * 10 + (P->p[k2++] - '0');
    if (k2 >= P->len || P->p[k2] != '}')
        return 0;
    if (a > 65535 || (k2 > k && (b > 65535 || b < a)))
        return -1;
    P->i = k2 + 1;
    *mn  = a;
    *mx  = (k2 > k) ? b : -1;
    return 1;
}

/* returns 1 and sets min/max if a quantifier follows, 0 if none, -1 to give up */
static int quant(struct lit_parser *P, long *mn, long *mx)
{
    int c = peek(P, 0), r;

    if (c == '*') {
        P->i++, *mn = 0, *mx = -1;
    } else if (c == '+') {
        P->i++, *mn = 1, *mx = -1;
    } else if (c == '?') {
        P->i++, *mn = 0, *mx = 1;
    } else if (c == '{') {
        r = brace_quant(P, mn, mx);
        if (r == 0)
            BAIL(P, "brace");
        if (r < 0)
            BAIL(P, "quantifier");
    } else {
        return 0;
    }
    c = peek(P, 0);
    if (c == '+' || c == '?')
        P->i++;
    c = peek(P, 0);
    if (c == '*' || c == '+' || c == '?' || c == '{')
        BAIL(P, "quantifier");
    return 1;
}

/* \x{...}: P->i at '{'; returns the value or -1 */
static int hex_brace(struct lit_parser *P)
{
    size_t k = P->i + 1, j = k;
    long v = 0;

    while (j < P->len && is_hex(P->p[j])) {
        if (v <= 0xff)
            v = v * 16 + hexval(P->p[j]);
        j++;
    }
    if (j == k || j >= P->len || P->p[j] != '}')
        BAIL(P, "\\x{");
    if (v > 0xff)
        BAIL(P, "\\x{} > 0xff");
    P->i = j + 1;
    return (int)v;
}

/* skip a character class exactly; P->i at '[' */
static int skip_class(struct lit_parser *P)
{
    int first = 1, c, d;

    P->i++;
    if (peek(P, 0) == '^')
        P->i++;
    for (;;) {
        c = peek(P, 0);
        if (c < 0)
            BAIL(P, "class");
        if (c == ']' && !first) {
            P->i++;
            return 0;
        }
        first = 0;
        if (c == '\\') {
            d = peek(P, 1);
            if (d < 0)
                BAIL(P, "class");
            if (d == 'Q' || d == 'E')
                BAIL(P, "\\Q");
            if (d == 'x') {
                P->i += 2;
                if (peek(P, 0) == '{') {
                    if (hex_brace(P) < 0)
                        return -1;
                } else {
                    int n = 0;
                    while (n < 2 && peek(P, 0) >= 0 && is_hex(peek(P, 0)))
                        P->i++, n++;
                }
                continue;
            }
            if (is_alnum(d) && !strchr("dDsSwWhHvVnrtfeab0", d))
                BAIL(P, "class escape");
            P->i += 2;
            if (d == '0') {
                int n = 0;
                while (n < 2 && peek(P, 0) >= '0' && peek(P, 0) <= '7')
                    P->i++, n++;
            }
            continue;
        }
        if (c == '[') {
            d = peek(P, 1);
            if (d == ':' || d == '.' || d == '=') {
                /* only [:name:] and [:^name:] are understood */
                size_t j = P->i + 2, k;
                if (j < P->len && P->p[j] == '^')
                    j++;
                k = j;
                while (k < P->len && P->p[k] >= 'a' && P->p[k] <= 'z')
                    k++;
                if (d != ':' || k == j || k + 1 >= P->len || P->p[k] != ':' || P->p[k + 1] != ']')
                    BAIL(P, "posix class");
                P->i = k + 2;
                continue;
            }
        }
        P->i++;
    }
}

enum { A_LIT,
       A_ANY,
       A_ASSERT,
       A_GROUP };

/* one escape outside a class; returns the atom type, sets *lit for A_LIT, -1 to give up */
static int escape(struct lit_parser *P, int *lit)
{
    int d = peek(P, 1), n, v;

    if (d < 0)
        BAIL(P, "trailing \\");
    if (!is_alnum(d)) {
        P->i += 2;
        *lit = d;
        return A_LIT;
    }
    switch (d) {
        case 'x':
            P->i += 2;
            if (peek(P, 0) == '{') {
                if ((v = hex_brace(P)) < 0)
                    return -1;
                *lit = v;
                return A_LIT;
            }
            n = v = 0;
            while (n < 2 && peek(P, 0) >= 0 && is_hex(peek(P, 0)))
                v = v * 16 + hexval(peek(P, 0)), P->i++, n++;
            if (!n)
                BAIL(P, "\\x");
            *lit = v;
            return A_LIT;
        case 'n':
        case 'r':
        case 't':
        case 'f':
        case 'e':
        case 'a':
            P->i += 2;
            *lit = "\x0a\x0d\x09\x0c\x1b\x07"[strchr("nrtfea", d) - "nrtfea"];
            return A_LIT;
        case '0':
            P->i += 2;
            n = v = 0;
            while (n < 2 && peek(P, 0) >= '0' && peek(P, 0) <= '7')
                v = v * 8 + (peek(P, 0) - '0'), P->i++, n++;
            *lit = v;
            return A_LIT;
        case 'N':
            if (peek(P, 2) == '{')
                BAIL(P, "\\N{");
            /* fall-through */
        case 'd':
        case 'D':
        case 's':
        case 'S':
        case 'w':
        case 'W':
        case 'h':
        case 'H':
        case 'v':
        case 'V':
        case 'R':
        case 'X':
        case 'C':
            P->i += 2;
            return A_ANY;
        case 'b':
        case 'B':
        case 'A':
        case 'Z':
        case 'z':
        case 'G':
        case 'K':
            P->i += 2;
            return A_ASSERT;
        case 'p':
        case 'P':
            BAIL(P, "\\p");
        case 'Q':
        case 'E':
            BAIL(P, "\\Q");
        default:
            if ((d >= '1' && d <= '9') || d == 'g' || d == 'k')
                BAIL(P, "backreference");
            BAIL(P, "escape");
    }
}

static int parse_alt(struct lit_parser *P, struct lit_node *out, int depth);

/* add requirement cand to the sequence's best if it scores higher */
static void consider(struct cli_pcre_lit_req *best, const struct cli_pcre_lit_req *cand)
{
    if (!best->n || req_score(cand) > req_score(best))
        memcpy(best, cand, sizeof(*best));
}

struct seq_state {
    struct cli_pcre_lit_req best;
    struct cli_pcre_lit_req tmp;
    unsigned char run[CLI_PCRE_LIT_MAXLEN];
    unsigned int runlen;
    int exact;
};

static void flush(struct seq_state *S)
{
    if (S->runlen) {
        S->tmp.n      = 1;
        S->tmp.len[0] = (uint16_t)S->runlen;
        memcpy(S->tmp.lit[0], S->run, S->runlen);
        consider(&S->best, &S->tmp);
    }
    S->runlen = 0;
}

static void append(struct seq_state *S, unsigned char c)
{
    if (S->runlen == CLI_PCRE_LIT_MAXLEN) {
        flush(S);
        S->exact = 0;
    }
    S->run[S->runlen++] = c;
}

static int parse_group(struct lit_parser *P, struct lit_node *out, int depth);

static int parse_seq(struct lit_parser *P, struct lit_node *out, int depth)
{
    struct seq_state *S = NULL;
    struct lit_node *g  = NULL;
    int ret             = -1;

    S = calloc(1, sizeof(*S));
    g = calloc(1, sizeof(*g));
    if (!S || !g) {
        P->why = "memory";
        goto done;
    }
    S->exact = 1;

    for (;;) {
        int c = peek(P, 0), type, lit = 0, q;
        long mn = 1, mx = 1;
        const unsigned char *s = NULL;
        unsigned int ls        = 0, k;
        unsigned char b;

        if (c < 0 || c == '|' || c == ')')
            break;
        if (c == '\\') {
            if ((type = escape(P, &lit)) < 0)
                goto done;
        } else if (c == '[') {
            if (skip_class(P) < 0)
                goto done;
            type = A_ANY;
        } else if (c == '.') {
            P->i++;
            type = A_ANY;
        } else if (c == '^' || c == '$') {
            P->i++;
            type = A_ASSERT;
        } else if (c == '(') {
            if (parse_group(P, g, depth) < 0)
                goto done;
            type = A_GROUP;
        } else if (c == '*' || c == '+' || c == '?') {
            P->why = "quantifier";
            goto done;
        } else if (c == '{') {
            P->why = "brace";
            goto done;
        } else {
            P->i++;
            lit  = c;
            type = A_LIT;
        }

        if ((q = quant(P, &mn, &mx)) < 0)
            goto done;
        if (!q)
            mn = mx = 1;

        if (type == A_ASSERT) {
            flush(S);
            S->exact = 0;
            continue;
        }
        if (type == A_LIT && P->caseless) {
            if (lit >= 0x80)
                type = A_ANY;
            else
                lit = fold(lit);
        }
        if (type == A_LIT) {
            b  = (unsigned char)lit;
            s  = &b;
            ls = 1;
        } else if (type == A_GROUP && g->exact) {
            s  = g->ex;
            ls = g->exlen;
        }
        if (s) {
            if (mn == 0) {
                flush(S);
                S->exact = 0;
                continue;
            }
            if ((unsigned long)ls * (unsigned long)mn > 2 * CLI_PCRE_LIT_MAXLEN) {
                /* fill the run, then stop: the rest is long enough */
                while (S->runlen < CLI_PCRE_LIT_MAXLEN)
                    for (k = 0; k < ls && S->runlen < CLI_PCRE_LIT_MAXLEN; k++)
                        S->run[S->runlen++] = s[k];
                flush(S);
                S->exact = 0;
                continue;
            }
            {
                long r;
                for (r = 0; r < mn; r++)
                    for (k = 0; k < ls; k++)
                        append(S, s[k]);
            }
            if (mn == mx)
                continue;
            /* variable repeat: the run ends after the first mn copies, a new one starts with the last copy */
            flush(S);
            S->exact = 0;
            for (k = 0; k < ls; k++)
                append(S, s[k]);
            continue;
        }
        /* not a literal */
        flush(S);
        S->exact = 0;
        if (type == A_GROUP && mn >= 1 && g->best.n)
            consider(&S->best, &g->best);
    }

    if (S->exact) {
        out->exact = 1;
        out->exlen = (uint16_t)S->runlen;
        memcpy(out->ex, S->run, S->runlen);
    } else {
        out->exact = 0;
    }
    flush(S);
    memcpy(&out->best, &S->best, sizeof(out->best));
    ret = 0;

done:
    free(S);
    free(g);
    return ret;
}

static int name_until(struct lit_parser *P, size_t off, int term)
{
    size_t k = P->i + off, j = k;

    while (j < P->len && (is_alnum(P->p[j]) || P->p[j] == '_'))
        j++;
    if (j == k || j >= P->len || P->p[j] != term)
        BAIL(P, "group name");
    P->i = j + 1;
    return 0;
}

static int parse_group(struct lit_parser *P, struct lit_node *out, int depth)
{
    int d, e;

    P->i++; /* '(' */
    if (peek(P, 0) == '*')
        BAIL(P, "(*VERB)");
    if (peek(P, 0) == '?') {
        d = peek(P, 1);
        e = peek(P, 2);
        if (d == ':' || d == '>') {
            P->i += 2;
        } else if (d == '<' && e >= 0 && is_alnum(e) && !(e >= '0' && e <= '9')) {
            if (name_until(P, 3, '>') < 0)
                return -1;
        } else if (d == 'P' && e == '<') {
            if (name_until(P, 3, '>') < 0)
                return -1;
        } else if (d == '\'') {
            if (name_until(P, 2, '\'') < 0)
                return -1;
        } else if (d == '=' || d == '!' || (d == '<' && (e == '=' || e == '!'))) {
            BAIL(P, "lookaround");
        } else if (d == '(') {
            BAIL(P, "conditional");
        } else if (d == '#') {
            BAIL(P, "comment");
        } else if (d == '|') {
            BAIL(P, "branch reset");
        } else if (d == 'P' && (e == '=' || e == '>')) {
            BAIL(P, "backreference");
        } else if (d == '&' || d == 'R' || (d >= '0' && d <= '9') || d == '+' || d == '-') {
            BAIL(P, "recursion");
        } else {
            BAIL(P, "inline option / group type");
        }
    }
    if (parse_alt(P, out, depth + 1) < 0)
        return -1;
    if (peek(P, 0) != ')')
        BAIL(P, "unbalanced");
    P->i++;
    return 0;
}

static int parse_alt(struct lit_parser *P, struct lit_node *out, int depth)
{
    struct lit_node *b = NULL;
    struct cli_pcre_lit_req *u;
    int nbranches = 0, ok = 1, ret = -1;
    unsigned int k, m;

    if (depth > LIT_MAXDEPTH) {
        P->why = "depth";
        return -1;
    }
    b = calloc(1, sizeof(*b));
    if (!b) {
        P->why = "memory";
        return -1;
    }
    u = &out->best;
    memset(out, 0, sizeof(*out));

    for (;;) {
        if (parse_seq(P, nbranches ? b : out, depth) < 0)
            goto done;
        if (nbranches) {
            out->exact = 0;
            if (!b->best.n || !ok) {
                ok = 0;
            } else {
                for (k = 0; k < b->best.n && ok; k++) {
                    for (m = 0; m < u->n; m++)
                        if (u->len[m] == b->best.len[k] && !memcmp(u->lit[m], b->best.lit[k], u->len[m]))
                            break;
                    if (m < u->n)
                        continue;
                    if (u->n == CLI_PCRE_LIT_MAXALT) {
                        ok = 0;
                        break;
                    }
                    u->len[u->n] = b->best.len[k];
                    memcpy(u->lit[u->n], b->best.lit[k], b->best.len[k]);
                    u->n++;
                }
            }
        } else if (peek(P, 0) == '|') {
            out->exact = 0;
            if (!u->n)
                ok = 0;
        }
        nbranches++;
        if (peek(P, 0) != '|')
            break;
        P->i++;
    }
    if (nbranches > 1) {
        if (!ok) {
            u->n = 0;
        } else {
            /* sort, so that the result doesn't depend on the branch order */
            for (k = 1; k < u->n; k++)
                for (m = k; m > 0 && lit_cmp(u->lit[m - 1], u->len[m - 1], u->lit[m], u->len[m]) > 0; m--) {
                    unsigned char tl[CLI_PCRE_LIT_MAXLEN];
                    uint16_t tlen = u->len[m];
                    memcpy(tl, u->lit[m], tlen);
                    memcpy(u->lit[m], u->lit[m - 1], u->len[m - 1]);
                    u->len[m] = u->len[m - 1];
                    memcpy(u->lit[m - 1], tl, tlen);
                    u->len[m - 1] = tlen;
                }
        }
    }
    ret = 0;
done:
    free(b);
    return ret;
}

int cli_pcre_lit_extract(const char *pattern, int caseless, struct cli_pcre_lit_req *req, const char **why)
{
    struct lit_parser P;
    struct lit_node *root;
    int ret = 0;

    memset(req, 0, sizeof(*req));
    *why = NULL;

    P.p        = (const unsigned char *)pattern;
    P.len      = strlen(pattern);
    P.i        = 0;
    P.caseless = caseless;
    P.why      = NULL;
    /* a leading (?i) is understood; other option settings are not (see parse_group()) */
    if (P.len >= 4 && !memcmp(pattern, "(?i)", 4)) {
        P.caseless = 1;
        P.i        = 4;
    }

    root = calloc(1, sizeof(*root));
    if (!root) {
        *why = "memory";
        return 0;
    }
    if (parse_alt(&P, root, 0) < 0) {
        *why = P.why;
        goto done;
    }
    if (P.i != P.len) {
        *why = "unbalanced";
        goto done;
    }
    if (!root->best.n) {
        *why = "no literal";
        goto done;
    }
    if (req_score(&root->best) < CLI_PCRE_LIT_MINLEN) {
        *why = "short literal";
        goto done;
    }
    memcpy(req, &root->best, sizeof(*req));
    req->nocase = P.caseless ? 1 : 0;
    ret         = 1;
done:
    free(root);
    return ret;
}

/*
 * The scan: every literal is indexed by the hash of its first 4 bytes, folded to lower case.
 * One pass over the buffer hashes the folded 4-byte window at every position and looks it up
 * in a bitmap; on a hit the literals with that hash are compared at that position (exactly,
 * or ASCII case-insensitively). A literal that occurs at position p has the same folded
 * first 4 bytes as the window at p, so it is always found.
 */

struct lit_ent {
    uint32_t gram;
    uint32_t hash;
    uint32_t lit;
};

struct cli_pcre_lits {
    uint32_t n, cap;
    uint32_t *off;
    uint16_t *len;
    uint8_t *nocase;
    unsigned char *pool;
    size_t poollen, poolcap;
    struct lit_ent *ent;
    uint8_t *bitmap;
};

/* fold[] maps A-Z to a-z and every other byte to itself */
// clang-format off
static const unsigned char fold_tab[256] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
    0x40, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f,
    0x60, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f,
    0x70, 0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f,
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e, 0x9f,
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
    0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
    0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
    0xe0, 0xe1, 0xe2, 0xe3, 0xe4, 0xe5, 0xe6, 0xe7, 0xe8, 0xe9, 0xea, 0xeb, 0xec, 0xed, 0xee, 0xef,
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff,
};
// clang-format on

static const unsigned char *fold_table(void)
{
    return fold_tab;
}

static uint32_t lit_hash(uint32_t gram)
{
    return (gram * 0x9E3779B1u) >> (32 - LIT_HBITS);
}

struct cli_pcre_lits *cli_pcre_lits_new(void)
{
    return calloc(1, sizeof(struct cli_pcre_lits));
}

uint32_t cli_pcre_lits_count(const struct cli_pcre_lits *L)
{
    return L ? L->n : 0;
}

int64_t cli_pcre_lits_add(struct cli_pcre_lits *L, const struct cli_pcre_lit_req *req)
{
    unsigned int k, j;
    int64_t first = L->n;

    for (k = 0; k < req->n; k++) {
        if (L->n == L->cap) {
            uint32_t nc  = L->cap ? 2 * L->cap : 64;
            uint32_t *no = realloc(L->off, nc * sizeof(*no));
            if (!no)
                return -1;
            L->off       = no;
            uint16_t *nl = realloc(L->len, nc * sizeof(*nl));
            if (!nl)
                return -1;
            L->len      = nl;
            uint8_t *nn = realloc(L->nocase, nc);
            if (!nn)
                return -1;
            L->nocase = nn;
            L->cap    = nc;
        }
        if (L->poollen + req->len[k] > L->poolcap) {
            size_t nc = L->poolcap ? 2 * L->poolcap : 4096;
            unsigned char *np;
            while (nc < L->poollen + req->len[k])
                nc *= 2;
            np = realloc(L->pool, nc);
            if (!np)
                return -1;
            L->pool    = np;
            L->poolcap = nc;
        }
        L->off[L->n]    = (uint32_t)L->poollen;
        L->len[L->n]    = req->len[k];
        L->nocase[L->n] = req->nocase ? 1 : 0;
        for (j = 0; j < req->len[k]; j++)
            L->pool[L->poollen + j] = req->nocase ? (unsigned char)fold(req->lit[k][j]) : req->lit[k][j];
        L->poollen += req->len[k];
        L->n++;
    }
    return first;
}

static int ent_cmp(const void *a, const void *b)
{
    const struct lit_ent *x = a, *y = b;
    if (x->hash != y->hash)
        return x->hash < y->hash ? -1 : 1;
    return (x->lit < y->lit) ? -1 : (x->lit > y->lit);
}

int cli_pcre_lits_finish(struct cli_pcre_lits *L)
{
    const unsigned char *ft = fold_table();
    uint32_t i;

    if (!L->n)
        return 0;
    L->ent    = calloc(L->n, sizeof(*L->ent));
    L->bitmap = calloc(1, (1u << LIT_HBITS) / 8);
    if (!L->ent || !L->bitmap)
        return -1;
    for (i = 0; i < L->n; i++) {
        const unsigned char *s = L->pool + L->off[i];
        uint32_t g             = ((uint32_t)ft[s[0]] << 24) | ((uint32_t)ft[s[1]] << 16) | ((uint32_t)ft[s[2]] << 8) | ft[s[3]];
        L->ent[i].gram         = g;
        L->ent[i].hash         = lit_hash(g);
        L->ent[i].lit          = i;
        L->bitmap[L->ent[i].hash >> 3] |= (uint8_t)(1u << (L->ent[i].hash & 7));
    }
    qsort(L->ent, L->n, sizeof(*L->ent), ent_cmp);
    return 0;
}

void cli_pcre_lits_free(struct cli_pcre_lits *L)
{
    if (!L)
        return;
    free(L->off);
    free(L->len);
    free(L->nocase);
    free(L->pool);
    free(L->ent);
    free(L->bitmap);
    free(L);
}

int cli_pcre_lits_scan(const struct cli_pcre_lits *L, const unsigned char *buffer, size_t length, uint8_t *found)
{
    const unsigned char *ft = fold_table();
    uint32_t w              = 0, h, remaining;
    size_t i;
    /*
     * Verifying the literals whose 4-byte gram matches costs up to the literals' lengths at every position of the
     * buffer, e.g. long literals that share a repeated prefix in a buffer of that prefix. Past this much work the
     * scan stops and the caller runs the regexes as without the prefilter, so the prefilter never costs more than
     * a small multiple of a linear pass.
     */
    uint64_t work = 0, budget = (uint64_t)length * CLI_PCRE_LIT_WORK_PER_BYTE + CLI_PCRE_LIT_WORK_BASE;

    if (!L || !L->n || length < CLI_PCRE_LIT_MINLEN)
        return 0;
    remaining = L->n;

    for (i = 0; i < length; i++) {
        w = (w << 8) | ft[buffer[i]];
        if (i < 3)
            continue;
        h = lit_hash(w);
        if (!(L->bitmap[h >> 3] & (1u << (h & 7))))
            continue;
        {
            /* find the first entry with this hash */
            size_t lo = 0, hi = L->n, start = i - 3;
            while (lo < hi) {
                size_t mid = (lo + hi) / 2;
                if (L->ent[mid].hash < h)
                    lo = mid + 1;
                else
                    hi = mid;
            }
            for (; lo < L->n && L->ent[lo].hash == h; lo++) {
                const struct lit_ent *e = &L->ent[lo];
                const unsigned char *s;
                uint32_t len, j;

                if (found[e->lit] || e->gram != w)
                    continue;
                len = L->len[e->lit];
                if (len > length - start)
                    continue;
                s = L->pool + L->off[e->lit];
                if (L->nocase[e->lit]) {
                    for (j = 4; j < len && ft[buffer[start + j]] == s[j]; j++)
                        continue;
                } else {
                    for (j = 0; j < len && buffer[start + j] == s[j]; j++)
                        continue;
                }
                work += (uint64_t)j + 1;
                if (j == len) {
                    found[e->lit] = 1;
                    if (!--remaining)
                        return 0;
                }
                if (work > budget)
                    return 1;
            }
        }
    }
    return 0;
}
