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

#ifndef __MATCHER_PCRE_LIT_H
#define __MATCHER_PCRE_LIT_H

#include <stddef.h>
#include <stdint.h>

/*
 * For many regexes every match must contain a fixed string (e.g. /Renv_Bruna\.jar/ or
 * /TELEX\sRELEASE\.exe/ -> "RELEASE.exe"). cli_pcre_lit_extract() finds such a string,
 * or a small set of strings of which every match contains at least one (top-level or
 * required alternation). If none of them occurs in a buffer, the regex can't match
 * anywhere in that buffer and doesn't need to be run.
 *
 * The extractor is deliberately conservative: it gives up on anything it doesn't fully
 * understand (see matcher-pcre-lit.c).
 */

#define CLI_PCRE_LIT_MINLEN 4   /* shortest usable literal (the scan hashes 4-byte grams) */
#define CLI_PCRE_LIT_WORK_PER_BYTE 8      /* verification work allowed per byte of the buffer */
#define CLI_PCRE_LIT_WORK_BASE (64 * 1024) /* ...plus this much for any buffer */
#define CLI_PCRE_LIT_MAXLEN 255 /* longer literal runs are cut into pieces of this size */
#define CLI_PCRE_LIT_MAXALT 8   /* at most this many alternative literals per regex */

struct cli_pcre_lit_req {
    unsigned int n;      /* number of alternative literals (0 = no requirement found) */
    unsigned int nocase; /* the literals are lower case and compare ASCII case-insensitively */
    uint16_t len[CLI_PCRE_LIT_MAXALT];
    unsigned char lit[CLI_PCRE_LIT_MAXALT][CLI_PCRE_LIT_MAXLEN];
};

/*
 * Extract the required literals of a regex.
 *  pattern:  the regex as given to pcre2_compile() (NUL-terminated)
 *  caseless: the regex was compiled with PCRE2_CASELESS
 * The caller must make sure that no compile options other than CASELESS, DOTALL, MULTILINE,
 * ANCHORED, DOLLAR_ENDONLY and UNGREEDY apply (none of them changes which literal bytes a
 * match must contain, except CASELESS).
 * Returns 1 and fills req when a usable requirement was found, 0 otherwise (*why says why).
 */
int cli_pcre_lit_extract(const char *pattern, int caseless, struct cli_pcre_lit_req *req, const char **why);

/* The literals of all regexes of one matcher root, and an index to find them in one pass. */
struct cli_pcre_lits;

struct cli_pcre_lits *cli_pcre_lits_new(void);
/* Add the literals of one regex; returns the index of the first one (they are consecutive), or -1 on error. */
int64_t cli_pcre_lits_add(struct cli_pcre_lits *lits, const struct cli_pcre_lit_req *req);
/* Build the index after the last cli_pcre_lits_add(); returns 0 on success. */
int cli_pcre_lits_finish(struct cli_pcre_lits *lits);
uint32_t cli_pcre_lits_count(const struct cli_pcre_lits *lits);
void cli_pcre_lits_free(struct cli_pcre_lits *lits);

/*
 * Set found[i] = 1 for every literal i that occurs anywhere in buffer[0..length).
 * found must have cli_pcre_lits_count() entries, zeroed by the caller.
 */
/*
 * Set found[i] for every literal i that occurs in buffer. Returns 0, or 1 when the verification work went past
 * CLI_PCRE_LIT_WORK_PER_BYTE per byte of the buffer (plus CLI_PCRE_LIT_WORK_BASE): then found is incomplete and
 * must not be used to skip a regex.
 */
int cli_pcre_lits_scan(const struct cli_pcre_lits *lits, const unsigned char *buffer, size_t length, uint8_t *found);

#endif
