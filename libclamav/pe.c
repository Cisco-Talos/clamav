/*
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Alberto Wu, Tomasz Kojm, Andrew Williams
 *
 *  Acknowledgements: The header structures were based upon a PE format
 *                    analysis by B. Luevelsmeyer.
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
#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

/*
#define _XOPEN_SOURCE 500
*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#if HAVE_STRING_H
#include <string.h>
#endif

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include "clamav.h"
#include "others.h"
#include "pe.h"
#include "scanners.h"
#include "execs.h"
#include "matcher.h"
#include "ishield.h"
#include "special.h"
#include "str.h"

#include "json_api.h"

#include "clamav_rust.h"

#define DCONF ctx->dconf->pe

void findres(uint32_t by_type, uint32_t by_name, fmap_t *map, struct cli_exe_info *peinfo, int (*cb)(void *, uint32_t, uint32_t, uint32_t, uint32_t), void *opaque)
{
    if (NULL == peinfo || NULL == cb) {
        return;
    }

    findres_rust(by_type, by_name, map, peinfo->sections, peinfo->nsections, peinfo->offset, peinfo->hdr_size, peinfo->ndatadirs, peinfo->dirs[2].VirtualAddress, cb, opaque);
}


static cl_error_t run_pe_bytecode_hook(cli_ctx *ctx, const struct cli_pe_hook_data *pedata, const struct cli_exe_section *sections, unsigned hook, bool scan_result_file)
{
    struct cli_bc_ctx *bc_ctx;
    cl_error_t ret;

    bc_ctx = cli_bytecode_context_alloc();
    if (!bc_ctx) {
        cli_errmsg("cli_scanpe: can't allocate memory for bc_ctx\n");
        return CL_EMEM;
    }

    cli_bytecode_context_setpe(bc_ctx, pedata, sections);
    cli_bytecode_context_setctx(bc_ctx, ctx);
    ret = cli_bytecode_runhook(ctx, ctx->engine, bc_ctx, hook, ctx->fmap);
    switch (ret) {
        case CL_ENULLARG:
            cli_warnmsg("cli_scanpe: NULL argument supplied\n");
            cli_bytecode_context_destroy(bc_ctx);
            return CL_SUCCESS;
        case CL_VIRUS:
            cli_bytecode_context_destroy(bc_ctx);
            return CL_VIRUS;
        case CL_BREAK:
            cli_bytecode_context_destroy(bc_ctx);
            return CL_BREAK;
        case CL_SUCCESS:
            break;
        default:
            cli_bytecode_context_destroy(bc_ctx);
            return ret;
    }

    if (scan_result_file) {
        char *tempfile = NULL;
        int ndesc      = cli_bytecode_context_getresult_file(bc_ctx, &tempfile);
        cli_bytecode_context_destroy(bc_ctx);
        if (ndesc != -1 && tempfile) {
            lseek(ndesc, 0, SEEK_SET);
            cli_dbgmsg("***** Scanning rebuilt PE file from bytecode hook *****\n");
            ret = cli_magic_scan_desc(ndesc, tempfile, ctx, NULL, LAYER_ATTRIBUTES_NONE);
            close(ndesc);
            if (!ctx->engine->keeptmp && cli_unlink(tempfile)) {
                free(tempfile);
                return CL_EUNLINK;
            }
            free(tempfile);
            return ret == CL_CLEAN ? CL_SUCCESS : ret;
        }
        free(tempfile);
        return CL_SUCCESS;
    }

    cli_bytecode_context_destroy(bc_ctx);
    return CL_SUCCESS;
}

static void cli_parseres_special(uint32_t base, uint32_t rva, fmap_t *map, const struct cli_pe_hook_data *pedata, const struct cli_exe_section *sections, size_t fsize, unsigned int level, uint32_t type, unsigned int *maxres, struct swizz_stats *stats)
{
    unsigned int err = 0, i;
    const uint8_t *resdir;
    const uint8_t *entry, *oentry;
    uint16_t named, unnamed;
    uint32_t rawaddr = cli_rawaddr(rva, sections, pedata->nsections, &err, fsize, pedata->hdr_size);
    uint32_t entries;

    if (level > 2 || !*maxres) return;
    *maxres -= 1;
    if (err || !(resdir = fmap_need_off_once(map, rawaddr, 16)))
        return;
    named   = (uint16_t)cli_readint16(resdir + 12);
    unnamed = (uint16_t)cli_readint16(resdir + 14);

    entries = /*named+*/ unnamed;
    if (!entries)
        return;
    size_t skip = 16 + (size_t)named * 8;
    if (rawaddr > SIZE_MAX - skip)
        return;
    size_t entry_offset = rawaddr + skip; /* skip named */
    /* this is just used in a heuristic detection, so don't give error on failure */
    if (!(entry = fmap_need_off(map, entry_offset, entries * 8))) {
        cli_dbgmsg("cli_parseres_special: failed to read resource directory at:%lu\n", (unsigned long)entry_offset);
        return;
    }
    oentry = entry;
    for (i = 0; i < unnamed; i++, entry += 8) {
        uint32_t id, offs;
        if (stats->errors >= SWIZZ_MAXERRORS) {
            cli_dbgmsg("cli_parseres_special: resources broken, ignoring\n");
            break;
        }
        id = cli_readint32(entry) & 0x7fffffff;
        if (level == 0) {
            type = 0;
            switch (id) {
                case 4:  /* menu */
                case 5:  /* dialog */
                case 6:  /* string */
                case 11: /* msgtable */
                    type = id;
                    break;
                case 16:
                    type = id;
                    /* 14: version */
                    stats->has_version = 1;
                    break;
                case 24: /* manifest */
                    stats->has_manifest = 1;
                    break;
                    /* otherwise keep it 0, we don't want it */
            }
        }
        if (!type) {
            /* if we are not interested in this type, skip */
            continue;
        }
        offs = cli_readint32(entry + 4);
        if ((offs & 0x7fffffff) > UINT32_MAX - base)
            continue;
        if (offs >> 31)
            cli_parseres_special(base, base + (offs & 0x7fffffff), map, pedata, sections, fsize, level + 1, type, maxres, stats);
        else {
            offs    = cli_readint32(entry + 4);
            rawaddr = cli_rawaddr(base + offs, sections, pedata->nsections, &err, fsize, pedata->hdr_size);
            if (!err && (resdir = fmap_need_off_once(map, rawaddr, 16))) {
                uint32_t isz = cli_readint32(resdir + 4);
                const uint8_t *str;
                rawaddr = cli_rawaddr(cli_readint32(resdir), sections, pedata->nsections, &err, fsize, pedata->hdr_size);
                if (err || !isz || rawaddr >= fsize || isz >= fsize - rawaddr) {
                    cli_dbgmsg("cli_parseres_special: invalid resource table entry: %lu + %lu\n",
                               (unsigned long)rawaddr,
                               (unsigned long)isz);
                    stats->errors++;
                    continue;
                }
                if ((id & 0xff) != 0x09) /* english res only */
                    continue;
                if ((str = fmap_need_off_once(map, rawaddr, isz)))
                    cli_detect_swizz_str(str, isz, stats, type);
            }
        }
    }
    fmap_unneed_ptr(map, oentry, entries * 8);
}

static cl_error_t scan_pe_heuristics(cli_ctx *ctx, const struct cli_pe_hook_data *pedata, const struct cli_exe_section *sections)
{
    char epbuff[4096];
    size_t epsize;
    uint16_t polipos = 0;
    unsigned int i, j, err;
    cl_error_t ret;
    fmap_t *map = ctx->fmap;
    size_t fsize = map->len;
    bool is_dll = (pedata->file_hdr.Characteristics & 0x2000) != 0;

    if (!SCAN_HEURISTICS || !sections || !pedata->nsections ||
        !(DCONF & (PE_CONF_PARITE | PE_CONF_KRIZ | PE_CONF_MAGISTR | PE_CONF_POLIPOS | PE_CONF_SWIZZOR)))
        return CL_SUCCESS;

    epsize = fmap_readn(map, epbuff, pedata->ep, sizeof(epbuff));
    if (epsize == (size_t)-1)
        return CL_SUCCESS;

    if (DCONF & PE_CONF_POLIPOS) {
        for (i = 1; i < pedata->nsections; i++) {
            if (sections[i].rsz && sections[i].vsz > 40000 && sections[i].vsz < 70000 &&
                sections[i].chr == 0xe0000060)
                polipos = i;
        }
    }

    /* W32.Parite.B */
    if ((DCONF & PE_CONF_PARITE) && !is_dll && epsize == 4096 && pedata->ep == sections[pedata->nsections - 1].raw) {
        const char *pt = cli_memstr(epbuff, 4040, "\x47\x65\x74\x50\x72\x6f\x63\x41\x64\x64\x72\x65\x73\x73\x00", 15);
        if (pt) {
            pt += 15;
            if ((((uint32_t)cli_readint32(pt) ^ (uint32_t)cli_readint32(pt + 4)) == 0x505a4f) && (((uint32_t)cli_readint32(pt + 8) ^ (uint32_t)cli_readint32(pt + 12)) == 0xffffb) && (((uint32_t)cli_readint32(pt + 16) ^ (uint32_t)cli_readint32(pt + 20)) == 0xb8)) {
                ret = cli_append_potentially_unwanted(ctx, "Heuristics.W32.Parite.B");
                if (ret != CL_SUCCESS) {
                    return ret;
                }
            }
        }
    }

    /* Kriz */
    if ((DCONF & PE_CONF_KRIZ) && epsize >= 200 && CLI_ISCONTAINED(sections[pedata->nsections - 1].raw, sections[pedata->nsections - 1].rsz, pedata->ep, 0x0fd2) && epbuff[1] == '\x9c' && epbuff[2] == '\x60') {
        enum { KZSTRASH,
               KZSCDELTA,
               KZSPDELTA,
               KZSGETSIZE,
               KZSXORPRFX,
               KZSXOR,
               KZSDDELTA,
               KZSLOOP,
               KZSTOP };
        uint8_t kzs[]    = {KZSTRASH, KZSCDELTA, KZSPDELTA, KZSGETSIZE, KZSTRASH, KZSXORPRFX, KZSXOR, KZSTRASH, KZSDDELTA, KZSTRASH, KZSLOOP, KZSTOP};
        uint8_t *kzstate = kzs;
        uint8_t *kzcode  = (uint8_t *)epbuff + 3;
        uint8_t kzdptr = 0xff, kzdsize = 0xff;
        int kzlen = 197, kzinitlen = 0xffff, kzxorlen = -1;
        cli_dbgmsg("cli_scanpe: in kriz\n");

        while (*kzstate != KZSTOP) {
            uint8_t op;
            if (kzlen <= 6)
                break;

            op = *kzcode++;
            kzlen--;

            switch (*kzstate) {
                case KZSTRASH:
                case KZSGETSIZE: {
                    int opsz = 0;
                    switch (op) {
                        case 0x81:
                            kzcode += 5;
                            kzlen -= 5;
                            break;
                        case 0xb8:
                        case 0xb9:
                        case 0xba:
                        case 0xbb:
                        case 0xbd:
                        case 0xbe:
                        case 0xbf:
                            if (*kzstate == KZSGETSIZE && cli_readint32(kzcode) == 0x0fd2) {
                                kzinitlen = kzlen - 5;
                                kzdsize   = op - 0xb8;
                                kzstate++;
                                op = 4; /* fake the register to avoid breaking out */

                                cli_dbgmsg("cli_scanpe: kriz: using #%d as size counter\n", kzdsize);
                            }
                            opsz = 4;
                            /* fall-through */
                        case 0x48:
                        case 0x49:
                        case 0x4a:
                        case 0x4b:
                        case 0x4d:
                        case 0x4e:
                        case 0x4f:
                            op &= 7;
                            if (op != kzdptr && op != kzdsize) {
                                kzcode += opsz;
                                kzlen -= opsz;
                                break;
                            }
                            /* fall-through */
                        default:
                            kzcode--;
                            kzlen++;
                            kzstate++;
                    }

                    break;
                }
                case KZSCDELTA:
                    if (op == 0xe8 && (uint32_t)cli_readint32(kzcode) < 0xff) {
                        kzlen -= *kzcode + 4;
                        kzcode += *kzcode + 4;
                        kzstate++;
                    } else {
                        *kzstate = KZSTOP;
                    }

                    break;
                case KZSPDELTA:
                    if ((op & 0xf8) == 0x58 && (kzdptr = op - 0x58) != 4) {
                        kzstate++;
                        cli_dbgmsg("cli_scanpe: kriz: using #%d as pointer\n", kzdptr);
                    } else {
                        *kzstate = KZSTOP;
                    }

                    break;
                case KZSXORPRFX:
                    kzstate++;
                    if (op == 0x3e) {
                        break;
                    }
                    /* fall-through */
                case KZSXOR:
                    if (op == 0x80 && *kzcode == kzdptr + 0xb0) {
                        kzxorlen = kzlen;
                        kzcode += +6;
                        kzlen -= +6;
                        kzstate++;
                    } else {
                        *kzstate = KZSTOP;
                    }

                    break;
                case KZSDDELTA:
                    if (op == kzdptr + 0x48)
                        kzstate++;
                    else
                        *kzstate = KZSTOP;

                    break;
                case KZSLOOP:
                    if (op == kzdsize + 0x48 && *kzcode == 0x75 && kzlen - (int8_t)kzcode[1] - 3 <= kzinitlen && kzlen - (int8_t)kzcode[1] >= kzxorlen) {
                        ret = cli_append_potentially_unwanted(ctx, "Heuristics.W32.Kriz");
                        if (ret != CL_SUCCESS) {
                            return ret;
                        }
                    }
                    cli_dbgmsg("cli_scanpe: kriz: loop out of bounds, corrupted sample?\n");
                    kzstate++;
            }
        }
    }

    /* W32.Magistr.A/B */
    if ((DCONF & PE_CONF_MAGISTR) && !is_dll && (pedata->nsections > 1) && (sections[pedata->nsections - 1].chr & 0x80000000)) {
        uint32_t rsize, vsize, dam = 0;

        vsize = sections[pedata->nsections - 1].uvsz;
        rsize = sections[pedata->nsections - 1].rsz;
        if (rsize < sections[pedata->nsections - 1].ursz) {
            rsize = sections[pedata->nsections - 1].ursz;
            dam   = 1;
        }

        if (vsize >= 0x612c && rsize >= 0x612c && ((vsize & 0xff) == 0xec)) {
            int bw = rsize < 0x7000 ? rsize : 0x7000;
            const char *tbuff;

            if ((tbuff = fmap_need_off_once(map, sections[pedata->nsections - 1].raw + (size_t)(rsize - bw), 4096))) {
                if (cli_memstr(tbuff, 4091, "\xe8\x2c\x61\x00\x00", 5)) {
                    ret = cli_append_potentially_unwanted(ctx, dam ? "Heuristics.W32.Magistr.A.dam" : "Heuristics.W32.Magistr.A");
                    if (ret != CL_SUCCESS) {
                        return ret;
                    }
                }
            }
        } else if (rsize >= 0x7000 && vsize >= 0x7000 && ((vsize & 0xff) == 0xed)) {
            int bw = rsize < 0x8000 ? rsize : 0x8000;
            const char *tbuff;

            if ((tbuff = fmap_need_off_once(map, sections[pedata->nsections - 1].raw + (size_t)(rsize - bw), 4096))) {
                if (cli_memstr(tbuff, 4091, "\xe8\x04\x72\x00\x00", 5)) {
                    ret = cli_append_potentially_unwanted(ctx, dam ? "Heuristics.W32.Magistr.B.dam" : "Heuristics.W32.Magistr.B");
                    if (ret != CL_SUCCESS) {
                        return ret;
                    }
                }
            }
        }
    }

    /* W32.Polipos.A */
    while (polipos && !is_dll && pedata->nsections > 2 && pedata->nsections < 13 && pedata->e_lfanew <= 0x800 && (pedata->opt32.Subsystem == 2 || pedata->opt32.Subsystem == 3) && pedata->file_hdr.Machine == 0x14c && pedata->opt32.SizeOfStackReserve >= 0x80000) {
        uint32_t jump, jumps[1280];
        const uint8_t *code;
        unsigned int xsjs = 0;

        if (sections[0].rsz > CLI_MAX_ALLOCATION)
            break;
        if (sections[0].rsz < 5)
            break;
        if (!(code = fmap_need_off_once(map, sections[0].raw, sections[0].rsz)))
            break;

        for (i = 0; i < sections[0].rsz - 5; i++) {
            if ((uint8_t)(code[i] - 0xe8) > 1)
                continue;

            jump = cli_rawaddr(sections[0].rva + i + 5 + cli_readint32(&code[i + 1]), sections, pedata->nsections, &err, fsize, pedata->hdr_size);
            if (err || !CLI_ISCONTAINED(sections[polipos].raw, sections[polipos].rsz, jump, 9))
                continue;

            for (j = 0; j < xsjs && jumps[j] < jump; j++) {}
            if (j < xsjs && jumps[j] == jump)
                continue;
            if (xsjs == sizeof(jumps) / sizeof(jumps[0]))
                break;
            memmove(jumps + j + 1, jumps + j, (xsjs - j) * sizeof(jumps[0]));
            jumps[j] = jump;
            xsjs++;
        }

        if (!xsjs)
            break;

        cli_dbgmsg("cli_scanpe: Polipos: Checking %u xsect jump(s)\n", xsjs);
        for (i = 0; i < xsjs; i++) {
            if (!(code = fmap_need_off_once(map, jumps[i], 9)))
                continue;

            if ((jump = cli_readint32(code)) == 0x60ec8b55 || (code[4] == 0x0ec && ((jump == 0x83ec8b55 && code[6] == 0x60) || (jump == 0x81ec8b55 && !code[7] && !code[8])))) {
                ret = cli_append_potentially_unwanted(ctx, "Heuristics.W32.Polipos.A");
                if (ret != CL_SUCCESS) {
                    return ret;
                }
            }
        }

        break;
    }

    /* Trojan.Swizzor.Gen */
    if ((DCONF & PE_CONF_SWIZZOR) && pedata->nsections > 1 && fsize > 64 * 1024 && fsize < 4 * 1024 * 1024 && pedata->dirs[2].Size) {
        struct swizz_stats *stats = calloc(1, sizeof(*stats));
        unsigned int max_directories = 1000;
        int swizz;

        if (!stats)
            return CL_EMEM;

        cli_parseres_special(pedata->dirs[2].VirtualAddress, pedata->dirs[2].VirtualAddress, map, pedata, sections, fsize, 0, 0, &max_directories, stats);
        swizz = cli_detect_swizz(stats);
        free(stats);
        if (swizz == CL_VIRUS)
            return cli_append_potentially_unwanted(ctx, "Heuristics.Trojan.Swizzor.Gen");
    }

    return CL_SUCCESS;
}

cl_error_t cli_scanpe_clamav_services_from_rust(
    cli_ctx *ctx,
    const struct cli_pe_hook_data *pedata,
    const struct cli_exe_section *sections,
    uint16_t nsections,
    uint32_t is_pe32plus,
    bool has_entrypoint,
    const char *import_md5_hex,
    const char *import_sha1_hex,
    const char *import_sha256_hex,
    uint32_t import_hash_size)
{
    cl_error_t ret;
    unsigned int i;
    int toval               = 0;
    const bool generate_mdb = cli_debug_flag && cli_always_gen_section_hash;

    if (!ctx || !pedata)
        return CL_ENULLARG;

    if (cli_json_timeout_cycle_check(ctx, &toval) != CL_SUCCESS)
        return CL_ETIMEOUT;

    for (i = 0; i < nsections; i++) {
        if (sections && sections[i].rsz && (DCONF & PE_CONF_MD5SECT) &&
            (ctx->engine->hm_mdb || generate_mdb)) {
            ret = scan_pe_section_hash_rust(ctx, ctx->fmap, &sections[i], generate_mdb);
            if (ret != CL_SUCCESS) {
                if (ret != CL_VIRUS)
                    cli_errmsg("cli_scanpe: scan_pe_section_hash_rust failed: %s!\n", cl_strerror(ret));
                return ret;
            }
        }
    }

    if (!is_pe32plus && pedata->overlays && pedata->overlays_sz > 0) {
        ret = cli_scanishield(ctx, pedata->overlays, (uint32_t)pedata->overlays_sz);
        if (ret != CL_SUCCESS)
            return ret;
    }

    ret = run_pe_bytecode_hook(ctx, pedata, sections, BC_PE_ALL, false);
    if (ret != CL_SUCCESS)
        return ret;

    if (DCONF & PE_CONF_IMPTBL) {
        ret = scan_pe_import_hashes_rust(ctx, import_md5_hex, import_sha1_hex, import_sha256_hex, import_hash_size);
        if (ret != CL_SUCCESS)
            return ret;
    }

    if (!is_pe32plus && has_entrypoint) {
        ret = scan_pe_heuristics(ctx, pedata, sections);
        if (ret != CL_SUCCESS)
            return ret;
    }

    return CL_SUCCESS;
}

cl_error_t cli_scanpe_bytecode_unpacker_from_rust(
    cli_ctx *ctx,
    const struct cli_pe_hook_data *pedata,
    const struct cli_exe_section *sections)
{
    cl_error_t ret = run_pe_bytecode_hook(ctx, pedata, sections, BC_PE_UNPACKER, true);
    return ret == CL_BREAK ? CL_SUCCESS : ret;
}

cl_error_t cli_pe_targetinfo_from_rust(
    void *peinfo_void,
    const struct cli_exe_section *sections,
    uint16_t nsections,
    uint32_t ep,
    uint32_t res_addr,
    uint32_t hdr_size,
    uint32_t vep,
    uint32_t ndatadirs,
    uint32_t is_dll,
    uint32_t is_pe32plus,
    uint32_t e_lfanew,
    uint32_t min,
    uint32_t max,
    uint32_t overlay_start,
    uint32_t overlay_size,
    const struct pe_image_data_dir *dirs,
    uintptr_t dir_count,
    const uint32_t *version_offsets,
    uintptr_t version_offset_count)
{
    struct cli_exe_info *peinfo = (struct cli_exe_info *)peinfo_void;
    size_t i;

    if (!peinfo)
        return CL_ENULLARG;

    if (nsections) {
        if (!sections)
            return CL_ENULLARG;
        peinfo->sections = (struct cli_exe_section *)cli_max_calloc(nsections, sizeof(struct cli_exe_section));
        if (!peinfo->sections)
            return CL_EMEM;
        memcpy(peinfo->sections, sections, (size_t)nsections * sizeof(struct cli_exe_section));
    }

    peinfo->ep            = ep;
    peinfo->nsections     = nsections;
    peinfo->res_addr      = res_addr;
    peinfo->hdr_size      = hdr_size;
    peinfo->vep           = vep;
    peinfo->ndatadirs     = ndatadirs;
    peinfo->is_dll        = is_dll;
    peinfo->is_pe32plus   = is_pe32plus;
    peinfo->e_lfanew      = e_lfanew;
    peinfo->min           = min;
    peinfo->max           = max;
    peinfo->overlay_start = overlay_start;
    peinfo->overlay_size  = overlay_size;

    if (dirs) {
        size_t copy_count = MIN(dir_count, sizeof(peinfo->dirs) / sizeof(peinfo->dirs[0]));
        for (i = 0; i < copy_count; i++) {
            peinfo->dirs[i].VirtualAddress = dirs[i].VirtualAddress;
            peinfo->dirs[i].Size           = dirs[i].Size;
        }
    }

    if (version_offsets && version_offset_count) {
        if (cli_hashset_init(&peinfo->vinfo, 32, 80)) {
            cli_errmsg("cli_pe_targetinfo_from_rust: Unable to init vinfo hashset\n");
            return CL_EMEM;
        }
        for (i = 0; i < version_offset_count; i++) {
            if (cli_hashset_addkey(&peinfo->vinfo, version_offsets[i])) {
                cli_errmsg("cli_pe_targetinfo_from_rust: Unable to add vinfo offset\n");
                return CL_EMEM;
            }
        }
    }

    return CL_SUCCESS;
}

int cli_scanpe(cli_ctx *ctx)
{
    if (!ctx) {
        cli_errmsg("cli_scanpe: ctx == NULL\n");
        return CL_ENULLARG;
    }

    cli_dbgmsg("cli_scanpe: using Rust executable parser\n");
    return scan_pe_rust(ctx);
}

cl_error_t cli_pe_targetinfo(cli_ctx *ctx, struct cli_exe_info *peinfo)
{
    return populate_pe_target_info_rust(ctx, peinfo);
}

/* Generate and, when debug logging is enabled, print the MD5, SHA1, or
 * SHA2-256 associated with the imphash or the individual sections. Section
 * hashes are computed after sorting sections by raw file offset.
 *
 * A few other notes:
 *  - Sections with zero raw size, sections larger than CLI_MAX_ALLOCATION, or
 *    sections whose raw data cannot be mapped do not produce a hash.
 *  - The Rust PE parser validates section ranges before hashing. Sections
 *    outside the file or without raw data do not produce a hash.
 */
cl_error_t cli_genhash_pe(cli_ctx *ctx, unsigned int class, cli_hash_type_t type)
{
    return genhash_pe_rust(ctx, class, type);
}
