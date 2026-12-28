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

#ifndef __SANDBOX_H
#define __SANDBOX_H

#include <stddef.h>

/** Let the process change files everywhere, e.g. to remove infected files. */
#define SANDBOX_WRITE_ANYWHERE 0x1

/** Let the process open TCP connections. */
#define SANDBOX_CONNECT_TCP 0x2

/**
 * @brief Give up access that is not needed to scan files.
 *
 * This limits what a malicious file can do if it exploits a bug in a parser.
 * After this call, the process can still read files, but it can't
 *   - run programs,
 *   - write, create, rename, or remove files outside of the writable paths,
 *   - open TCP connections,
 *   - trace other processes, or send signals to them.
 *
 * Files and sockets that are already open are not affected. The restrictions
 * can't be removed again. They apply to the calling thread and to the threads
 * that it creates later, so call this before you create other threads.
 *
 * This uses Landlock and does nothing on other systems than Linux. Older
 * kernels support only a part of the restrictions. The remaining ones are used.
 *
 * @param writable       Files, and directories with everything in them, that may still be changed. NULL and the root directory are ignored.
 * @param writable_count The number of entries in writable.
 * @param flags          SANDBOX_* flags for access that is still needed.
 * @return int           1 on success, 0 if the system doesn't support this, -1 on error, with errno set.
 */
int sandbox_enter(const char *const *writable, size_t writable_count, unsigned int flags);

#endif
