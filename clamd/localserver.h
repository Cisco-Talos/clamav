/*
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2007-2013 Sourcefire, Inc.
 *
 *  Authors: Tomasz Kojm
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

#ifndef __LOCALSERVER_H
#define __LOCALSERVER_H

#include "optparser.h"

#ifndef _WIN32
#include "misc.h"

/**
 * @brief Create or obtain clamd's local listener.
 *
 * For a locally created filesystem socket, socket_path receives the anchored
 * published identity that the caller must remove with
 * local_socket_path_remove_recorded() during shutdown. Systemd-provided
 * sockets leave socket_path uninitialized.
 */
int localserver(const struct optstruct *opts, struct local_socket_path *socket_path);
#else
int localserver(const struct optstruct *opts);
#endif

#endif
