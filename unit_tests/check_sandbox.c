/*
 *  Unit tests for the sandbox of clamd and clamscan.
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

#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef HAVE_LINUX_LANDLOCK_H
#include <linux/landlock.h>
#include <sys/syscall.h>
#endif

#include "sandbox.h"

/* CTest reports this exit code as a skipped test. */
#define SKIPPED 77

static char base[] = "/tmp/check_sandbox.XXXXXX";
static char writable_dir[64], other_dir[64];
static struct sockaddr_in address;
static int failures = 0;

static void check(const char *name, bool actual, bool expected)
{
    if (actual != expected) {
        fprintf(stderr, "FAILED: %s: %s\n", name, actual ? "allowed" : "denied");
        failures++;
    }
}

static bool can_create(const char *directory)
{
    char path[128];
    int fd;

    snprintf(path, sizeof(path), "%s/new", directory);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd < 0) {
        return false;
    }
    close(fd);
    return 0 == unlink(path);
}

static bool can_open(const char *directory, int mode)
{
    char path[128];
    int fd;

    snprintf(path, sizeof(path), "%s/file", directory);
    fd = open(path, mode);
    if (fd < 0) {
        return false;
    }
    close(fd);
    return true;
}

static bool can_move(const char *from, const char *to)
{
    char source[128], target[128];

    snprintf(source, sizeof(source), "%s/file", from);
    snprintf(target, sizeof(target), "%s/moved", to);
    return 0 == rename(source, target) && 0 == rename(target, source);
}

static bool can_execute(void)
{
    int status = 0;
    pid_t pid  = fork();

    if (0 == pid) {
        execl("/bin/sh", "sh", "-c", "exit 0", (char *)NULL);
        _exit(1);
    }
    return pid > 0 && pid == waitpid(pid, &status, 0) && WIFEXITED(status) && 0 == WEXITSTATUS(status);
}

static bool can_connect(void)
{
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    bool ret   = sockfd >= 0 && 0 == connect(sockfd, (struct sockaddr *)&address, sizeof(address));

    if (sockfd >= 0) {
        close(sockfd);
    }
    return ret;
}

/* Run the checks in a child, because the restrictions can't be removed. */
static void check_sandbox(const char *name, int abi, unsigned int flags)
{
    const char *const writable[] = {writable_dir, NULL, "/", "/dev/null", "/nonexistent/directory"};
    const bool anywhere          = 0 != (flags & SANDBOX_WRITE_ANYWHERE);
    const int expected           = (abi < 1 || (anywhere && abi < 2)) ? 0 : 1;
    const bool open_access       = !expected;
    int status                   = 0;
    pid_t pid;

    fflush(NULL);
    pid = fork();
    if (0 == pid) {
        int ret = sandbox_enter(writable, sizeof(writable) / sizeof(writable[0]), flags);

        if (ret != expected) {
            fprintf(stderr, "FAILED: %s: sandbox_enter() returned %d (%s)\n", name, ret, strerror(errno));
            _exit(1);
        }

        check("read a file", can_open(other_dir, O_RDONLY), true);
        check("write to a file in a writable directory", can_open(writable_dir, O_WRONLY), true);
        check("create a file in a writable directory", can_create(writable_dir), true);
        check("write to /dev/null", NULL != freopen("/dev/null", "w", stdout), true);
        check("write to another file", can_open(other_dir, O_WRONLY), anywhere || open_access);
        check("create another file", can_create(other_dir), anywhere || open_access);
        check("move a file", can_move(other_dir, writable_dir), anywhere || open_access);
        check("run a program", can_execute(), open_access);
        check("open a TCP connection", can_connect(), abi < 4 || (flags & SANDBOX_CONNECT_TCP));
        check("send a signal", 0 == kill(getppid(), 0), abi < 6);

        if (failures) {
            fprintf(stderr, "%d checks of \"%s\" failed\n", failures, name);
        }
        _exit(failures ? 1 : 0);
    }

    if (pid < 0 || pid != waitpid(pid, &status, 0) || !WIFEXITED(status) || 0 != WEXITSTATUS(status)) {
        failures++;
    }
}

static int create_file(const char *directory)
{
    char path[128];
    int fd;

    snprintf(path, sizeof(path), "%s/file", directory);
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    return fd < 0 ? -1 : close(fd);
}

static void remove_files(const char *directory)
{
    char path[128];

    snprintf(path, sizeof(path), "%s/file", directory);
    unlink(path);
    rmdir(directory);
}

int main(void)
{
    socklen_t length = sizeof(address);
    int abi          = 0;
    int listener;

#ifdef HAVE_LINUX_LANDLOCK_H
    abi = (int)syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
#endif

    listener                = socket(AF_INET, SOCK_STREAM, 0);
    address.sin_family      = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    if (listener < 0 ||
        0 != bind(listener, (struct sockaddr *)&address, sizeof(address)) ||
        0 != listen(listener, 8) ||
        0 != getsockname(listener, (struct sockaddr *)&address, &length) ||
        NULL == mkdtemp(base)) {
        perror("Can't prepare the test");
        return 1;
    }

    snprintf(writable_dir, sizeof(writable_dir), "%s/writable", base);
    snprintf(other_dir, sizeof(other_dir), "%s/other", base);
    if (0 != mkdir(writable_dir, 0700) || 0 != mkdir(other_dir, 0700) ||
        0 != create_file(writable_dir) || 0 != create_file(other_dir)) {
        perror("Can't prepare the test");
        failures++;
    } else {
        check_sandbox("default", abi, 0);
        check_sandbox("write anywhere", abi, SANDBOX_WRITE_ANYWHERE);
        check_sandbox("connect", abi, SANDBOX_CONNECT_TCP);
    }

    remove_files(writable_dir);
    remove_files(other_dir);
    rmdir(base);

    if (failures) {
        return 1;
    }
    return abi < 1 ? SKIPPED : 0;
}
