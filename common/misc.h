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

#ifndef __MISC_H
#define __MISC_H
#ifndef _WIN32
#include <sys/types.h>
#include <sys/stat.h>
#include <netdb.h>
#include <netinet/in.h>
#endif
#include <stdbool.h>

#include "clamav.h"
#include "platform.h"
#include "optparser.h"
/* Maximum filenames under various systems - njh */
#ifndef NAME_MAX  /* e.g. Linux */
#ifdef MAXNAMELEN /* e.g. Solaris */
#define NAME_MAX MAXNAMELEN
#else
#ifdef FILENAME_MAX /* e.g. SCO */
#define NAME_MAX FILENAME_MAX
#endif
#endif
#endif

#ifdef HAVE_SYSTEMD
#include <systemd/sd-daemon.h>
#else
#define sd_listen_fds(u) 0
#define SD_LISTEN_FDS_START 3
#define sd_is_socket(f, a, s, l) 1
#endif

#include <limits.h>

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

#ifndef ADDR_LEN
#define ADDR_LEN 13
#endif

char *freshdbdir(void);
void print_version(const char *dbdir);
int check_flevel(void);
const char *filelist(const struct optstruct *opts, int *err);
int filecopy(const char *src, const char *dest);

#ifndef _WIN32
/*Returns 0 on success (only the child process returns.*/
int daemonize(void);

struct local_socket_path {
    int directory_fd;
    char *name;
    /* Canonical resolved parent spelling retained for absolute-route checks. */
    char *parent_path;
    struct stat identity;
    bool identity_valid;
};

/**
 * @brief A private directory used to stage a local Unix socket operation.
 *
 * The directory is created underneath a local_socket_path parent and is held
 * open while its name and identity are verified.  It is intentionally an
 * internal helper for daemon startup and cleanup code, not a public API.
 */
struct local_socket_stage {
    int directory_fd;
    char *name;
    struct stat directory_identity;
    struct stat socket_identity;
    bool socket_identity_valid;
    bool noreplace_rename_supported;
};

/**
 * @brief Open and retain the parent directory for a Unix socket path.
 *
 * Each ancestor is opened component by component without following symlinks,
 * then the resulting parent descriptor keeps later operations anchored even
 * if that ancestor is renamed meanwhile. Absolute paths may use a
 * root-owned symlink in a root-controlled lexical parent (for example,
 * /var/run -> /run or /var -> /private/var). Such aliases are resolved only
 * after verifying the link and lexical parent, and their targets are walked
 * again without following symlinks. The final socket entry is never resolved.
 * The retained parent_path is the resulting canonical absolute spelling. The
 * parent descriptor is an *at() anchor and is not guaranteed to support
 * fchdir(); use a local_socket_stage descriptor for relative bind/probe work.
 *
 * @param path      Unix socket path.
 * @param[out] socket_path Clean initialized path handle (directory_fd must be
 *                         -1). The caller must release it with
 *                         local_socket_path_close() before reuse.
 * @return 0 on success, -1 on error with errno set.
 */
int local_socket_path_open(const char *path, struct local_socket_path *socket_path);

/**
 * @brief Duplicate a canonical absolute endpoint from an anchored socket path.
 *
 * This is for an opaque listener API that accepts only an absolute pathname.
 * The returned path combines the canonical parent spelling selected and held
 * by local_socket_path_open() with the untouched, validated socket basename.
 * It never resolves or stats the final entry. Relative configured paths are
 * rejected because they cannot safely be handed to an opaque path API. This
 * conversion alone does not authorize an opaque listener bind: callers must
 * immediately preflight the canonical endpoint's ancestry with the relevant
 * local_socket_path_ancestors_allow_*() helper before handing it to such an
 * API.
 *
 * @param socket_path Open path handle from local_socket_path_open().
 * @return Newly allocated endpoint path, or NULL with errno set.
 */
char *local_socket_path_dup_absolute(const struct local_socket_path *socket_path);

/**
 * @brief Open a socket parent, creating only a missing final parent safely.
 *
 * This preserves clamd's historic behavior of creating its immediate socket
 * directory, but walks existing components without following symlinks and
 * never creates a missing intermediate ancestor. A newly-created parent uses
 * safe searchable mode 0711; LocalSocketMode controls the endpoint itself.
 * A missing final parent below a trusted absolute system alias is created
 * through the anchored canonical parent rather than by following the alias.
 * The output requirements are the same as local_socket_path_open().
 */
int local_socket_path_open_or_create_parent(const char *path, struct local_socket_path *socket_path);

/**
 * @brief Ensure the current working directory can be saved around fchdir().
 *
 * Retain a searchable inherited working directory even when it is not
 * readable. If a daemon cannot save that directory after privilege drop,
 * switch only the current directory to "/". Call this after anchoring a
 * socket path and before relative socket bind or probe operations.
 */
int local_socket_prepare_current_directory(void);

/**
 * @brief Obtain an anchored socket parent as an fchdir-capable FD.
 *
 * local_socket_path.directory_fd may intentionally be O_PATH/O_SEARCH. On
 * Linux, this duplicates the retained O_PATH descriptor so a valid
 * write-and-search-only runtime directory does not require read permission.
 * Other platforms reopen the same anchored directory. The caller closes
 * *directory_fd.
 */
int local_socket_path_open_readable_parent(const struct local_socket_path *socket_path, int *directory_fd);

/**
 * @brief Bind an AF_UNIX socket to a safe basename relative to a directory FD.
 *
 * The function saves and restores the process working directory around the
 * bind because POSIX has no bindat(2). bound is set when bind succeeded even
 * if restoring the working directory later fails.
 */
int local_socket_bind_relative(int sockfd, int directory_fd, const char *name, bool *bound);

/**
 * @brief Nonblockingly probe an AF_UNIX basename relative to a directory FD.
 *
 * On a successful probe call, *connection_errno is zero for a live listener
 * or the errno returned by connect(2), such as ECONNREFUSED for a stale
 * socket. The function itself returns -1 only when it cannot perform the
 * anchored probe.
 */
int local_socket_probe_relative(int directory_fd, const char *name, int *connection_errno);

/**
 * @brief Preflight a parent for privileged local-socket metadata handling.
 *
 * This permits a current-user-owned parent without group/other write access,
 * or a root/current-user-owned sticky parent. Access and inherited/default
 * ACLs must be inspectable and unambiguous; platforms without a supported
 * ACL inspection API fail closed for this privileged operation.
 * This check is appropriate before a listener that cannot be staged is bound;
 * callers must still use local_socket_path_chown_in_mode_protected_parent()
 * after bind to verify the resulting socket identity.
 *
 * @return 0 when the anchored parent passes the conservative policy, -1 with
 *         errno set otherwise.
 */
int local_socket_path_parent_allows_privileged_metadata(const struct local_socket_path *socket_path);

/**
 * @brief Preflight every resolved ancestor for an opaque absolute-path bind.
 *
 * Some listener libraries accept only an absolute pathname and reopen it
 * internally, rather than accepting an already anchored directory descriptor.
 * This helper requires that local_socket_path_open() received an absolute
 * path, repeats its component-wise no-symlink walk, and verifies that every
 * ancestor cannot be replaced by an untrusted principal.  Non-sticky
 * ancestors must be owned by root or the current effective user and lack
 * group/other write permission. A root-owned sticky ancestor is accepted
 * only when the child selected below it is owned by the current effective
 * user. ACL access and inherited/default ACLs must be inspectable and
 * unambiguous.
 *
 * This is the current-effective-user wrapper for
 * local_socket_path_ancestors_allow_absolute_bind_for_uid(). It is intended
 * only for a privileged caller about to hand the same absolute pathname to an
 * opaque listener library; descriptor-aware callers should use the anchored
 * helpers instead.
 *
 * @return 0 when the complete path passes the conservative policy, -1 with
 *         errno set otherwise. Relative paths are rejected with EINVAL.
 */
int local_socket_path_ancestors_allow_privileged_absolute_bind(const struct local_socket_path *socket_path);

/**
 * @brief Preflight every resolved ancestor for a service-user absolute bind.
 *
 * This is the expected-owner variant of
 * local_socket_path_ancestors_allow_privileged_absolute_bind(). It is for a
 * listener library that must reopen an absolute endpoint after privileges
 * have been dropped to @p expected_owner. Every traversed directory must be
 * owned by root, the effective user, or @p expected_owner and lack
 * group/other write permission. A root-owned sticky ancestor is accepted
 * only when its next resolved child is owned by @p expected_owner. Access and
 * inherited/default ACLs are checked wherever the platform exposes them. On
 * a platform without an ACL inspection API, a post-drop nonroot caller uses
 * the traditional mode-bit policy; a root caller fails closed. The final
 * walked parent must still match the anchored parent retained in
 * @p socket_path.
 *
 * @param socket_path   Open absolute socket path handle.
 * @param expected_owner Service account that will own the listener and any
 *                       child selected below a root-owned sticky ancestor.
 * @return 0 when the complete path passes the conservative policy, -1 with
 *         errno set otherwise. expected_owner of (uid_t)-1 is invalid.
 */
int local_socket_path_ancestors_allow_absolute_bind_for_uid(
    const struct local_socket_path *socket_path,
    uid_t expected_owner);

/**
 * @brief Obtain metadata for the final path component without following it.
 *
 * The returned metadata is relative to the directory descriptor retained by
 * local_socket_path_open().  The caller can therefore distinguish a missing
 * entry, symlink, regular file, directory, or Unix socket without reopening
 * the original absolute path.
 */
int local_socket_path_stat(const struct local_socket_path *socket_path, struct stat *statbuf);

/**
 * @brief Record the identity of the current final Unix socket.
 *
 * This validates the final component as a socket and stores its device and
 * inode in socket_path for later metadata changes or identity-aware cleanup.
 */
int local_socket_path_record_socket(struct local_socket_path *socket_path);

/**
 * @brief Determine whether the current final component is the recorded socket.
 *
 * @return 1 when it still names the recorded socket.
 * @return 0 when it is missing, changed, or no longer a socket.
 * @return -1 on an unexpected error.
 */
int local_socket_path_matches_recorded(const struct local_socket_path *socket_path);

/**
 * @brief Compatibility ownership helper for an anchored socket path.
 *
 * The final component is never followed if it is a symbolic link. Before the
 * ownership change, the entry must be a socket owned by the effective user.
 * The same socket identity is verified again afterward. This helper cannot
 * make a pathname ownership change atomic; new privileged code must instead
 * use local_socket_stage_chown_socket() after isolating the socket in a
 * local_socket_stage.
 *
 * @param socket_path Open path handle from local_socket_path_open().
 * @param owner       New owner, or (uid_t)-1 to preserve it.
 * @param group       New group, or (gid_t)-1 to preserve it.
 * @return 0 on success, -1 on error with errno set.
 */
int local_socket_path_chown(const struct local_socket_path *socket_path, uid_t owner, gid_t group);

/**
 * @brief Change socket ownership in a conservatively protected parent.
 *
 * This narrowly supports listeners that cannot use staged publication. It
 * requires the final entry to be a socket owned by the effective user and the
 * anchored parent either to be owned by that user without group/other write
 * permission, or to be a root/current-user-owned sticky directory. Where the
 * platform exposes access or inherited/default ACLs, ambiguous ACL access is
 * rejected as well. The socket identity is checked before and after
 * fchownat().
 *
 * An unsupported or uninspectable ACL query fails closed rather than treating
 * traditional mode bits as sufficient proof for this privileged operation.
 */
int local_socket_path_chown_in_mode_protected_parent(
    const struct local_socket_path *socket_path,
    uid_t owner,
    gid_t group);

/**
 * @brief Change socket permissions in a conservatively protected parent.
 *
 * This is the mode-changing counterpart to
 * local_socket_path_chown_in_mode_protected_parent(). It requires the final
 * entry to remain a socket owned by the effective user and verifies its
 * identity before and after the pathname operation. The requested mode is
 * limited to ordinary permission bits.
 */
int local_socket_path_chmod_in_mode_protected_parent(
    const struct local_socket_path *socket_path,
    mode_t mode);

/**
 * @brief Create a verified private staging directory below a socket parent.
 *
 * The returned stage has 0700 access permissions, is owned by the effective
 * user, and preserves an inherited setgid bit so a listener without an
 * explicit group retains the parent directory's socket-group behavior. It
 * remains anchored through its directory descriptor. Its access and inherited ACLs
 * are checked conservatively where the platform exposes them; ambiguous ACL
 * access causes creation to fail. If an unusually restrictive umask removes
 * owner access, creation succeeds only when the anchored parent is safe for
 * an identity-checked mode repair; otherwise it fails without changing the
 * process-wide umask. On a platform without a supported ACL inspection API,
 * nonprivileged staging retains the traditional mode-bit policy. The output
 * must be initialized with
 * directory_fd set to -1 and closed before reuse. Call
 * local_socket_stage_destroy after publishing, restoring, or discarding a
 * staged entry, then close it.
 */
int local_socket_stage_create(const struct local_socket_path *parent, struct local_socket_stage *stage);

/**
 * @brief Verify that a staging directory still has its original identity.
 */
int local_socket_stage_verify(const struct local_socket_path *parent, const struct local_socket_stage *stage);

/**
 * @brief Capture a current, expected-owner socket in a private stage.
 *
 * The final entry is first validated without following it, then moved into
 * the private stage. The final parent must pass the conservative protected
 * parent and ACL policy before the move, because POSIX provides no
 * rename-if-this-is-still-the-validated-entry primitive. The staged entry
 * must still be the same socket and have expected_owner (or any owner when
 * expected_owner is (uid_t)-1). A root caller may use an explicit service
 * owner for a socket in a root-owned sticky directory; arbitrary owners are
 * not accepted by that exception. If a trusted concurrent actor changes the
 * entry, the helper restores it without overwriting a new entry.
 *
 * Restoration first uses linkat(), which is an atomic no-overwrite operation.
 * If linkat() is unavailable for the filesystem and the platform lacks a
 * no-replace rename primitive (currently the FreeBSD implementation), a
 * restore required after a race fails conservatively and retains the opened
 * stage rather than deleting or overwriting an uncertain entry. The captured
 * socket is named parent->name inside stage->directory_fd. In that failure
 * case, callers must not discard the stage; they should preserve it for
 * operator recovery or use a separately justified protected-parent fallback.
 */
int local_socket_stage_capture_socket(
    struct local_socket_path *parent,
    uid_t expected_owner,
    struct local_socket_stage *stage);

/**
 * @brief Record the identity of a socket while it remains in a private stage.
 *
 * The staged socket is named socket_name inside stage->directory_fd. It must
 * be a Unix socket owned by the effective user, as expected for a listener
 * created by this process. The parent is used to verify that the private stage
 * was not replaced before the record is made.
 */
int local_socket_stage_record_socket(
    const struct local_socket_path *parent,
    struct local_socket_stage *stage,
    const char *socket_name);

/**
 * @brief Change ownership of a recorded socket while it remains in a private stage.
 *
 * The staged socket must retain its recorded device and inode across the
 * ownership change.
 */
int local_socket_stage_chown_socket(
    const struct local_socket_path *parent,
    struct local_socket_stage *stage,
    const char *socket_name,
    uid_t owner,
    gid_t group);

/**
 * @brief Publish a staged socket at the final path without overwriting it.
 *
 * Attempts linkat() first, then a platform no-replace rename fallback when
 * hard-link publication is unavailable.  The staged socket is named
 * socket_name inside stage->directory_fd.  On success destination records the
 * published socket identity. An existing destination is never replaced. If
 * post-publication verification or removal of the staging hard link fails,
 * this function returns -1 but leaves destination->identity_valid set to
 * identify the endpoint that was published; callers must retain the stage and
 * use identity-aware recovery rather than treating it as unpublished.
 */
int local_socket_stage_publish_socket(
    struct local_socket_stage *stage,
    const char *socket_name,
    struct local_socket_path *destination);

/**
 * @brief Restore a captured socket to its original final pathname.
 *
 * This never overwrites a new final entry.  The staged socket must be the
 * identity recorded in stage.
 */
int local_socket_stage_restore_socket(
    struct local_socket_stage *stage,
    const char *socket_name,
    struct local_socket_path *destination);

/**
 * @brief Remove the recorded socket from a private stage.
 */
int local_socket_stage_discard_socket(struct local_socket_stage *stage, const char *socket_name);

/**
 * @brief Remove a final socket only if it remains the recorded identity.
 *
 * This first requires a conservatively protected final parent, then captures
 * the final entry to a private stage before deleting it. Use this only after
 * the caller has closed its own listener; it does not probe liveness. It uses
 * linkat() for no-overwrite restoration on platforms without a no-replace
 * rename primitive. If a raced entry cannot be restored safely, it fails and
 * leaves the private stage intact rather than deleting or overwriting data.
 */
int local_socket_path_remove_recorded(struct local_socket_path *socket_path);

/**
 * @brief Remove a recorded socket only if it remains confirmed stale.
 *
 * This performs the same identity-aware removal as
 * local_socket_path_remove_recorded(), but probes the captured socket from
 * its private stage and removes it only when it reports ECONNREFUSED. It is
 * for stale-startup recovery after an earlier stale probe, which could become
 * outdated before the socket is captured. A live or uncertain listener is
 * restored without overwriting a replacement.
 */
int local_socket_path_remove_stale_recorded(struct local_socket_path *socket_path);

/**
 * @brief Remove an empty staging directory only if it is still the one opened.
 *
 * To avoid deleting a replacement in a raced shared parent, this requires a
 * conservatively protected parent: mode bits must prevent an untrusted
 * replacement and any inspectable ACL must be unambiguous. If that cannot be
 * established, this function returns an error and leaves the empty private
 * stage in place.
 */
int local_socket_stage_destroy(const struct local_socket_path *parent, struct local_socket_stage *stage);

/**
 * @brief Release a staging directory handle without deleting it.
 */
void local_socket_stage_close(struct local_socket_stage *stage);

/**
 * @brief Release a Unix socket path handle.
 */
void local_socket_path_close(struct local_socket_path *socket_path);

/*closes stdin, stdout, stderr.  This is called by daemonize, but not
 * daemonize_all_return.  Users of daemonize_all_return should call this
 * when initialization is complete.*/
int close_std_descriptors(void);

/*Returns the return value of fork.  All processes return */
int daemonize_all_return(void);

/*Parent waits for a SIGINT or the child process to exit.  If
 * it receives a SIGINT, it exits with exit code 0.  If the child
 * exits (error), it exits with the child process's exit code.
 *
 * @param user If user is supplied and this function is being called
 * as root, daemonize_parent_wait will change the parent process
 * to user before calling wait so that the child process can signal
 * the parent when it is time to exit.  The child process will still
 * return as root.
 *
 * @param log_file If user AND log_file are both supplied and this
 * function is being called as root, the ownership of log_file will
 * be changed to user.
 */
int daemonize_parent_wait(const char *const user, const char *const log_file);

/*Sends a SIGINT to the parent process.  It also closes stdin, stdout,
 * and stderr.*/
void daemonize_signal_parent(pid_t parentPid);

int drop_privileges(const char *const user, const char *const log_file);
#endif /* _WIN32 */

const char *get_version(void);
int match_regex(const char *filename, const char *pattern);
int cli_is_abspath(const char *path);
unsigned int countlines(const char *filename);

/* Checks if a virus database file or directory is older than 'days'. */
cl_error_t check_if_cvd_outdated(const char *path, long long days);

#endif
