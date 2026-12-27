#!/usr/bin/env python3
"""Characterize utils.c through real config files and fanotify events.

Only the established fanotify syscall fixture is substituted. NSS, /proc,
list-file parsing, scanner and clamd client all execute production C code.
Deleting UID/name iteration or any list-file skip branch breaks these pins.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import pwd
import struct
import tempfile
import time
import unittest

import test_clamonacc_client as client
from test_clamonacc_startup import DEFAULT_BINARY, HERE, socket_directory


class UtilsContract(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    def wait_log(self, scanner, message):
        deadline = time.monotonic() + 30
        while message not in scanner.log():
            self.assertIsNone(scanner.process.poll(), scanner.log())
            self.assertLess(time.monotonic(), deadline, scanner.log())
            time.sleep(.01)

    def owner_event(self, exclusions, *, excluded, pid=None, diagnostic=None):
        conf = ("LocalSocket {sock}\nOnAccessMaxThreads 1\n"
                "OnAccessDisableDDD yes\nOnAccessIncludePath {tmp}\n" + exclusions)
        with self.scanning(conf=conf, options=("--stream",)) as (scanner, targets):
            fd = scanner.target_fds[targets[0]]
            event_pid = os.getpid() if pid is None else pid(scanner)
            scanner.fan.sendall(struct.pack("=IBBHQii", 24, 3, 0, 24,
                                             0x10000, fd, event_pid))
            self.assertEqual(scanner.fan.recv(8), struct.pack("=iI", fd, 1))
            result = self.assert_finished(scanner)
        # The permission response is the synchronization boundary: a scan has
        # finished or exclusion has settled it before SIGTERM is sent.
        self.assertEqual(scanner.daemon.streams, [] if excluded else [[b"sample"]])
        self.assertEqual("skipped (excluded UID)" in result["log"],
                         excluded and event_pid != scanner.process.pid)
        if diagnostic:
            self.assertIn(diagnostic, result["log"])

    def test_current_scanner_pid_is_always_excluded(self):
        self.owner_event("OnAccessExcludeUID 4294967294\n", excluded=True,
                         pid=lambda scanner: scanner.process.pid)

    def test_uid_list_walks_past_mismatch_to_current_owner(self):
        # A nonzero UID is required because optparser disables UID zero.
        if os.getuid() == 0:
            self.skipTest("fixture needs a non-root controller UID")
        self.owner_event(f"OnAccessExcludeUID 4294967294\nOnAccessExcludeUID {os.getuid()}\n",
                         excluded=True)

    def test_uid_list_miss_scans(self):
        self.owner_event("OnAccessExcludeUID 4294967294\nOnAccessExcludeUID 4294967293\n",
                         excluded=False)

    def test_username_list_walks_past_mismatch_to_current_owner(self):
        name = pwd.getpwuid(os.getuid()).pw_name
        self.owner_event(f"OnAccessExcludeUname clamonacc-fixture-nobody\nOnAccessExcludeUname {name}\n",
                         excluded=True)

    def test_username_list_miss_scans(self):
        self.owner_event("OnAccessExcludeUname clamonacc-fixture-nobody\n", excluded=False)

    def test_root_option_excludes_real_root_process(self):
        self.assertEqual(Path('/proc/1').stat().st_uid, 0)
        self.owner_event("OnAccessExcludeRootUID yes\n", excluded=True,
                         pid=lambda scanner: 1)

    def test_root_option_does_not_exclude_nonroot_process(self):
        if os.getuid() == 0:
            self.skipTest("fixture needs a non-root controller UID")
        self.owner_event("OnAccessExcludeRootUID yes\n", excluded=False)

    def test_vanished_process_scans_with_diagnostic(self):
        # i32::MAX exceeds Linux's pid_max, so this cannot target a live task.
        self.assertLess(int(Path('/proc/sys/kernel/pid_max').read_text()), 2147483647)
        self.owner_event("OnAccessExcludeUID 4294967294\n", excluded=False,
                         pid=lambda scanner: 2147483647,
                         diagnostic="vanished before UIDs could be excluded; scanning anyway")

    @contextmanager
    def list_scanner(self, watch, exclude=None):
        with tempfile.TemporaryDirectory(prefix="clamonacc-lists-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            (tmp / "keep").mkdir()
            (tmp / "keep" / "child").mkdir()
            (tmp / "skip").mkdir()
            (tmp / "ordinary-file").write_text("not a directory")
            options = ["--watch-list={tmp}/watch.list"]
            if watch is not None:
                (tmp / "watch.list").write_text(watch.replace("{tmp}", str(tmp)))
            if exclude is not None:
                options.append("--exclude-list={tmp}/exclude.list")
                (tmp / "exclude.list").write_text(exclude.replace("{tmp}", str(tmp)))
            conf = ("LocalSocket {sock}\nOnAccessMaxThreads 1\n"
                    "OnAccessExcludeUID 4294967294\nOnAccessIncludePath {tmp}/keep\n"
                    "OnAccessExtraScanning yes\n")
            with socket_directory(directory) as descriptor:
                scanner = client.Scanner(self, tmp, descriptor, conf=conf,
                                         options=tuple(options))
                try:
                    yield scanner
                finally:
                    scanner.close()

    def test_watch_list_skips_missing_file_and_root_then_watches_directory(self):
        with self.list_scanner("{tmp}/missing\n{tmp}/ordinary-file\n/\n{tmp}/skip\n") as scanner:
            scanner.ready()
            self.wait_log(scanner, "extra scanning on inotify events enabled")
            result = self.assert_finished(scanner)
        self.assertIn("could not stat '{tmp}/missing'", result["log"])
        self.assertIn("'{tmp}/ordinary-file' is not a directory", result["log"])
        self.assertIn("ignoring path '/' while DDD is enabled", result["log"])
        self.assertIn("watching '{tmp}/skip' (and all sub-directories)", result["log"])

    def test_exclude_list_removes_a_watched_directory(self):
        with self.list_scanner("{tmp}/keep\n", "{tmp}/keep/child\n") as scanner:
            scanner.ready()
            self.wait_log(scanner, "extra scanning on inotify events enabled")
            result = self.assert_finished(scanner)
        self.assertIn("excluding '{tmp}/keep/child' (and all sub-directories)", result["log"])

    def test_empty_watch_list_adds_no_directory(self):
        with self.list_scanner("") as scanner:
            scanner.ready()
            self.wait_log(scanner, "extra scanning on inotify events enabled")
            result = self.assert_finished(scanner)
        self.assertNotIn("could not parse include list", result["log"])
        self.assertNotIn("watching '{tmp}/skip'", result["log"])

    def test_missing_watch_list_reports_open_error(self):
        with self.list_scanner(None) as scanner:
            scanner.ready()
            self.wait_log(scanner, "could not parse include list")
            result = self.assert_finished(scanner, error="could not open path list file")
        self.assertIn("could not open path list file `{tmp}/watch.list'", result["log"])
        self.assertIn("could not parse include list", result["log"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    UtilsContract.binary = args.binary.resolve()
    UtilsContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
