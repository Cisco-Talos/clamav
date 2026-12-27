#!/usr/bin/env python3
"""Characterize how onas_get_opt_list (misc/utils.c) reads a path list whose last line has no newline.

The reader replaces the last byte of every line it reads with a NUL (utils.c:181), whether or not that
byte is a newline. getline() returns the last line WITHOUT a "\\n" when the file does not end with one,
so for that line the byte replaced is the path's final character. These tests pin what the scanner does
with such a list: which directory it ends up watching or excluding, and what it says about the name it
was given. The same reader serves --watch-list and --exclude-list (inotif.c:495 and :565).

Only the fanotify syscall fixture is substituted; the list reader runs production C code. The scanner
shape is test_clamonacc_utils.py's (its tests are not inherited, so nothing runs twice).
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest

import test_clamonacc_client as client
from test_clamonacc_startup import DEFAULT_BINARY, HERE, socket_directory

READY = "extra scanning on inotify events enabled"
WATCHING, EXCLUDING = "ClamInotif: watching '", "ClamInotif: excluding '"


def announced(log, key):
    """Every path the scanner announced with `key`, in order."""
    return [line.split(key, 1)[1].split("'", 1)[0] for line in log.splitlines() if key in line]


class ListWithoutNewline(unittest.TestCase):
    """The tree under {tmp}:
         keep/           the conf's OnAccessIncludePath, so always in the table
         keep/skip/      a sub-directory of the watch root
         skip/, ski/     top-level directories a --watch-list can add ("ski" is "skip" without its end)
         plain           an ordinary file
       "kee", "keep/ski" and "keep/skipa" are deliberately NOT directories."""

    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    assert_finished = client.ClientContract.assert_finished

    def run_with_lists(self, watch="", exclude=None):
        """Start the scanner with `watch` as its --watch-list and, if given, `exclude` as its
        --exclude-list, each written byte for byte ({tmp} = the test's directory); let it read them;
        stop it with one SIGTERM. Returns the log with that directory written back as "{tmp}"."""
        with tempfile.TemporaryDirectory(prefix="clamonacc-lists-nn-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            for name in ("keep", "keep/skip", "skip", "ski"):
                (tmp / name).mkdir()
            (tmp / "plain").write_text("not a directory")
            options = []
            (tmp / "watch.list").write_text(watch.replace("{tmp}", str(tmp)))
            options.append("--watch-list={tmp}/watch.list")
            if exclude is not None:
                (tmp / "exclude.list").write_text(exclude.replace("{tmp}", str(tmp)))
                options.append("--exclude-list={tmp}/exclude.list")
            conf = ("LocalSocket {sock}\nOnAccessMaxThreads 1\n"
                    "OnAccessExcludeUID 4294967294\nOnAccessIncludePath {tmp}/keep\n"
                    "OnAccessExtraScanning yes\n")
            with socket_directory(directory) as descriptor:
                scanner = client.Scanner(self, tmp, descriptor, conf=conf, options=tuple(options))
                try:
                    scanner.ready()
                    deadline = time.monotonic() + 30
                    while READY not in scanner.log():
                        self.assertIsNone(scanner.process.poll(), scanner.log())
                        self.assertLess(time.monotonic(), deadline, scanner.log())
                        time.sleep(.01)
                    result = self.assert_finished(scanner)
                finally:
                    scanner.close()
            return result["log"].replace(str(tmp), "{tmp}")

    # ---- --watch-list: the last entry, without its newline, loses its last character ----------------

    def test_with_a_newline_after_the_last_entry_each_entry_is_watched_as_written(self):
        # The control for the three tests below.
        log = self.run_with_lists("{tmp}/ski\n{tmp}/skip\n")
        self.assertEqual(announced(log, WATCHING), ["{tmp}/keep", "{tmp}/ski", "{tmp}/skip"])
        self.assertNotIn("could not stat", log)

    def test_without_a_newline_the_last_entry_names_the_directory_it_is_shortened_to(self):
        # The last entry is {tmp}/skip, which becomes {tmp}/ski: a directory, and already in the table
        # from the entry before it. So the watch-list walk adds nothing for it (inotif.c:503) and
        # the directory the list named is never watched. Nothing in the log says so: the only sign is
        # that {tmp}/skip, a directory the list names, is never announced.
        log = self.run_with_lists("{tmp}/ski\n{tmp}/skip")
        self.assertEqual(announced(log, WATCHING), ["{tmp}/keep", "{tmp}/ski"])
        self.assertNotIn("watching '{tmp}/skip'", log)
        self.assertNotIn("could not stat", log)

    def test_without_a_newline_a_last_entry_shortened_to_a_missing_directory_is_skipped_under_that_name(self):
        # The only entry is {tmp}/keep, which becomes {tmp}/kee: not a directory here. The reader
        # cannot stat it and says so about the shortened name.
        log = self.run_with_lists("{tmp}/keep")
        self.assertIn("could not stat '{tmp}/kee'", log)
        self.assertNotIn("could not stat '{tmp}/keep'", log)
        self.assertEqual(announced(log, WATCHING), ["{tmp}/keep"])      # by the conf line alone

    def test_without_a_newline_a_last_entry_shortened_to_an_ordinary_file_is_skipped_under_that_name(self):
        # The last entry is {tmp}/plainx, which becomes {tmp}/plain: an ordinary file here, so the
        # reader's next check refuses it, again under the shortened name. The entry before it is
        # intact, which shows the loss is the last line's alone.
        log = self.run_with_lists("{tmp}/skip\n{tmp}/plainx")
        self.assertIn("'{tmp}/plain' is not a directory", log)
        self.assertNotIn("watching '{tmp}/plain", log)
        self.assertEqual(announced(log, WATCHING), ["{tmp}/keep", "{tmp}/skip"])

    # ---- --exclude-list: the same reader, so the same loss ----------------------------------------

    def test_an_exclude_entry_with_a_newline_excludes_the_directory_it_names(self):
        log = self.run_with_lists("", "{tmp}/keep/skip\n")
        self.assertEqual(announced(log, EXCLUDING), ["{tmp}/keep/skip"])

    def test_an_exclude_entry_without_a_newline_can_silently_exclude_nothing(self):
        # The exclusion names {tmp}/skia, which becomes {tmp}/ski: a directory (so the reader keeps
        # it) that is not in the table. The exclusion walk looks it up, does not find it, and moves on
        # without a word: the exclusion the list meant is not applied and nothing says so.
        log = self.run_with_lists("", "{tmp}/keep/skip\n{tmp}/skia")
        self.assertEqual(announced(log, EXCLUDING), ["{tmp}/keep/skip"])
        self.assertNotIn("could not stat", log)
        self.assertNotIn("excluding '{tmp}/ski'", log)

    def test_an_exclude_entry_without_a_newline_excludes_the_directory_it_is_shortened_to(self):
        # The exclusion names {tmp}/keep/skipa, which becomes {tmp}/keep/skip: a watched directory the
        # list never named, and it is excluded.
        log = self.run_with_lists("", "{tmp}/keep/skipa")
        self.assertEqual(announced(log, EXCLUDING), ["{tmp}/keep/skip"])
        self.assertNotIn("could not stat", log)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    ListWithoutNewline.binary = args.binary.resolve()
    ListWithoutNewline.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining], verbosity=2)
