#!/usr/bin/env python3
"""How the directory thread sizes its watch table from fs.inotify.max_user_watches.

onas_ddd_init (inotif/inotif.c:138-171) reads the sysctl text, parses it with
strtol, and allocates a lookup table of twice that many pointers. A negative
value is replaced by 0x10000 (line 157-158); a zero value makes the init fail.

A container often mounts /proc/sys read-only and refuses user namespaces, so no test
can set the sysctl. watch_limit_preload.c serves the text the kernel would
report from a file instead, for that one path. The table's size is read from
glibc's mtrace record of the scanner's calloc. The directory thread's outcome
is read from the scanner's own log. No scanner function is replaced.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest

import test_clamonacc_client as client
from test_clamonacc_startup import DEFAULT_BINARY, HERE, socket_directory

MALLOC_DEBUG = Path("/lib/x86_64-linux-gnu/libc_malloc_debug.so.0")
POINTER = 8
FALLBACK_WATCHES = 0x10000
WATCHING = "ClamInotif: watching '{tmp}/keep' (and all sub-directories)"
FAILED = "ClamInotif: failed to initialize DDD system"


def allocations(trace: Path):
    """Sizes of every block the process allocated (freed or not)."""
    sizes = []
    for line in trace.read_text().splitlines():
        match = re.match(r"^(?:@ \S+ )?[+>] 0x[0-9a-f]+ (0x[0-9a-f]+)$", line)
        if match:
            sizes.append(int(match.group(1), 16))
    return sizes


class WatchLimit(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    assert_finished = client.ClientContract.assert_finished

    @classmethod
    def setUpClass(cls):
        if not MALLOC_DEBUG.exists():
            raise AssertionError(f"ENVIRONMENT: {MALLOC_DEBUG} is missing; glibc's mtrace needs it")
        cls.artifacts = tempfile.TemporaryDirectory(prefix="clamonacc-watch-limit-")
        cls.addClassCleanup(cls.artifacts.cleanup)
        art = Path(cls.artifacts.name)
        cls.shims = []
        for source in ("watch_limit_preload.c", "malloc_trace_preload.c"):
            out = art / source.replace("_preload.c", ".so")
            subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-O2",
                            "-o", str(out), str(HERE / source), "-ldl"],
                           check=True, capture_output=True, text=True)
            cls.shims.append(out)

    def wait_for(self, scanner, *texts):
        deadline = time.monotonic() + 30
        while True:
            log = scanner.log()
            for text in texts:
                if text in log:
                    return text
            self.assertIsNone(scanner.process.poll(), log)
            self.assertLess(time.monotonic(), deadline, log)
            time.sleep(0.01)

    @contextmanager
    def ddd_scanner(self, sysctl_text):
        with tempfile.TemporaryDirectory(prefix="clamonacc-watch-limit-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            (tmp / "keep").mkdir()
            (tmp / "max_user_watches").write_text(sysctl_text)
            trace = tmp / "malloc.trace"
            env = {"FAKE_MAX_USER_WATCHES": str(tmp / "max_user_watches"),
                   "MALLOC_TRACE": str(trace),
                   "LD_PRELOAD": ":".join(map(str, (*self.shims, MALLOC_DEBUG, self.preload)))}
            conf = ("LocalSocket {sock}\nOnAccessMaxThreads 1\n"
                    "OnAccessExcludeUID 4294967294\nOnAccessIncludePath {tmp}/keep\n")
            with socket_directory(directory) as descriptor:
                scanner = client.Scanner(self, tmp, descriptor, conf=conf, extra_env=env)
                try:
                    scanner.ready()
                    scanner.trace = trace
                    yield scanner
                finally:
                    scanner.close()

    def assert_table_and_watching(self, sysctl_text, watches):
        with self.ddd_scanner(sysctl_text) as scanner:
            outcome = self.wait_for(scanner, scanner.sub(WATCHING), FAILED)
            self.assertEqual(outcome, scanner.sub(WATCHING), scanner.log())
            result = self.assert_finished(scanner)
            sizes = allocations(scanner.trace)
        self.assertNotIn(FAILED, result["log"])
        want = 2 * watches * POINTER
        self.assertIn(want, sizes,
                      f"no {want}-byte block (2 x {watches} watch pointers) was allocated for "
                      f"max_user_watches={sysctl_text!r}")
        return sizes

    def test_the_table_holds_two_pointers_per_reported_watch(self):
        sizes = self.assert_table_and_watching("1000\n", 1000)
        # The fallback size is not used when the value is valid.
        self.assertNotIn(2 * FALLBACK_WATCHES * POINTER, sizes)

    def test_the_table_follows_a_second_reported_value(self):
        sizes = self.assert_table_and_watching("1536\n", 1536)
        self.assertNotIn(2 * 1000 * POINTER, sizes)
        self.assertNotIn(2 * FALLBACK_WATCHES * POINTER, sizes)

    def test_a_negative_value_falls_back_to_65536_watches(self):
        self.assert_table_and_watching("-1\n", FALLBACK_WATCHES)

    def test_a_zero_value_fails_the_directory_thread_and_the_scanner_stays_up(self):
        with self.ddd_scanner("0\n") as scanner:
            outcome = self.wait_for(scanner, scanner.sub(WATCHING), FAILED)
            self.assertEqual(outcome, FAILED, scanner.log())
            time.sleep(0.2)
            self.assertIsNone(scanner.process.poll(), "the scanner exited after the DDD init failed")
            result = self.assert_finished(scanner, error=FAILED)
        self.assertNotIn("ClamInotif: watching '", result["log"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    WatchLimit.binary = args.binary.resolve()
    WatchLimit.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
