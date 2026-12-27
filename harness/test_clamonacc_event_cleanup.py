#!/usr/bin/env python3
"""What a finished scan event leaves behind: nothing.

Every fanotify event the scanner queues owns two heap blocks besides the event
itself: a copy of the pathname (fanotif.c:259) and a copy of the kernel's
metadata (fanotif.c:250). The worker frees both once the scan is answered
(scan/thread.c:365-377). These tests count the blocks still live when the
scanner exits, using glibc's own mtrace (libc_malloc_debug.so.0 plus a small
constructor that turns it on). No scanner function is replaced.

The oracle is a difference, so it does not depend on what libcurl or
libclamav keep for the whole run: the same scanner, the same configuration,
one event against eight. Whatever the scanner keeps per event shows up seven
more times in the second run.

Shutdown is deterministic: the test sends SIGTERM only after it has read
every permission response, and the consumer's exit handler waits for the
thread pool to finish every job (onas_queue.c:276-278) before the process ends.
"""
from __future__ import annotations

import argparse
import collections
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import test_clamonacc_client as client
from test_clamonacc_startup import DEFAULT_BINARY, HERE

MALLOC_DEBUG = Path("/lib/x86_64-linux-gnu/libc_malloc_debug.so.0")
TRACE_LINE = re.compile(r"^(?:@ \S+ )?([-+<>]) (0x[0-9a-f]+)(?: (0x[0-9a-f]+))?$")
FANOTIFY_METADATA_SIZE = 24


def live_blocks(trace: Path):
    """The (size) multiset of blocks allocated and never freed."""
    live = {}
    for line in trace.read_text().splitlines():
        match = TRACE_LINE.match(line)
        if not match:
            continue
        op, address, size = match.groups()
        if op in "+>":
            live[address] = int(size, 16)
        else:
            live.pop(address, None)
    return collections.Counter(live.values())


class EventCleanup(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    @classmethod
    def setUpClass(cls):
        if not MALLOC_DEBUG.exists():
            raise AssertionError(f"ENVIRONMENT: {MALLOC_DEBUG} is missing; glibc's mtrace needs it")
        cls.artifacts = tempfile.TemporaryDirectory(prefix="clamonacc-event-cleanup-")
        cls.addClassCleanup(cls.artifacts.cleanup)
        cls.tracer = Path(cls.artifacts.name) / "malloc_trace.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-O2",
                        "-o", str(cls.tracer), str(HERE / "malloc_trace_preload.c")],
                       check=True, capture_output=True, text=True)

    def run_events(self, count):
        """Scan `count` clean files, answer each, stop; return (live blocks, path length + 1)."""
        trace = Path(self.artifacts.name) / f"trace-{count}-{self.id().rsplit('.', 1)[-1]}"
        trace.unlink(missing_ok=True)
        env = {"MALLOC_TRACE": str(trace),
               "LD_PRELOAD": f"{self.tracer}:{MALLOC_DEBUG}:{self.preload}"}
        payloads = [b"payload-%d" % index for index in range(count)]
        with self.scanning(payloads=payloads, options=("--stream",), extra_env=env) as (scanner, targets):
            for target in targets:
                self.assertEqual(scanner.event(target), 1, "a clean file was not allowed")
            self.assert_finished(scanner)
        # Every event reached clamd: the frees below follow real scans.
        self.assertEqual(scanner.daemon.streams, [[payload] for payload in payloads])
        text = trace.read_text()
        self.assertTrue(text.startswith("= Start"), "mtrace never started: " + text[:200])
        # The scanner's own allocations are in the trace (its pathname copies come from strdup).
        self.assertIn("__strdup", text)
        lengths = {len(str(target)) + 1 for target in targets}
        self.assertEqual(len(lengths), 1, lengths)
        return live_blocks(trace), lengths.pop()

    def test_no_block_survives_per_event(self):
        one, _ = self.run_events(1)
        eight, path_size = self.run_events(8)
        grown = eight - one
        self.assertEqual(grown, collections.Counter(),
                         f"blocks still live after 8 events that are not live after 1 "
                         f"(size: extra count); a pathname copy is {path_size} bytes, a "
                         f"metadata copy {FANOTIFY_METADATA_SIZE}: {dict(grown)}")

    def test_the_pathname_copy_is_freed(self):
        live, path_size = self.run_events(8)
        self.assertLess(live[path_size], 8,
                        f"{live[path_size]} blocks of {path_size} bytes (the length of each event's "
                        f"pathname copy) are still live after 8 events: {dict(live)}")

    def test_the_metadata_copy_is_freed(self):
        live, _ = self.run_events(8)
        self.assertLess(live[FANOTIFY_METADATA_SIZE], 8,
                        f"{live[FANOTIFY_METADATA_SIZE]} blocks of {FANOTIFY_METADATA_SIZE} bytes "
                        f"(one fanotify metadata copy per event) are still live after 8 events: {dict(live)}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    EventCleanup.binary = args.binary.resolve()
    EventCleanup.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
