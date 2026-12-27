#!/usr/bin/env python3
"""Pin protocol.c at the CLI, clamd wire, file-action and permission boundaries.

Run with --binary to apply the same oracle to the Rust executable. The existing
fanotify syscall fixture is the only substitution; all parsing is production C.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import tempfile
import time
import unittest

import test_clamonacc_client as client
import test_clamonacc_communication as communication
from test_clamonacc_startup import DEFAULT_BINARY, HERE, socket_directory


class ProtocolContract(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    def exchange(self, reply, *, stream=True, verdict=1, options=(), extra_conf=""):
        with self.scanning(options=(("--stream",) if stream else ()) + options,
                           reply=reply, extra_conf="OnAccessDenyOnError yes\n" + extra_conf) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), verdict)
            result = self.assert_finished(scanner)
        command = (b"zINSTREAM\0" if stream else
                   b"zCONTSCAN " + os.fsencode(targets[0]) + b"\0")
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [command])
        return result

    def error_suffix(self, suffix, *, stream):
        # Verbose mode prints both debug and info records to stdout.
        result = self.exchange(b"daemon-name: " + suffix + b"\0", stream=stream, verdict=2)
        printed = b"Permission denied. ERROR" if stream and suffix.startswith(b"lstat()") else suffix
        record = ("{tmp}/sample-0" if stream else "daemon-name") + ": " + printed.decode() + "\n"
        self.assertIn(record, result["log"])
        self.assertIn(record, result["stdout"])
        if suffix != b"fixture failure ERROR":
            self.assertIn("Daemon could not find or access", result["log"])
            self.assertNotIn("Unexpected issue", result["stdout"])
        else:
            self.assertIn("Unexpected issue; Daemon failed to scan", result["stdout"])

    def test_signature_colon_without_space_truncates_signature(self):
        result = self.exchange(b"stream: Family:Variant FOUND\0", verdict=2)
        self.assertIn("{tmp}/sample-0: Family FOUND\n", result["stdout"])
        self.assertNotIn("Variant", result["stdout"])

    def test_signature_colon_with_space_keeps_only_last_component(self):
        result = self.exchange(b"stream: Family: Variant FOUND\0", verdict=2)
        self.assertIn("{tmp}/sample-0: Variant FOUND\n", result["stdout"])
        self.assertNotIn("Family", result["stdout"])

    def test_signature_parenthesized_colon_is_stripped(self):
        result = self.exchange(b"stream: Family(012345:6789) FOUND\0", verdict=2)
        self.assertIn("{tmp}/sample-0: Family FOUND\n", result["stdout"])
        self.assertNotIn("012345", result["stdout"])







    def test_unknown_command_prefix_uses_command_diagnostic(self):
        result = self.exchange(b"UNKNOWN COMMAND and more\0", verdict=2)
        self.assertIn('clamd replied "UNKNOWN COMMAND". Command was INSTREAM', result["log"])

    def test_no_reply_after_file_disappears_reports_stat_failure_and_denies_when_configured(self):
        def remove_and_close(command):
            Path(os.fsdecode(command.split(b" ", 1)[1][:-1])).unlink()
            return None

        result = self.exchange(remove_and_close, stream=False, verdict=2)
        self.assertIn("{tmp}/sample-0: stat() failed with No such file or directory, "
                      "clamd may not be responding\n", result["stdout"])
        self.assertNotIn("{tmp}/sample-0: no reply from clamd", result["stdout"])

    def test_found_then_error_preserves_infection_and_both_outputs(self):
        result = self.exchange(b"stream: Fixture FOUND\0stream: fixture ERROR\0", verdict=2)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])
        self.assertIn("{tmp}/sample-0: fixture ERROR\n", result["stdout"])

    def test_error_then_found_preserves_both_outputs(self):
        result = self.exchange(b"stream: fixture ERROR\0stream: Fixture FOUND\0", verdict=2)
        self.assertIn("{tmp}/sample-0: fixture ERROR\n", result["stdout"])
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])


    def test_error_then_parse_failure_still_denies(self):
        result = self.exchange(b"stream: fixture ERROR\0malformed record\0", verdict=2)
        self.assertIn("{tmp}/sample-0: fixture ERROR\n", result["stdout"])
        self.assertIn("Internal issue; Failed to parse reply from daemon", result["stdout"])

    def test_allmatch_emits_exact_command_and_logs_every_signature(self):
        with self.scanning(options=("--allmatch",),
                           reply=b"daemon-name: First FOUND\0daemon-name: Second FOUND\0") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            result = self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 +
                         [b"zALLMATCHSCAN " + os.fsencode(targets[0]) + b"\0"])
        self.assertIn("{tmp}/sample-0: First FOUND\n", result["stdout"])
        self.assertIn("{tmp}/sample-0: Second FOUND\n", result["stdout"])

    def test_allmatch_counts_different_local_filenames(self):
        with self.scanning(payloads=(b"one", b"two"), options=("--allmatch",),
                           reply=b"daemon-name: Fixture FOUND\0") as (scanner, targets):
            for target in targets:
                self.assertEqual(scanner.event(target), 2)
            result = self.assert_finished(scanner)
        for index in range(2):
            self.assertIn(f"{{tmp}}/sample-{index}: Fixture FOUND\n", result["stdout"])
        self.assertEqual(scanner.daemon.commands[3:],
                         [b"zALLMATCHSCAN " + os.fsencode(target) + b"\0" for target in targets])


    def test_stream_option_takes_precedence_over_allmatch(self):
        result = self.exchange(b"stream: Fixture FOUND\0", verdict=2, options=("--allmatch",))
        self.assertIn("client setup to scan via streaming", result["log"])

    def test_multiscan_emits_exact_command(self):
        with self.scanning(options=("--multiscan",), reply=b"daemon-name: Fixture FOUND\0") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            result = self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 +
                         [b"zMULTISCAN " + os.fsencode(targets[0]) + b"\0"])
        self.assertIn("daemon-name: Fixture FOUND\n", result["stdout"])




    def test_retry_exhaustion_clears_error_and_allows_access(self):
        with self.scanning(extra_conf="OnAccessDenyOnError yes\nOnAccessRetryAttempts 2\n",
                           reply=b"daemon-name: fixture failure ERROR\0") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            result = self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 +
                         [b"zCONTSCAN " + os.fsencode(targets[0]) + b"\0"] * 3)
        self.assertEqual(result["stdout"].count("daemon-name: fixture failure ERROR\n"), 3)

    def directory_event(self, *, stream):
        # A real directory descriptor exercises fstat/S_ISDIR. Keep it open in
        # the controller and inherit the same descriptor number in the scanner.
        with tempfile.TemporaryDirectory(prefix="clamonacc-directory-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            target = tmp / "directory"
            target.mkdir()
            fd = os.open(target, os.O_RDONLY | os.O_DIRECTORY)
            try:
                with socket_directory(directory) as descriptor:
                    scanner = client.Scanner(self, tmp, descriptor, inherited=(fd,),
                                             options=("--stream",) if stream else (),
                                             reply=None)
                    scanner.target_fds = {target: fd}
                    try:
                        scanner.ready()
                        self.assertEqual(scanner.event(target), 1)
                        result = self.assert_finished(scanner)
                    finally:
                        scanner.close()
            finally:
                os.close(fd)
        self.assertNotIn("no reply from clamd", result["stdout"])
        self.assertNotIn("ERROR", result["log"])
        self.assertEqual(scanner.daemon.streams, [])
        return [command for command in scanner.daemon.commands if command], target

    def test_stream_directory_descriptor_is_skipped_before_command(self):
        commands, _ = self.directory_event(stream=True)
        self.assertEqual(commands, [b"zPING\0"] * 3)

    def test_directory_forces_stream_without_explicit_stream_option(self):
        # client.c forces STREAM for every non-regular object. The protocol's
        # CONTSCAN-directory/no-reply branch cannot be reached this way.
        commands, _ = self.directory_event(stream=False)
        self.assertEqual(commands, [b"zPING\0"] * 3)

    def inotify_exchange(self, payload, *, fdpass=False):
        # Real inotify events carry a pathname, unlike fanotify's open fd. Move
        # a completed file into a private watched directory to avoid write races
        # and to keep scanner.log outside the watch (preventing feedback loops).
        with tempfile.TemporaryDirectory(prefix="clamonacc-path-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            watched = tmp / "watched"
            watched.mkdir()
            pending = tmp / "pending"
            pending.write_bytes(payload)
            target = watched / "sample"
            conf = ("LocalSocket {sock}\nOnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\n"
                    "OnAccessIncludePath {tmp}/watched\nOnAccessExtraScanning yes\nOnAccessCurlTimeout 500\n")
            with socket_directory(directory) as descriptor:
                scanner = client.Scanner(self, tmp, descriptor, conf=conf,
                                         options=("--fdpass" if fdpass else "--stream",),
                                         reply=communication.Reply((b"daemon-name: Fixture FOUND\0",)),
                                         daemon_factory=communication.FramedClamd)
                try:
                    scanner.ready()
                    deadline = time.monotonic() + 30
                    while "extra scanning on inotify events enabled" not in scanner.log():
                        self.assertLess(time.monotonic(), deadline, scanner.log())
                        time.sleep(.01)
                    pending.rename(target)
                    finding = str(target) + ": Fixture FOUND\n"
                    while finding not in scanner.log():
                        self.assertLess(time.monotonic(), deadline, scanner.log())
                        time.sleep(.01)
                    result = self.assert_finished(scanner)
                finally:
                    scanner.close()
            # FILDES also opens a curl connection that sends no command; its
            # close can be recorded before or after the descriptor connection.
            self.assertEqual([command for command in scanner.daemon.commands if command], [b"zPING\0"] * 3 +
                             [b"zFILDES\0" if fdpass else b"zINSTREAM\0"])
            if fdpass:
                self.assertEqual(scanner.daemon.passed_files, [payload])
            else:
                self.assertEqual(scanner.daemon.streams, [[payload]] if payload else [[]])
            self.assertTrue(target.exists())
            self.assertIn("{tmp}/watched/sample: Fixture FOUND\n", result["stdout"])
            self.assertIn("ClamInotif: stopped\n", result["stdout"])





for _name, _suffix in (
    ("missing", b"No such file or directory. ERROR"),
    ("cannot_open", b"Can't open file or directory ERROR"),
    ("access_denied", b"Access denied. ERROR"),
    ("cannot_access", b"Can't access file ERROR"),
    ("lstat_denied", b"lstat() failed: Permission denied. ERROR"),
    ("generic", b"fixture failure ERROR"),
):
    for _stream in (False, True):
        def _test(self, suffix=_suffix, stream=_stream):
            self.error_suffix(suffix, stream=stream)

        setattr(ProtocolContract, f"test_{'stream' if _stream else 'contscan'}_{_name}_error", _test)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    ProtocolContract.binary = args.binary.resolve()
    ProtocolContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
