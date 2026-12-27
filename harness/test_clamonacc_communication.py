#!/usr/bin/env python3
"""Characterize clamd framing through the scanner CLI and permission responses.

Both the libcurl and Unix FILDES transports use real sockets. --binary can
select the Rust rewrite. Only the existing fanotify syscall shim is substituted.
"""
from __future__ import annotations

import argparse
import array
from dataclasses import dataclass
import os
from pathlib import Path
import socket
import struct
import threading
import time
import unittest

import test_clamonacc_client as client
from test_clamonacc_startup import DEFAULT_BINARY, HERE


@dataclass(frozen=True)
class Reply:
    chunks: tuple[bytes, ...]
    delay: float = 0
    hold: float = 0


class FramedClamd(client.WireClamd):
    """Handle the extra FILDES connection independently of the curl connection."""

    def __init__(self, address, replies):
        self.workers = []
        self.passed_files = []
        self._command_positions = {}
        super().__init__(address, replies)

    def serve(self):
        # Drain connections made before the scanner exits. At close the
        # listener's first empty accept interval ends the recorder.
        while True:
            try:
                conn, _ = self.listener.accept()
            except socket.timeout:
                if self.stop.is_set():
                    return
                continue
            # Accept order is stable even if a later worker reads first.
            self._command_positions[conn] = len(self.commands)
            self.commands.append(b"")
            worker = threading.Thread(target=self._handle_connection, args=(conn,))
            self.workers.append(worker)
            worker.start()

    def _handle_connection(self, conn):
        try:
            self.handle(conn)
        finally:
            del self._command_positions[conn]

    def handle(self, conn):
        try:
            with conn:
                conn.settimeout(10)
                command = b""
                while not command.endswith(b"\0"):
                    part = conn.recv(1)
                    if not part:
                        break
                    command += part
                self.commands[self._command_positions[conn]] = command
                if not command or command == b"zPING\0":
                    return
                if command == b"zINSTREAM\0":
                    frames = []
                    while True:
                        length = struct.unpack("!I", self.read_exact(conn, 4))[0]
                        if not length:
                            break
                        frames.append(self.read_exact(conn, length))
                    self.streams.append(frames)
                elif command == b"zFILDES\0":
                    data, ancillary, flags, _ = conn.recvmsg(1, socket.CMSG_SPACE(4))
                    descriptors = array.array("i")
                    for level, kind, value in ancillary:
                        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                            descriptors.frombytes(value)
                    try:
                        if data != b"\0" or len(descriptors) != 1 or flags:
                            raise AssertionError((data, ancillary, flags))
                        self.passed_files.append(os.pread(descriptors[0], 1024 * 1024, 0))
                    finally:
                        for descriptor in descriptors:
                            os.close(descriptor)
                else:
                    raise AssertionError(command)
                reply = self.replies
                if self.stop.wait(reply.hold):
                    return
                for index, chunk in enumerate(reply.chunks):
                    if index and self.stop.wait(reply.delay):
                        return
                    conn.sendall(chunk)
        except Exception as exc:
            self.errors.append(exc)

    def close(self):
        self.stop.set()
        self.thread.join(3)
        self.listener.close()
        for worker in self.workers:
            worker.join(10)
        if self.thread.is_alive() or any(worker.is_alive() for worker in self.workers):
            raise AssertionError("clamd worker did not stop")
        if self.errors:
            raise AssertionError(self.errors)


class CommunicationContract(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    def exchange(self, reply, *, fdpass=False, verdict=1, error=None,
                 payload=b"sample", extra_conf="OnAccessDenyOnError yes\n", curl_timeout=500):
        with self.scanning(payloads=(payload,), options=("--fdpass" if fdpass else "--stream",),
                           extra_conf=extra_conf, reply=reply,
                           daemon_factory=FramedClamd, curl_timeout=curl_timeout) as (scanner, targets):
            before = time.monotonic()
            self.assertEqual(scanner.event(targets[0]), verdict)
            elapsed = time.monotonic() - before
            result = self.assert_finished(scanner, error=error)
        commands = [command for command in scanner.daemon.commands if command]
        self.assertEqual(commands, [b"zPING\0"] * 3 +
                         [b"zFILDES\0" if fdpass else b"zINSTREAM\0"])
        if fdpass:
            self.assertEqual(scanner.daemon.passed_files, [payload])
        else:
            self.assertEqual(scanner.daemon.streams, [[payload]])
        return result, elapsed

    def test_fdpass_transfers_binary_file_without_stream_frames(self):
        payload = bytes(range(256)) * 67
        result, _ = self.exchange(Reply((b"fd: OK\0",)), fdpass=True, payload=payload)
        self.assertNotIn(": OK", result["stdout"])

    def test_fdpass_found_denies_and_uses_local_filename(self):
        result, _ = self.exchange(Reply((b"fd: Fixture FOUND\0",)), fdpass=True, verdict=2)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])

    def test_fdpass_error_reply_denies_when_configured(self):
        result, _ = self.exchange(Reply((b"fd: fixture ERROR\0",)), fdpass=True, verdict=2)
        self.assertIn("{tmp}/sample-0: fixture ERROR\n", result["stdout"])

    def test_fdpass_empty_close_denies_when_configured(self):
        result, _ = self.exchange(verdict=2, reply=Reply(()), fdpass=True)
        self.assertIn("no reply from clamd", result["stdout"])

    def test_curl_unterminated_reply_reports_communication_error_and_denies_when_configured(self):
        result, _ = self.exchange(verdict=2, reply=Reply((b"stream: Fixture FOUND",)),
                                  error="Communication error, clamd received unknown command")
        self.assertNotIn("{tmp}/sample-0: Fixture FOUND", result["stdout"])

    def test_fdpass_unterminated_reply_reports_communication_error_and_denies_when_configured(self):
        result, _ = self.exchange(verdict=2, reply=Reply((b"fd: Fixture FOUND",)), fdpass=True,
                                  error="Communication error\n")
        self.assertNotIn("{tmp}/sample-0: Fixture FOUND", result["stdout"])

    def test_curl_newline_unknown_command_has_version_diagnostic(self):
        self.exchange(verdict=2, reply=Reply((b"UNKNOWN COMMAND\n",)),
                      error="Command rejected by clamd (wrong clamd version?)")

    def test_fdpass_newline_unknown_command_has_version_diagnostic(self):
        self.exchange(verdict=2, reply=Reply((b"UNKNOWN COMMAND\n",)), fdpass=True,
                      error="Command rejected by clamd (wrong clamd version?)")

    def test_curl_nul_unknown_command_has_parse_diagnostic(self):
        result, _ = self.exchange(verdict=2, reply=Reply((b"UNKNOWN COMMAND\0",)))
        self.assertIn('clamd replied "UNKNOWN COMMAND". Command was INSTREAM', result["log"])

    def test_fdpass_nul_unknown_command_has_parse_diagnostic(self):
        result, _ = self.exchange(verdict=2, reply=Reply((b"UNKNOWN COMMAND\0",)), fdpass=True)
        self.assertIn('clamd replied "UNKNOWN COMMAND". Command was FILDES', result["log"])

    def test_curl_fragmented_found_reply_reassembles(self):
        result, _ = self.exchange(Reply((b"str", b"eam: Fix", b"ture FOU", b"ND", b"\0"), .03), verdict=2)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])

    def test_fdpass_fragmented_found_reply_reassembles(self):
        result, _ = self.exchange(Reply((b"f", b"d: Fix", b"ture FOU", b"ND", b"\0"), .03),
                                  fdpass=True, verdict=2)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])

    def test_curl_coalesced_replies_preserve_both_findings(self):
        result, _ = self.exchange(Reply((b"stream: One FOUND\0stream: Two FOUND\0",)), verdict=2)
        self.assertIn("{tmp}/sample-0: One FOUND\n", result["stdout"])
        self.assertIn("{tmp}/sample-0: Two FOUND\n", result["stdout"])

    def test_fdpass_coalesced_replies_preserve_both_findings(self):
        result, _ = self.exchange(Reply((b"fd: One FOUND\0fd: Two FOUND\0",)), fdpass=True, verdict=2)
        self.assertIn("{tmp}/sample-0: One FOUND\n", result["stdout"])
        self.assertIn("{tmp}/sample-0: Two FOUND\n", result["stdout"])

    def test_curl_overlong_reply_denies_when_configured(self):
        self.exchange(verdict=2, reply=Reply((b"x" * 5120,)), error="Overlong reply from clamd")

    def test_fdpass_overlong_reply_denies_when_configured(self):
        self.exchange(verdict=2, reply=Reply((b"x" * 5120,)), fdpass=True, error="Overlong reply from clamd")

    def test_curl_maximum_terminated_reply_is_accepted(self):
        self.exchange(Reply((b"stream: " + b"x" * (5120 - 15) + b" FOUND\0",)), verdict=2)

    def test_fdpass_maximum_terminated_reply_is_accepted(self):
        self.exchange(Reply((b"fd: " + b"x" * (5120 - 11) + b" FOUND\0",)), fdpass=True, verdict=2)

    def test_curl_compacts_partial_reply_after_complete_line(self):
        result, _ = self.exchange(Reply((b"stream: OK\0stream: Fix", b"ture FOUND\0"), .05), verdict=2)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])

    def test_fdpass_compacts_partial_reply_after_complete_line(self):
        result, _ = self.exchange(Reply((b"fd: OK\0fd: Fix", b"ture FOUND\0"), .05), fdpass=True, verdict=2)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])



    def test_curl_empty_nul_record_is_accepted_without_parse_error(self):
        result, _ = self.exchange(Reply((b"\0",)))
        self.assertNotIn("no reply", result["stdout"])
        self.assertNotIn("parse reply", result["log"])

    def test_fdpass_empty_nul_record_is_accepted_without_parse_error(self):
        result, _ = self.exchange(Reply((b"\0",)), fdpass=True)
        self.assertNotIn("no reply", result["stdout"])
        self.assertNotIn("parse reply", result["log"])

    def test_curl_silent_server_times_out_and_denies_when_configured(self):
        self.exchange(verdict=2, reply=Reply((), hold=.3), curl_timeout=50,
                      error="ClamCom: TIMEOUT while waiting on socket (recv)")

    def test_fdpass_receive_ignores_curl_timeout(self):
        result, elapsed = self.exchange(Reply((b"fd: Fixture FOUND\0",), hold=.2), fdpass=True,
                                        verdict=2, curl_timeout=50)
        self.assertGreaterEqual(elapsed, .15)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    CommunicationContract.binary = args.binary.resolve()
    CommunicationContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
