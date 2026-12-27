#!/usr/bin/env python3
"""Characterize the client's send side when clamd stops reading.

client/communication.c sends a command or an INSTREAM chunk with
onas_sendln(). libcurl reports CURLE_AGAIN when the socket will not take the
bytes; the client then waits for the socket to become writable, but no longer
than OnAccessCurlTimeout, and gives up with "TIMEOUT while waiting on socket
(send)".

The condition is produced for real: the scanner streams a file larger than the
socket's send buffer to a clamd that has accepted the connection and then
stopped reading. No scanner function and no library call is replaced; the only
substitute is the existing fanotify shim that hands the scanner its event.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import socket
import struct
import threading
import time
import unittest

import test_clamonacc_client as client
from test_clamonacc_startup import DEFAULT_BINARY, HERE

# Comfortably more than a stream socket's send buffer (net.core.wmem_default
# is 208 KiB on this kernel) plus what the peer's receive buffer can hold.
STALLING_PAYLOAD = b"x" * (2 << 20)


class StallingClamd(client.WireClamd):
    """A clamd that answers nothing and, once it has the command, reads no more.

    zPING is consumed as usual so the scanner starts. For any other command the
    connection stays open and the bytes stay unread, which is what a clamd
    stuck in a scan or swapped out looks like to the client.

    Each connection is served by its own thread, so the order in which those
    threads finish reading their commands is not the order the client sent
    them. A connection's place in ``commands`` is therefore fixed when it is
    ACCEPTED (one thread accepts, in the listener's FIFO order, which is the
    client's connect order), and its handler fills that place in. Recording at
    the end of each handler instead once listed the third startup zPING after
    the scan's zINSTREAM, although the client sends that PING before its event
    loop even starts (pass-6 flake, 05-measure/notes/pass-6.md).
    """

    def __init__(self, *args, **kwargs):
        self.workers = []
        self.slots = []
        super().__init__(*args, **kwargs)

    @property
    def commands(self):
        """The commands read so far, in the order their connections were accepted."""
        return [command for command in self.slots if command is not None]

    @commands.setter
    def commands(self, value):
        # WireClamd.__init__ starts the record with an empty list.
        self.slots = list(value)

    def serve(self):
        try:
            while True:
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    if self.stop.is_set():
                        return
                    continue
                self.slots.append(None)
                worker = threading.Thread(target=self.handle, args=(conn, len(self.slots) - 1),
                                          daemon=True)
                self.workers.append(worker)
                worker.start()
        except Exception as exc:
            self.errors.append(exc)

    def handle(self, conn, slot):
        try:
            with conn:
                conn.settimeout(10)
                command = b""
                while not command.endswith(b"\0"):
                    part = conn.recv(1)
                    if not part:
                        return
                    command += part
                self.slots[slot] = command
                if command == b"zPING\0":
                    return
                # Read nothing further: the connection is held open until close().
                self.stop.wait(60)
        except Exception as exc:
            self.errors.append(exc)

    def close(self):
        self.stop.set()
        self.thread.join(3)
        self.listener.close()
        for worker in self.workers:
            worker.join(3)


class SendWaitSuite(unittest.TestCase):
    """The client suite's scanner fixtures, without inheriting its tests.

    scanner(), scanning() and assert_finished() are context managers and
    methods that only use ``self.binary`` and ``self.preload``; borrowing them
    keeps this file in the same fixture as test_clamonacc_client.py, while
    subclassing that module's TestCase would run its tests a second time under
    this file's name.
    """

    binary = client.ClientContract.binary
    preload = client.ClientContract.preload
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    def stream(self, daemon_factory, *, payload=STALLING_PAYLOAD, curl_timeout=300,
               extra_conf="OnAccessDenyOnError yes\n"):
        return self.scanning(payloads=(payload,), options=("--stream",),
                             extra_conf=extra_conf, daemon_factory=daemon_factory,
                             curl_timeout=curl_timeout)

    SEND_TIMEOUT = "ERROR: ClamCom: TIMEOUT while waiting on socket (send)"
    RECV_TIMEOUT = "ERROR: ClamCom: TIMEOUT while waiting on socket (recv)"

    def timeouts(self, result):
        """The TIMEOUT lines of a finished scan, in the order the client logged them."""
        return [line for line in result["log"].splitlines() if "TIMEOUT while waiting on socket" in line]

    def test_a_send_clamd_does_not_drain_times_out_is_reported_and_the_open_is_denied(self):
        with self.stream(StallingClamd) as (scanner, targets):
            before = time.monotonic()
            verdict = scanner.event(targets[0])
            elapsed = time.monotonic() - before
            # A failed send aborts the stream before the reply is read.
            self.assertLess(elapsed, 2, f"the send did not give up within its timeout: {elapsed:.2f}s")
            result = self.assert_finished(scanner, error="ClamCom: TIMEOUT while waiting on socket (send)")
        self.assertGreaterEqual(elapsed, .25, f"the client gave up before its timeout: {elapsed:.2f}s")
        self.assertEqual(self.timeouts(result), [self.SEND_TIMEOUT], result["log"])
        self.assertIn("ClamClient: connection could not be established ... return code 14",
                      result["log"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [b"zINSTREAM\0"])
        self.assertEqual(scanner.daemon.streams, [], "a stream no one read was recorded as complete")
        self.assertEqual(verdict, 2)

    def test_the_send_wait_uses_the_configured_timeout(self):
        # One 900 ms send wait, with no second wait for a reply.
        with self.stream(StallingClamd, curl_timeout=900) as (scanner, targets):
            before = time.monotonic()
            self.assertEqual(scanner.event(targets[0]), 2)
            elapsed = time.monotonic() - before
            result = self.assert_finished(scanner, error="ClamCom: TIMEOUT while waiting on socket (send)")
        self.assertGreaterEqual(elapsed, .8, f"the client did not wait its 900 ms timeout: {elapsed:.2f}s")
        self.assertLess(elapsed, 6, f"the client waited for more than its timeout: {elapsed:.2f}s")
        self.assertEqual(self.timeouts(result), [self.SEND_TIMEOUT], result["log"])

    def test_a_timed_out_send_follows_deny_on_error(self):
        for setting, verdict in (("no", 1), ("yes", 2)):
            with self.subTest(deny_on_error=setting):
                with self.stream(StallingClamd, extra_conf=f"OnAccessDenyOnError {setting}\n") as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), verdict)
                    result = self.assert_finished(scanner, error="ClamCom: TIMEOUT while waiting on socket (send)")
                self.assertIn("client setup to scan via streaming", result["log"])
                self.assertEqual(self.timeouts(result), [self.SEND_TIMEOUT], result["log"])

    def test_retries_repeat_a_send_that_timed_out(self):
        # This configuration leaves deny-on-error at its default disabled value.
        # Two retries repeat the failed send, without waiting for any reply.
        with self.stream(StallingClamd, extra_conf="OnAccessRetryAttempts 2\n") as (scanner, targets):
            before = time.monotonic()
            self.assertEqual(scanner.event(targets[0]), 1)
            elapsed = time.monotonic() - before
            result = self.assert_finished(scanner, error="ClamCom: TIMEOUT while waiting on socket (send)")
        self.assertGreaterEqual(elapsed, .8, f"the three send waits ended early: {elapsed:.2f}s")
        self.assertLess(elapsed, 2, f"the scan took {elapsed:.2f}s: were there extra waits?")
        self.assertEqual(self.timeouts(result), [self.SEND_TIMEOUT] * 3, result["log"])
        self.assertEqual(result["log"].count("reattempting scan"), 1)
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [b"zINSTREAM\0"] * 3)
        self.assertEqual(scanner.daemon.streams, [], "an incomplete stream was recorded as complete")

    def test_a_clamd_that_reads_the_same_stream_is_not_timed_out(self):
        # Control: the same 2 MiB payload to a clamd that reads it to the end
        # never makes the client wait for the socket, so the timeout is the
        # client's doing and not the payload's size.
        with self.stream(client.WireClamd) as (scanner, targets):
            before = time.monotonic()
            self.assertEqual(scanner.event(targets[0]), 1)
            self.assertLess(time.monotonic() - before, 2)
            result = self.assert_finished(scanner)
        self.assertEqual(self.timeouts(result), [], result["log"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [b"zINSTREAM\0"])
        self.assertEqual(len(scanner.daemon.streams), 1)
        frames = scanner.daemon.streams[0]
        self.assertEqual(len(frames), len(STALLING_PAYLOAD) // 8192)
        self.assertTrue(all(0 < len(frame) <= 8192 for frame in frames))
        self.assertEqual(b"".join(frames), STALLING_PAYLOAD)
        self.assertEqual(sum(map(len, frames)), len(STALLING_PAYLOAD))

    def test_a_small_file_is_not_held_up_by_a_clamd_that_stops_reading(self):
        # Control for the payload's size: a file that fits in the socket buffer
        # is sent without waiting, whatever clamd does afterwards. The only
        # wait is then for the reply.
        with self.stream(StallingClamd, payload=b"tiny") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            result = self.assert_finished(scanner, error="ClamCom: TIMEOUT while waiting on socket (recv)")
        self.assertEqual(self.timeouts(result), [self.RECV_TIMEOUT], result["log"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    SendWaitSuite.binary = args.binary.resolve()
    SendWaitSuite.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
