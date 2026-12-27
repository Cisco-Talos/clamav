#!/usr/bin/env python3
"""Characterize descriptor connection failure through CLI and permission output.

The scheduler preload pauses a real successful libc connect; the controller
then moves the Unix listener away. The next connect fails in the real kernel.
All scanner code, protocol logic and errno values remain real. --binary also
accepts the rewrite. The gate requires Linux and a dynamically linked binary
whose Unix connections cross libc, as does the existing fanotify preload.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import unittest

import test_clamonacc_client as client
import test_clamonacc_communication as communication
from test_clamonacc_startup import DEFAULT_BINARY, HERE


class SocketContract(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    @classmethod
    def setUpClass(cls):
        cls.build = tempfile.TemporaryDirectory(
            prefix="clamonacc-connect-gate-", dir=os.environ.get("CLAMONACC_TEST_TMPDIR"))
        cls.addClassCleanup(cls.build.cleanup)
        gate = Path(cls.build.name) / "gate.so"
        subprocess.run(["cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror",
                        "-O2", "-o", str(gate), str(HERE / "pause_unix_connect.c"),
                        "-ldl"], check=True, capture_output=True)
        cls.preload = str(cls.preload) + ":" + str(gate)

    @contextmanager
    def connected_scanner(self, *, deny=False, payloads=(b"sample",)):
        control, child = socket.socketpair()
        with control, child:
            control.settimeout(30)
            reply = communication.Reply((b"fd: Fixture FOUND\0",))
            with self.scanning(payloads=payloads, options=("--fdpass",),
                               extra_conf="OnAccessDenyOnError yes\n" if deny else "",
                               extra_inherited=(child.fileno(),),
                               extra_env={"CLAMONACC_CONNECT_GATE_FD": str(child.fileno())},
                               daemon_factory=communication.FramedClamd,
                               reply=reply) as (scanner, targets):
                yield scanner, targets, control
            commands = [cmd for cmd in scanner.daemon.commands if cmd]
            self.assertEqual(commands[:3], [b"zPING\0"] * 3)

    def failed_descriptor_connection(self, scanner, target, gate, *, verdict, refused=False):
        """Gate one event after curl connects, before the descriptor connect."""
        gate.sendall(b"A")
        fd = scanner.target_fds[target]
        scanner.fan.sendall(struct.pack("=IBBHQii", 24, 3, 0, 24, 0x10000,
                                        fd, os.getpid()))
        self.assertEqual(gate.recv(1), b"C", "scan's initial connect did not succeed")
        path = scanner.tmp / "clamd.sock"
        hidden = scanner.tmp / "hidden.sock"
        path.rename(hidden)
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as replacement:
                if refused:
                    # A bound socket without listen deterministically returns
                    # ECONNREFUSED; the original listener stays connected.
                    replacement.bind(scanner.sock)
                gate.sendall(b"R")
                response_fd, observed_verdict = struct.unpack("=iI", scanner.fan.recv(8))
                self.assertEqual(response_fd, fd)
                self.assertEqual(observed_verdict, verdict)
        finally:
            if path.exists():
                path.unlink()
            hidden.rename(path)

    def assert_socket_failure(self, scanner):
        result = self.assert_finished(scanner,
                                      error="ClamSock: Could not connect to clamd on LocalSocket")
        self.assertEqual(result["stderr"].count("ClamSock: Could not connect"), 1)
        self.assertEqual(result["stderr"],
                         "ERROR: ClamSock: Could not connect to clamd on LocalSocket \n")
        self.assertIn("ClamProto: error when getting socket descriptor\n", result["log"])
        self.assertNotIn("Connection to clamd failed", result["stderr"])
        self.assertNotIn("FOUND", result["stdout"])
        return result

    def assert_no_descriptor_request(self, scanner):
        # The scanning context has closed and joined the daemon recorders.
        self.assertEqual(scanner.daemon.passed_files, [])
        self.assertEqual([cmd for cmd in scanner.daemon.commands if cmd],
                         [b"zPING\0"] * 3)

    def test_missing_descriptor_endpoint_allows_by_default(self):
        with self.connected_scanner() as (scanner, targets, gate):
            self.failed_descriptor_connection(scanner, targets[0], gate, verdict=1)
            self.assert_socket_failure(scanner)
        self.assert_no_descriptor_request(scanner)

    def test_missing_descriptor_endpoint_denies_with_deny_on_error(self):
        with self.connected_scanner(deny=True) as (scanner, targets, gate):
            self.failed_descriptor_connection(scanner, targets[0], gate, verdict=2)
            self.assert_socket_failure(scanner)
        self.assert_no_descriptor_request(scanner)

    def test_refused_descriptor_endpoint_denies_with_deny_on_error(self):
        with self.connected_scanner(deny=True) as (scanner, targets, gate):
            self.failed_descriptor_connection(scanner, targets[0], gate, verdict=2, refused=True)
            self.assert_socket_failure(scanner)
        self.assert_no_descriptor_request(scanner)

    def test_descriptor_connection_recovers_and_next_infection_denies(self):
        with self.connected_scanner(deny=True, payloads=(b"first", b"second")) as (
                scanner, targets, gate):
            self.failed_descriptor_connection(scanner, targets[0], gate, verdict=2)
            self.assertEqual(scanner.event(targets[1]), 2)
            result = self.assert_finished(scanner,
                                          error="ClamSock: Could not connect to clamd on LocalSocket")
            self.assertEqual(result["stderr"].count("ClamSock: Could not connect"), 1)
            self.assertIn("{tmp}/sample-1: Fixture FOUND\n", result["stdout"])
            self.assertNotIn("Connection to clamd re-established", result["stdout"])
        self.assertEqual(scanner.daemon.passed_files, [b"second"])
        self.assertEqual([cmd for cmd in scanner.daemon.commands if cmd],
                         [b"zPING\0"] * 3 + [b"zFILDES\0"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    SocketContract.binary = args.binary.resolve()
    SocketContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
