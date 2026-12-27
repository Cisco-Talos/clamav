#!/usr/bin/env python3
"""Characterize the client when libcurl cannot name its active socket.

client/communication.c asks libcurl for the socket behind a connection before
every send and every receive. This suite fails that one public libcurl call once
(communication_fault_preload.c; no scanner function is replaced) at each of the
places the scanner makes it during startup, and pins what the scanner then does:
which diagnostic, which exit status, and how far along it was.

The places are told apart by call order, which startup fixes: the first three
connections each send one PING and nothing else precedes them. With --version a
fourth connection follows, whose reply is read through the receive side.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

import test_clamonacc_client as client
import test_clamonacc_startup as startup

GETINFO_ERROR = ("ERROR: ClamCom: could not get curl active socket info "
                 "An unknown option was passed in to libcurl\n")


class DepartedClientClamd(client.WireClamd):
    """WireClamd whose reply may find the scanner already gone.

    When the scanner cannot learn its socket it leaves without reading the
    reply, so the reply's send can meet a closed peer. That is the behaviour
    under test, not a fixture error, so only a send that fails is tolerated; any
    other exception is still reported by close()."""

    def serve(self):
        try:
            while True:
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    if self.stop.is_set():
                        return
                    continue
                with conn:
                    conn.settimeout(10)
                    command = b""
                    while not command.endswith(b"\0"):
                        part = conn.recv(1)
                        if not part:
                            break
                        command += part
                    self.commands.append(command)
                    if command in (b"", b"zPING\0"):
                        continue
                    try:
                        conn.sendall(self.replies)
                    except (BrokenPipeError, ConnectionResetError):
                        pass
        except Exception as exc:
            self.errors.append(exc)


class ActiveSocketSuite(unittest.TestCase):
    binary = startup.DEFAULT_BINARY
    preload = startup.HERE / "libfakefan.so"
    scanner = client.ClientContract.scanner

    @classmethod
    def setUpClass(cls):
        cls.artifacts = tempfile.TemporaryDirectory(prefix="clamonacc-comm-fault-")
        cls.addClassCleanup(cls.artifacts.cleanup)
        cls.fault_library = Path(cls.artifacts.name) / "communication_fault.so"
        subprocess.run([
            "cc", "-shared", "-fPIC", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-o", str(cls.fault_library),
            str(startup.HERE / "communication_fault_preload.c"), "-ldl",
        ], check=True, capture_output=True, text=True)

    def fault_env(self, ordinal):
        # The fault library must come first: it calls the real libcurl through
        # for everything but the selected call.
        return {"LD_PRELOAD": f"{self.fault_library}:{self.preload}",
                "CLAMONACC_COMM_FAULT": f"getinfo:{ordinal}",
                "CLAMONACC_COMM_FAULT_LOG": "faults.log"}

    def receipts(self, scanner):
        path = scanner.tmp / "faults.log"
        return path.read_text().split() if path.exists() else []

    def test_first_ping_whose_socket_is_unknown_is_a_connection_failure(self):
        # Startup's reachability probe. The PING cannot be written, so the
        # daemon counts as unreachable and the scanner exits 2 before any watch.
        with self.scanner(extra_env=self.fault_env(1)) as scanner:
            result = scanner.finish()
            self.assertEqual(self.receipts(scanner), ["getinfo:1"])
        self.assertEqual(result["exit"], 2, result)
        self.assertEqual(result["stderr"], GETINFO_ERROR +
                         "ERROR: ClamClient: could not ping clamd, No error\n"
                         "ERROR: Clamonacc: daemon is local, but a connection could not be established\n")
        self.assertIn(GETINFO_ERROR + "ERROR: ClamClient: could not ping clamd, No error\n"
                      "ERROR: Clamonacc: daemon is local, but a connection could not be established\n",
                      result["log"])
        self.assertNotIn("fanotify event loop", result["log"])
        # One connection was accepted and carried nothing: the PING it was for
        # could not be written, and no further connection follows a failed probe.
        self.assertEqual(scanner.daemon.commands, [b""])

    def test_second_ping_whose_socket_is_unknown_is_a_client_setup_failure(self):
        # onas_setup_client repeats the probe. A second failure there is
        # reported as "can't setup client", still exit 2, still before any watch.
        with self.scanner(extra_env=self.fault_env(2)) as scanner:
            result = scanner.finish()
            self.assertEqual(self.receipts(scanner), ["getinfo:2"])
        self.assertEqual(result["exit"], 2, result)
        self.assertEqual(result["stderr"], GETINFO_ERROR +
                         "ERROR: ClamClient: could not ping clamd, No error\n"
                         "ERROR: Clamonacc: can't setup client\n")
        self.assertNotIn("fanotify event loop", result["log"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0", b""])

    def test_last_check_whose_socket_is_unknown_skips_the_client_and_exits_zero(self):
        # onas_check_client_connection's PING fails after the client is already
        # set up. The scanner reports that it is not setting up the client and
        # exits 0 (CL_BREAK), which is a clean stop and not an error.
        for options, setup in ((("--stream",), "client setup to scan via streaming"),
                               (("--fdpass",), "client setup to scan via fd passing"),
                               ((), "client setup for continuous scanning")):
            with self.subTest(options=options):
                with self.scanner(options=options, extra_env=self.fault_env(3)) as scanner:
                    result = scanner.finish()
                    self.assertEqual(self.receipts(scanner), ["getinfo:3"])
                self.assertEqual(result["exit"], 0, result)
                self.assertEqual(result["stderr"], GETINFO_ERROR +
                                 "ERROR: ClamClient: could not ping clamd, No error\n")
                self.assertIn(f"ClamClient: {setup}\n", result["stdout"])
                self.assertIn("Clamonacc: not setting up client\n", result["stdout"])
                self.assertNotIn("fanotify event loop", result["log"])
                self.assertNotIn("can't setup client", result["stderr"])
                self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 2 + [b""])

    def test_version_reply_whose_socket_is_unknown_is_no_version_information(self):
        # --version reads the daemon's answer through onas_recvln. The daemon
        # was reached, so the scanner does not fall back to its own version; it
        # asks, cannot read the answer, and says so. Nothing version-like is
        # printed, and --version still exits 2. The reply was written by the
        # daemon and never consumed.
        for _ in range(5):  # the reply's send races the scanner's exit by design
            with self.scanner(options=("-V",), extra_env=self.fault_env(3),
                              reply=b"fixture daemon version\0",
                              daemon_factory=DepartedClientClamd) as scanner:
                result = scanner.finish()
                self.assertEqual(self.receipts(scanner), ["getinfo:3"])
            self.assertEqual(result["exit"], 2, result)
            self.assertEqual(result["stderr"], GETINFO_ERROR)
            self.assertEqual(result["stdout"],
                             "--------------------------------------\n"
                             "ClamClient: clamd did not respond with version information\n")
            self.assertEqual(scanner.daemon.commands, [b"zPING\0", b"zVERSION\0"])

    def test_version_reply_is_read_when_its_socket_is_known(self):
        # Control for the test above: with no fault the same reply is printed.
        with self.scanner(options=("-V",), reply=b"fixture daemon version\0",
                          extra_env=self.fault_env(999)) as scanner:
            result = scanner.finish()
            self.assertEqual(self.receipts(scanner), [])
        self.assertEqual(result["exit"], 2, result)
        self.assertEqual(result["stderr"], "", result)
        self.assertTrue(result["stdout"].endswith("fixture daemon version\n"))
        self.assertEqual(scanner.daemon.commands, [b"zPING\0", b"zVERSION\0"])

    def test_without_the_fault_all_three_pings_are_sent_and_scanning_starts(self):
        # Control for the three tests above: the same run with no fault selected
        # reaches the event loop, so the exits above are the fault's doing.
        with self.scanner(extra_env=self.fault_env(999)) as scanner:
            scanner.ready()
            result = scanner.finish(stop=True)
            self.assertEqual(self.receipts(scanner), [])
        self.assertEqual(result["exit"], 0, result)
        self.assertIn("fanotify event loop", result["log"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3)
        self.assertNotIn("active socket", result["stderr"] + result["log"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=startup.DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=startup.HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    ActiveSocketSuite.binary = args.binary.resolve()
    ActiveSocketSuite.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining], verbosity=2)
