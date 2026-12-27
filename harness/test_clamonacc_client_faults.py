#!/usr/bin/env python3
"""Characterize client failures through the unchanged C CLI and clamd wire.

The temporary preload fails public libcurl operations, never scanner functions.
Curl option failures pin C implementation findings; CLI, version fallback, wire
commands and fanotify verdict assertions describe behavior to carry to Rust.
Every selected fault must leave a receipt. All child processes/threads are
reaped using the existing startup and scan fixtures.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import tempfile
import unittest

import test_clamonacc_client as client
import test_clamonacc_startup as startup


class ClientFaultContract(unittest.TestCase):
    binary = startup.DEFAULT_BINARY
    preload = startup.HERE / "libfakefan.so"
    run_cli = startup.StartupContract.run_cli
    assert_result = startup.StartupContract.assert_result
    scanner = client.ClientContract.scanner
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    @classmethod
    def setUpClass(cls):
        cls.artifacts = tempfile.TemporaryDirectory(prefix="clamonacc-client-faults-")
        cls.addClassCleanup(cls.artifacts.cleanup)
        cls.fault_library = Path(cls.artifacts.name) / "client_fault.so"
        subprocess.run([
            "cc", "-shared", "-fPIC", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-o", str(cls.fault_library),
            str(startup.HERE / "client_fault_preload.c"), "-ldl",
        ], check=True, capture_output=True, text=True)

    def fault_env(self, fault):
        return {"LD_PRELOAD": f"{self.fault_library}:{self.preload}",
                "CLAMONACC_CLIENT_FAULT": fault,
                "CLAMONACC_CLIENT_FAULT_LOG": "faults.log"}

    def fault_cli(self, fault, *args, **kwargs):
        return self.run_cli(*args, env_overrides=self.fault_env(fault),
                            server=True, **kwargs)

    def assert_injected(self, result, fault):
        self.assertEqual(result["faults"], [fault], result)

    def assert_setup_failure(self, option, diagnostic, *, tcp=False):
        fault = f"setopt-{option}:1"
        if tcp:
            with self.scanner(tcp=True, extra_env=self.fault_env(fault)) as scanner:
                # The initial remote check discards err. The one-shot failure
                # is reported, then later client setup succeeds and keeps running.
                scanner.ready()
                result = self.assert_finished(scanner, error="could not init curl")
                result["faults"] = (scanner.tmp / "faults.log").read_text().splitlines()
            self.assert_injected(result, fault)
            self.assertEqual(result["stderr"], (
                f"ERROR: ClamClient: could not setup curl {diagnostic}, Failed initialization\n"
                "ERROR: ClamClient: could not init curl, Failed initialization\n"))
            self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 2)
            return
        else:
            result = self.fault_cli(fault, "-F", "-c", "{conf}", conf=startup.WATCHED)
        self.assert_injected(result, fault)
        self.assert_result(result, 2, stderr=(
            f"ERROR: ClamClient: could not setup curl {diagnostic}, Failed initialization\n"
            "ERROR: ClamClient: could not init curl, Failed initialization\n"
            "ERROR: Clamonacc: daemon is local, but a connection could not be established\n"))

    # Values below are stable public CURLOPT enum values, not scanner internals.
    def test_unix_socket_option_failure(self):
        self.assert_setup_failure(10231, "with local unix socket")

    def test_local_url_option_failure(self):
        self.assert_setup_failure(10002, "with local address")

    def test_tcp_port_option_failure(self):
        self.assert_setup_failure(3, "with tcp port", tcp=True)

    def test_tcp_url_option_failure(self):
        self.assert_setup_failure(10002, "with tcp address", tcp=True)

    def test_nosignal_option_failure(self):
        self.assert_setup_failure(99, "to not use signals")

    def test_connect_timeout_option_failure(self):
        self.assert_setup_failure(156, "with connect timeout")

    def test_connect_only_option_failure(self):
        self.assert_setup_failure(141, "to connect only")

    def test_nobody_option_failure(self):
        self.assert_setup_failure(44, "to send HEAD request")

    def test_header_option_failure(self):
        self.assert_setup_failure(42, "to not send header")

    def test_help_skips_curl_connection_setup(self):
        result = self.fault_cli("setopt-10231:1", "-h", "-c", "{conf}")
        self.assertEqual(result["exit"], 0, result)
        self.assertIn("clamonacc [options]", result["stdout"])
        self.assertEqual(result["stderr"], "")
        self.assertEqual(result["faults"], [])
        self.assertEqual(result["commands"], [])

    def test_initial_ping_send_failure_reports_no_error_from_curl(self):
        result = self.fault_cli("send:1", "-F", "-c", "{conf}", conf=startup.WATCHED)
        self.assert_injected(result, "send:1")
        self.assert_result(result, 2, stderr=(
            "ERROR: Can't send to clamd: Broken pipe\n"
            "ERROR: ClamClient: could not ping clamd, No error\n"
            "ERROR: Clamonacc: daemon is local, but a connection could not be established\n"),
            commands=(b"",))

    def test_client_setup_ping_send_failure_preserves_phase_and_log(self):
        for logging in (False, True):
            with self.subTest(logging=logging):
                args = ['-F', '-c', '{conf}']
                if logging:
                    args.append('--log={tmp}/scanner.log')
                result = self.fault_cli('send:2', *args, conf=startup.WATCHED)
                self.assert_injected(result, 'send:2')
                message = ("ERROR: Can't send to clamd: Broken pipe\n"
                           "ERROR: ClamClient: could not ping clamd, No error\n"
                           "ERROR: Clamonacc: can't setup client\n")
                separator = '--------------------------------------\n' if logging else ''
                self.assert_result(result, 2, separator, message, (b'zPING\0', b''))
                self.assertEqual(result['log'], separator + message if logging else '')
                self.assertFalse(any('mark flags=' in line for line in result['fanotify']))

    def test_client_check_ping_send_failure_stops_cleanly_before_watches(self):
        for logging in (False, True):
            with self.subTest(logging=logging):
                args = ['-F', '-c', '{conf}']
                if logging:
                    args.append('--log={tmp}/scanner.log')
                result = self.fault_cli('send:3', *args, conf=startup.WATCHED)
                self.assert_injected(result, 'send:3')
                message = ("ERROR: Can't send to clamd: Broken pipe\n"
                           "ERROR: ClamClient: could not ping clamd, No error\n")
                separator = '--------------------------------------\n' if logging else ''
                self.assert_result(result, 0, separator, message,
                                   (b'zPING\0', b'zPING\0', b''))
                self.assertEqual(result['log'], separator + message if logging else '')
                self.assertFalse(any('mark flags=' in line for line in result['fanotify']))

    def test_initial_send_failure_with_ping_preserves_errors_before_success(self):
        result = self.fault_cli("send:1", "-F", "--ping=1:0", "-c", "{conf}",
                                conf=startup.WATCHED)
        self.assert_injected(result, "send:1")
        self.assert_result(result, 0, "PONG\n", stderr=(
            "ERROR: Can't send to clamd: Broken pipe\n"
            "ERROR: ClamClient: could not ping clamd, No error\n"),
            commands=(b"", b"zPING\0"))

    def test_initial_send_failure_with_ping_logs_errors_before_success(self):
        result = self.fault_cli("send:1", "-F", "--ping=1:0", "--log={tmp}/scanner.log",
                                "-c", "{conf}", conf=startup.WATCHED)
        self.assert_injected(result, "send:1")
        self.assert_result(result, 0, "--------------------------------------\nPONG\n", stderr=(
            "ERROR: Can't send to clamd: Broken pipe\n"
            "ERROR: ClamClient: could not ping clamd, No error\n"),
            commands=(b"", b"zPING\0"))
        self.assertIn("ERROR: Can't send to clamd: Broken pipe\n", result['log'])
        self.assertIn("ERROR: ClamClient: could not ping clamd, No error\n", result['log'])
        self.assertLess(result['log'].index("ERROR: Can't send to clamd"), result['log'].index('PONG'))

    def test_version_connection_failure_falls_back_to_local_version(self):
        result = self.fault_cli("perform:2", "-V", "-v", "--log={tmp}/scanner.log",
                                "-c", "{conf}")
        self.assert_injected(result, "perform:2")
        self.assertEqual(result["exit"], 2, result)
        self.assertRegex(result["stdout"], r"ClamAV [^\n]+\n$")
        self.assertEqual(result["stderr"], "")
        self.assertIn("could not connect to clamd, Couldn't connect to server\n", result["log"])
        self.assertEqual(result["commands"], [b"zPING\0"])

    def test_version_send_failure_falls_back_to_local_version(self):
        result = self.fault_cli("send:2", "-V", "-c", "{conf}")
        self.assert_injected(result, "send:2")
        self.assertEqual(result["exit"], 2, result)
        self.assertRegex(result["stdout"], r"^ClamAV [^\n]+\n$")
        self.assertEqual(result["stderr"], "ERROR: Can't send to clamd: Broken pipe\n")
        self.assertEqual(result["commands"], [b"zPING\0", b""])

    def test_tcp_version_second_url_failure_uses_local_fallback(self):
        fault = "setopt-10002:2"
        with self.scanner(tcp=True, options=("-V",), extra_env=self.fault_env(fault)) as scanner:
            result = scanner.finish()
            result["faults"] = (scanner.tmp / "faults.log").read_text().splitlines()
        self.assert_injected(result, fault)
        self.assertEqual(result["exit"], 2, result)
        self.assertRegex(result["stdout"], r"ClamAV [^\n]+\n$")
        self.assertEqual(result["stderr"], (
            "ERROR: ClamClient: could not setup curl with tcp address, Failed initialization\n"
            "ERROR: ClamClient: could not setup curl with tcp address and port, Failed initialization\n"))
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"])

    def test_version_unterminated_reply_has_no_local_fallback(self):
        result = self.run_cli("-V", "-v", "--log={tmp}/scanner.log", "-c", "{conf}",
                              server=True, reply=b"unterminated version")
        self.assertEqual(result["exit"], 2, result)
        self.assertNotIn("ClamAV ", result["stdout"])
        self.assertNotIn("unterminated version", result["stdout"])
        self.assertIn("clamd did not respond with version information\n", result["log"])
        self.assertEqual(result["commands"], [b"zPING\0", b"zVERSION\0"])

    def test_scan_setup_failure_denies_when_configured_then_recovers(self):
        fault = "setopt-10231:4"
        with self.scanning(payloads=(b"first", b"second"), options=("--stream",),
                           extra_conf="OnAccessDenyOnError yes\n",
                           extra_env=self.fault_env(fault)) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            self.assertEqual(scanner.event(targets[1]), 1)
            result = self.assert_finished(scanner, error="could not init curl for scanning")
            result["faults"] = (scanner.tmp / "faults.log").read_text().splitlines()
        self.assert_injected(result, fault)
        self.assertEqual(result["stderr"], (
            "ERROR: ClamClient: could not setup curl with local unix socket, Failed initialization\n"
            "ERROR: ClamClient: could not init curl for scanning, Failed initialization\n"))
        self.assertNotIn("Connection to clamd re-established", result["stdout"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [b"zINSTREAM\0"])
        self.assertEqual(scanner.daemon.streams, [[b"second"]])

    def test_infected_flag_preserves_clean_permission_and_suppresses_ok(self):
        with self.scanning(options=("--stream", "--infected")) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            result = self.assert_finished(scanner)
        self.assertNotIn(": OK", result["stdout"])
        self.assertEqual(scanner.daemon.streams, [[b"sample"]])

    def test_infected_flag_still_prints_and_denies_infection(self):
        with self.scanning(options=("--stream", "--infected"),
                           reply=b"stream: Fixture FOUND\0") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            result = self.assert_finished(scanner)
        self.assertIn("{tmp}/sample-0: Fixture FOUND\n", result["stdout"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [b"zINSTREAM\0"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=startup.DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=startup.HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    ClientFaultContract.binary = args.binary.resolve()
    ClientFaultContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
