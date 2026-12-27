#!/usr/bin/env python3
"""CLI and wire characterization of client/client.c, using the real C scanner.

--binary accepts the rewrite too. Only fanotify syscalls are substituted: an
inherited socket delivers Linux metadata and captures ALLOW/DENY responses.
Clamd commands, INSTREAM frames, logs, file actions, and exit codes are observed
at their public boundaries. Every fixture process, socket and thread is joined.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

from test_clamonacc_startup import DEFAULT_BINARY, HERE, socket_directory


class WireClamd:
    """Record one NUL command per connection; decode complete INSTREAM frames."""

    def __init__(self, address, replies):
        self.commands = []
        self.streams = []
        self.errors = []
        self.replies = replies
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_INET if isinstance(address, tuple)
                                      else socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.listener.bind(address)
        except BaseException:
            self.listener.close()
            raise
        self.address = self.listener.getsockname()
        self.listener.listen(16)
        self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    @staticmethod
    def read_exact(conn, count):
        data = b""
        while len(data) < count:
            part = conn.recv(count - len(data))
            if not part:
                raise AssertionError("truncated INSTREAM frame")
            data += part
        return data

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
                    # No data is sent when StreamMaxLength skips an object.
                    if not command:
                        continue
                    if command == b"zINSTREAM\0":
                        frames = []
                        while True:
                            length = struct.unpack("!I", self.read_exact(conn, 4))[0]
                            if length == 0:
                                break
                            frames.append(self.read_exact(conn, length))
                        self.streams.append(frames)
                    if command == b"zPING\0":
                        continue  # ping only sends; it never reads a reply
                    reply = (self.replies(command) if callable(self.replies)
                             else self.replies)
                    if reply is not None:
                        conn.sendall(reply)
                        # Signal reply EOF while keeping the read side open.
                        # C sends two zero words for an empty stream; closing
                        # immediately after the first races its final send.
                        conn.shutdown(socket.SHUT_WR)
                        try:
                            while conn.recv(4096):
                                pass
                        except ConnectionResetError:
                            pass
        except Exception as exc:
            self.errors.append(exc)

    def close(self):
        self.stop.set()
        self.thread.join(3)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("clamd thread did not stop")
        if self.errors:
            raise AssertionError(self.errors)


class Scanner:
    def __init__(self, case, tmp, descriptor, *, tcp=False, reply=b"stream: OK\0",
                 extra_conf="", options=(), conf=None, server=True, inherited=(),
                 daemon_factory=WireClamd, curl_timeout=500, extra_env=None):
        self.tmp = tmp
        self.fan, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.fan.settimeout(30)
        self.sock = f"/proc/self/fd/{descriptor}/clamd.sock"
        self.reserved_port = None
        if tcp and not server:
            # Reserve an unused port without listening, so refusal is controlled
            # and cannot accidentally reach a service already running on the host.
            self.reserved_port = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.reserved_port.bind(("127.0.0.1", 0))
        self.daemon = daemon_factory(("127.0.0.1", 0) if tcp else self.sock, reply) if server else None
        self.subs = {"tmp": str(tmp), "sock": self.sock,
                     "port": str(self.daemon.address[1]) if tcp and server else
                     str(self.reserved_port.getsockname()[1]) if tcp else "1"}

        def substitute(text):
            for key, value in self.subs.items():
                text = text.replace("{" + key + "}", value)
            return text

        self.sub = substitute
        self.logfile = tmp / "scanner.log"
        connection = "TCPSocket {port}\nTCPAddr 127.0.0.1\n" if tcp else "LocalSocket {sock}\n"
        if conf is None:
            conf = (connection + "OnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\n"
                    "OnAccessDisableDDD yes\nOnAccessIncludePath {tmp}\n"
                    f"OnAccessCurlTimeout {curl_timeout}\n" + extra_conf)
        (tmp / "clamd.conf").write_text(self.sub(conf))
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp),
               "LANG": "C", "LC_ALL": "C", "LD_PRELOAD": str(case.preload),
               "FAKE_FANOTIFY_FD": str(child.fileno())}
        env.update(extra_env or {})
        argv = [str(case.binary), "-F", "-v", "--log=" + str(self.logfile),
                "-c", str(tmp / "clamd.conf"), *[self.sub(arg) for arg in options]]
        self.process = None
        try:
            self.process = subprocess.Popen(argv, env=env, cwd=tmp,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                            pass_fds=(descriptor, child.fileno(), *inherited),
                                            start_new_session=True)
        except BaseException:
            self.close()
            raise
        finally:
            child.close()

    def log(self):
        return self.logfile.read_text() if self.logfile.exists() else ""

    def ready(self):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            text = self.log()
            if "starting fanotify event loop" in text and "waiting to consume events" in text:
                return
            if self.process.poll() is not None:
                raise AssertionError("scanner exited before ready: " + repr(self.finish()))
            time.sleep(0.01)
        raise AssertionError("scanner never ready: " + self.log())

    def event(self, target, *, disconnected=False):
        # Child's descriptor table is fixed after spawn. SCM_RIGHTS would add a
        # new descriptor only to the controller, so expose files via /proc/PID/fd
        # by opening them before spawn (see fixture below).
        fd = self.target_fds[target]
        if disconnected:
            (self.tmp / "clamd.sock").rename(self.tmp / "hidden.sock")
        try:
            self.fan.sendall(struct.pack("=IBBHQii", 24, 3, 0, 24, 0x10000,
                                         fd, os.getpid()))
            response = self.fan.recv(8)
            response_fd, verdict = struct.unpack("=iI", response)
            if response_fd != fd:
                raise AssertionError((response_fd, fd))
            return verdict
        finally:
            if disconnected:
                (self.tmp / "hidden.sock").rename(self.tmp / "clamd.sock")

    def normalize(self, text):
        for key in ("sock", "tmp"):
            text = text.replace(self.subs[key], "{" + key + "}")
        return text

    def finish(self, stop=False):
        if stop:
            self.process.send_signal(signal.SIGTERM)
        out, err = self.process.communicate(timeout=30)
        return {"exit": self.process.returncode,
                "stdout": self.normalize(out.decode()),
                "stderr": self.normalize(err.decode()),
                "log": self.normalize(self.log())}

    def close(self):
        try:
            if self.process is not None:
                if self.process.poll() is None:
                    os.killpg(self.process.pid, signal.SIGKILL)
                self.process.communicate(timeout=10)
        finally:
            self.fan.close()
            if self.reserved_port is not None:
                self.reserved_port.close()
            if self.daemon is not None:
                self.daemon.close()


class ClientContract(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"

    @contextmanager
    def scanner(self, **kwargs):
        with tempfile.TemporaryDirectory(prefix="clamonacc-client-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            with socket_directory(directory) as descriptor:
                scanner = Scanner(self, tmp, descriptor, **kwargs)
                try:
                    yield scanner
                finally:
                    scanner.close()

    @contextmanager
    def scanning(self, payloads=(b"sample",), extra_inherited=(), **kwargs):
        # Inherit read descriptors as the real kernel would hand them to fanotify.
        with tempfile.TemporaryDirectory(prefix="clamonacc-scan-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            descriptors = []
            targets = []
            try:
                for index, payload in enumerate(payloads):
                    target = tmp / f"sample-{index}"
                    if payload is None:
                        target.symlink_to("/dev/null")
                    else:
                        target.write_bytes(payload)
                    targets.append(target)
                    descriptors.append(os.open(target, os.O_RDONLY))
                with socket_directory(directory) as descriptor:
                    scanner = Scanner(self, tmp, descriptor,
                                      inherited=(*descriptors, *extra_inherited), **kwargs)
                    scanner.target_fds = dict(zip(targets, descriptors))
                    try:
                        scanner.ready()
                        yield scanner, targets
                    finally:
                        scanner.close()
            finally:
                for descriptor in descriptors:
                    os.close(descriptor)

    def assert_finished(self, scanner, error=None):
        result = scanner.finish(stop=True)
        self.assertEqual(result["exit"], 0, result)
        if error is None:
            self.assertEqual(result["stderr"], "", result)
        else:
            self.assertIn(error, result["stderr"])
        self.assertIn("Clamonacc: stopped\n", result["stdout"])
        return result

    def test_tcp_ping_sends_nul_commands_without_reading(self):
        with self.scanner(tcp=True, options=("--ping=1:0",)) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 0, result)
            self.assertEqual(result["stderr"], "")
            self.assertTrue(result["stdout"].endswith("PONG\n"))
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 2)

    def test_tcp_version_uses_separate_connection_and_exits_two(self):
        with self.scanner(tcp=True, options=("-V",), reply=b"fixture TCP version\0") as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 2, result)
            self.assertTrue(result["stdout"].endswith("fixture TCP version\n"))
            self.assertEqual(result["stderr"], "")
        self.assertEqual(scanner.daemon.commands, [b"zPING\0", b"zVERSION\0"])

    def test_tcp_automatically_selects_streaming(self):
        with self.scanner(tcp=True) as scanner:
            scanner.ready()
            result = self.assert_finished(scanner)
            self.assertIn("daemon is remote\n", result["log"])
            self.assertIn("client setup to scan via streaming\n", result["log"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3)

    def test_tcp_fdpass_option_still_selects_streaming(self):
        with self.scanner(tcp=True, options=("--fdpass",)) as scanner:
            scanner.ready()
            result = self.assert_finished(scanner)
            self.assertIn("client setup to scan via streaming\n", result["log"])

    def test_local_socket_takes_precedence_over_tcp_any(self):
        with self.scanner(extra_conf="TCPAddr any\nTCPSocket 1\n") as scanner:
            scanner.ready()
            result = self.assert_finished(scanner)
            self.assertIn("daemon is local\n", result["log"])

    def test_tcp_any_rejected_before_ping(self):
        with self.scanner(tcp=True, conf="TCPSocket {port}\nTCPAddr any\n") as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 2, result)
            self.assertIn("does not support binding to INADDR_ANY", result["stderr"])
            self.assertIn("can't setup client", result["stderr"])
        self.assertEqual(scanner.daemon.commands, [])

    def test_no_tcp_address_rejected_as_any(self):
        with self.scanner(conf="TCPSocket 1\n", server=False) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 2, result)
            self.assertIn("does not support binding to INADDR_ANY", result["stderr"])

    def test_all_tcp_addresses_must_connect(self):
        with self.scanner(tcp=True, conf="TCPSocket {port}\nTCPAddr 127.0.0.1\nTCPAddr any\n") as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 2, result)
            self.assertIn("does not support binding to INADDR_ANY", result["stderr"])
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 2)

    def test_tcp_refused_connection_is_startup_error(self):
        with self.scanner(tcp=True, server=False) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 2, result)
            self.assertIn("Could not connect to clamd", result["stderr"])
            self.assertIn("can't setup client", result["stderr"])

    def test_tcp_out_of_range_port_reports_curl_setup_error(self):
        with self.scanner(conf="TCPSocket 65536\nTCPAddr 127.0.0.1\n", server=False) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 2, result)
            self.assertIn("could not setup curl with tcp port", result["stderr"])
            self.assertIn("can't setup client", result["stderr"])

    def test_remote_startup_does_not_require_uid_exclusion(self):
        conf = ("TCPSocket {port}\nTCPAddr 127.0.0.1\nOnAccessMaxThreads 1\n"
                "OnAccessDisableDDD yes\nOnAccessIncludePath {tmp}\n")
        with self.scanner(tcp=True, conf=conf) as scanner:
            scanner.ready()
            self.assert_finished(scanner)

    def test_nonregular_object_forces_streaming(self):
        with self.scanning(payloads=(None,)) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands[-1], b"zINSTREAM\0")
        self.assertEqual(scanner.daemon.streams, [[]])

    def test_zero_ping_attempts_still_attempt_once(self):
        with self.scanner(server=False, options=("--ping=0:0",)) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 21, result)
            self.assertIn("PING timeout exceeded", result["stdout"])
            self.assertNotIn("PINGing again in ", result["stdout"])

    def test_ping_retries_twice_with_zero_interval(self):
        with self.scanner(server=False, options=("--ping=3:0",)) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 21, result)
            self.assertEqual(result["stdout"].count("PINGing again in 0 seconds\n"), 2)

    def test_ping_retry_uses_singular_for_one_second(self):
        with self.scanner(server=False, options=("--ping=2:1",)) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 21, result)
            self.assertIn("PINGing again in 1 second\n", result["stdout"])

    def test_wait_retry_is_debug_log_and_uses_singular(self):
        with self.scanner(server=False, options=("--wait", "--ping=2:1")) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 21, result)
            self.assertIn("Will try again in 1 second\n", result["log"])
            self.assertIn("Wait timeout exceeded", result["stdout"])
            self.assertNotIn("PINGing again in ", result["stdout"])

    def test_wait_retry_uses_plural_for_zero_seconds(self):
        with self.scanner(server=False, options=("--wait", "--ping=2:0")) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 21, result)
            self.assertIn("Will try again in 0 seconds\n", result["log"])

    def test_empty_ping_interval_is_zero(self):
        with self.scanner(options=("--ping=2:",)) as scanner:
            result = scanner.finish()
            self.assertEqual(result["exit"], 0, result)
            self.assertEqual(result["stderr"], "")

    def test_contscan_clean_reply_allows_access_without_ok_output(self):
        for conf in ("", "OnAccessDenyOnError no\n", "OnAccessDenyOnError yes\n"):
            with self.subTest(configuration=conf):
                with self.scanning(extra_conf=conf, reply=lambda cmd: cmd.split(b" ", 1)[1][:-1] + b": OK\0") as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), 1)
                    result = self.assert_finished(scanner)
                    self.assertNotIn(": OK", result["stdout"])
                self.assertEqual(scanner.daemon.commands[-1], b"zCONTSCAN " + os.fsencode(targets[0]) + b"\0")

    def test_contscan_found_denies_access_and_keeps_file(self):
        for conf in ("", "OnAccessDenyOnError no\n", "OnAccessDenyOnError yes\n"):
            with self.subTest(configuration=conf):
                with self.scanning(extra_conf=conf, reply=lambda cmd: cmd.split(b" ", 1)[1][:-1] + b": Test.Virus FOUND\0") as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), 2)
                    self.assertTrue(targets[0].exists())
                    result = self.assert_finished(scanner)
                    self.assertIn("{tmp}/sample-0: Test.Virus FOUND\n", result["stdout"])

    def test_streaming_transmits_exact_binary_payload_and_length(self):
        payload = bytes(range(256)) * 65
        with self.scanning(payloads=(payload,), options=("--stream",)) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands[-1], b"zINSTREAM\0")
        self.assertEqual(len(scanner.daemon.streams), 1)
        frames = scanner.daemon.streams[0]
        self.assertEqual([len(frame) for frame in frames], [8192, 8192, 256])
        self.assertTrue(all(0 < len(frame) <= 8192 for frame in frames))
        self.assertEqual(b"".join(frames), payload)
        self.assertEqual(sum(map(len, frames)), len(payload))

    def test_tcp_scan_streams_without_explicit_stream_option(self):
        with self.scanning(tcp=True) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands[-1], b"zINSTREAM\0")
        self.assertEqual(scanner.daemon.streams, [[b"sample"]])

    def test_stream_found_uses_local_filename_and_denies(self):
        with self.scanning(options=("--stream",), reply=b"stream: Test.Virus FOUND\0") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            result = self.assert_finished(scanner)
            self.assertIn("{tmp}/sample-0: Test.Virus FOUND\n", result["stdout"])
            self.assertNotIn("stream: Test.Virus", result["stdout"])

    def test_remove_action_unlinks_infected_file(self):
        # Import locally: communication reuses this module's scanner fixture.
        from test_clamonacc_communication import FramedClamd, Reply

        for stream in (False, True):
            with self.subTest(stream=stream):
                options = ("--stream", "--remove") if stream else ("--remove",)
                with self.scanning(payloads=(b"scanned", b"other"), options=options,
                                   reply=Reply((b"fixture: Test.Virus FOUND\0",)),
                                   daemon_factory=FramedClamd) as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), 2)
                    self.assertFalse(targets[0].exists())
                    self.assertTrue(targets[1].exists())
                    self.assertEqual(targets[1].read_bytes(), b"other")
                    result = self.assert_finished(scanner)
                    self.assertIn("{tmp}/sample-0: Removed.\n", result["stdout"])
                    self.assertIn("{tmp}/sample-0: Test.Virus FOUND\n", result["stdout"])
                self.assertEqual([cmd for cmd in scanner.daemon.commands if cmd],
                                 [b"zPING\0"] * 3 + [b"zINSTREAM\0" if stream else b"zFILDES\0"])
                self.assertEqual(scanner.daemon.streams, [[b"scanned"]] if stream else [])
                self.assertEqual(scanner.daemon.passed_files, [] if stream else [b"scanned"])

    def test_stream_max_length_skip_allows_without_scan_command(self):
        with self.scanning(options=("--stream",), extra_conf="StreamMaxLength 3\n") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3 + [b""])
        self.assertEqual(scanner.daemon.streams, [])

    def test_stream_max_length_equal_size_is_scanned(self):
        with self.scanning(options=("--stream",), extra_conf="StreamMaxLength 6\n") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 1)
            self.assert_finished(scanner)
        self.assertEqual(scanner.daemon.streams, [[b"sample"]])

    def test_error_reply_allows_by_default(self):
        for conf in ("", "OnAccessDenyOnError no\n"):
            with self.subTest(configuration=conf):
                with self.scanning(extra_conf=conf, options=("--stream",), reply=b"stream: fixture failure ERROR\0") as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), 1)
                    result = self.assert_finished(scanner)
                    self.assertIn("{tmp}/sample-0: fixture failure ERROR\n", result["stdout"])

    def test_error_reply_denied_when_configured(self):
        with self.scanning(options=("--stream",), extra_conf="OnAccessDenyOnError yes\n",
                           reply=b"stream: fixture failure ERROR\0") as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), 2)
            self.assert_finished(scanner)

    def test_malformed_reply_follows_deny_on_error(self):
        for setting, verdict in (("no", 1), ("yes", 2)):
            with self.subTest(deny_on_error=setting):
                with self.scanning(options=("--stream",), extra_conf=f"OnAccessDenyOnError {setting}\n",
                                   reply=b"invalid reply\0") as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), verdict)
                    result = self.assert_finished(scanner)
                    self.assertIn("Failed to parse reply", result["stdout"])

    def test_no_reply_follows_deny_on_error(self):
        for setting, verdict in (("no", 1), ("yes", 2)):
            with self.subTest(deny_on_error=setting):
                with self.scanning(options=("--stream",), extra_conf=f"OnAccessDenyOnError {setting}\n",
                                   reply=None) as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0]), verdict)
                    result = self.assert_finished(scanner)
                    self.assertIn("no reply from clamd", result["stdout"])

    def test_connection_failure_follows_deny_on_error(self):
        for setting, verdict in (("no", 1), ("yes", 2)):
            with self.subTest(deny_on_error=setting):
                with self.scanning(extra_conf=f"OnAccessDenyOnError {setting}\n") as (scanner, targets):
                    self.assertEqual(scanner.event(targets[0], disconnected=True), verdict)
                    result = self.assert_finished(scanner, error="Connection to clamd failed")
                    self.assertIn("Connection to clamd failed", result["stderr"])
                self.assertEqual(scanner.daemon.commands, [b"zPING\0"] * 3)

    def test_repeated_connection_failure_logged_once_then_recovery(self):
        with self.scanning(payloads=(b"one", b"two", b"three"), options=("--stream",)) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0], disconnected=True), 1)
            self.assertEqual(scanner.event(targets[1], disconnected=True), 1)
            self.assertEqual(scanner.event(targets[2]), 1)
            result = self.assert_finished(scanner, error="Connection to clamd failed")
            self.assertEqual(result["stderr"].count("Connection to clamd failed"), 1)
            self.assertEqual(result["stdout"].count("Connection to clamd re-established.\n"), 1)
        self.assertEqual(scanner.daemon.streams, [[b"three"]])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    ClientContract.binary = args.binary.resolve()
    ClientContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
