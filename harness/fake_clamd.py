#!/usr/bin/env python3
"""A scripted clamd on a Unix socket, for driving clamonacc without root.

Usage: fake_clamd.py SOCKET_PATH REPLY_SPEC [--once]

REPLY_SPEC names how every connection is answered:
  pong            reply "PONG\\0" to any command
  version         reply "ClamAV 1.5.0/27000/Mon Jan 1 00:00:00 2026\\0"
  unknown         reply "UNKNOWN COMMAND\\0"
  silent          accept, read, close without replying
  refuse          close immediately
  fragmented      "PONG\\0" in two writes with a pause between

Every request's command bytes are appended to SOCKET_PATH.log as one
line of JSON so a checker can compare what the two binaries sent.
"""
from __future__ import annotations

import json
import os
import socket
import signal
import sys
import time

REPLIES = {
    "pong": b"PONG\0",
    "version": b"ClamAV 1.5.0/27000/Mon Jan  1 00:00:00 2026\0",
    "unknown": b"UNKNOWN COMMAND\0",
}


def serve(path: str, spec: str, once: bool) -> None:
    if os.path.exists(path):
        os.unlink(path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(path)
    srv.listen(8)
    srv.settimeout(.05)
    stopping = False
    def stop(_signal, _frame):
        nonlocal stopping
        stopping = True
    signal.signal(signal.SIGTERM, stop)
    idle_deadline = time.monotonic() + 30
    log = open(path + ".log", "a", buffering=1)
    try:
        while True:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                if stopping or time.monotonic() >= idle_deadline:
                    return
                continue
            idle_deadline = time.monotonic() + 30
            with conn:
                if spec == "refuse":
                    log.write(json.dumps({"command": None, "spec": spec}) + "\n")
                    continue
                conn.settimeout(5)
                session = False
                request_id = 0
                while True:
                    data = b""
                    try:
                        # Read one command at a time; IDSESSION pipelines commands.
                        while not data.endswith(b"\n") and b"\0" not in data:
                            chunk = conn.recv(1)
                            if not chunk:
                                break
                            data += chunk
                    except (socket.timeout, ConnectionResetError):
                        break
                    if not data:
                        break
                    command = data.rstrip(b"\n\0").decode("latin-1")
                    log.write(json.dumps({"command": command, "spec": spec}) + "\n")
                    if command == "zIDSESSION":
                        session = True
                        continue
                    if command == "zEND":
                        break
                    if spec == "silent":
                        break
                    reply = REPLIES.get("pong" if spec == "fragmented" else spec, REPLIES["pong"])
                    if session:
                        request_id += 1
                        reply = f"{request_id}: ".encode() + reply
                    try:
                        if spec == "fragmented":
                            conn.sendall(reply[:2])
                            time.sleep(0.2)
                            conn.sendall(reply[2:])
                        else:
                            conn.sendall(reply)
                    except (BrokenPipeError, ConnectionResetError):
                        break
                    if not session:
                        break
            if once:
                return
    finally:
        log.close()
        srv.close()
        if os.path.exists(path):
            os.unlink(path)


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(2)
    serve(sys.argv[1], sys.argv[2], "--once" in sys.argv[3:])
