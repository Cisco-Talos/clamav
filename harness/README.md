# Linux on-access scanner tests

## C client regression suite

Run these tests against the C version of clamonacc. If you are reviewing
the Rust replacement, build and keep the C executable and its libraries
from the first commit in this series in a separate build directory.

On a Linux host with ClamAV's build dependencies, Python 3.10 or later,
a C compiler, and a mounted /proc, run the following from the source root
as an ordinary user.

```sh
cmake -S . -B build-c -DENABLE_CLAMONACC=ON -DCMAKE_BUILD_TYPE=Release
cmake --build build-c --target clamonacc --parallel
harness/run-c-tests.sh build-c/clamonacc/clamonacc
```

The runner compiles a fanotify fixture in a temporary directory, runs the
14 test modules sequentially and stops at the first failing module. The
tests start the scanner themselves. They use local sockets, scripted daemon
replies and process-local fixtures to check startup, watch lists, scan
requests, error handling, logging and resource cleanup. Use a temporary
filesystem that allows loading shared libraries. These tests expect the
C client's protocol and diagnostics.

## Live smoke test for either client

Use a dedicated Linux VM or container with fanotify, CAP_SYS_ADMIN,
util-linux (setpriv), and a running test clamd. Configure a local Unix
socket, a readable log with `LogClean yes`, EICAR detection, and
`OnAccessExcludeUname` for the daemon user. Use a test configuration
without watch paths. Leave uid 1 available for the test writer and
choose a parent directory it can traverse on a filesystem with fanotify
and file handle support.

Run as root, substituting the paths for your test daemon and scanner.

```sh
python3 harness/live_scan.py --binary build-c/clamonacc/clamonacc \
    --config /etc/clamav/clamd.conf --log /var/log/clamav/clamd.log \
    --directory /var/tmp
```

The test copies the configuration into a temporary directory and starts
a scanner on a fresh watch root. It checks the daemon's new log entries for
both a clean file and the EICAR test file, then stops the scanner and
removes its temporary files. The Rust client also exercises loading an
existing clamd.conf through `-c`.
