"""Source-derived admission fixtures run against the packaged Rust executable.
The runner owns and reaps the scanner/peer. Literal outputs come from the C
characterization, including its three standalone discovery probes.
"""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

binary, preload, case = sys.argv[1:]
app = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory(prefix="clamonacc-admission-") as fixture:
    # clamd's socket stays in clamd.conf; every OnAccess* key is clamonacc's.
    base = "OnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\n"
    clamd = "LocalSocket {sock}\n"
    watch = "ClamInotif: watching '{tmp}' (and all sub-directories)\n"
    no_include = "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\nERROR: Clamonacc: can't setup fanotify\n"
    conf, argv, want_exit, stdout, stderr = base, [], None, "", ""
    if case == "unknown-owner":
        conf = "OnAccessMaxThreads 1\nOnAccessExcludeUname no-such-account-xyz\nOnAccessIncludePath {tmp}\n"
        stdout = watch
    elif case == "unknown-owner-no-include":
        conf = "OnAccessMaxThreads 1\nOnAccessExcludeUname no-such-account-xyz\nOnAccessDisableDDD yes\n"
        want_exit, stderr = 2, no_include
    elif case == "no-include":
        conf += "OnAccessDisableDDD yes\n"
        want_exit, stderr = 2, no_include
    elif case == "mount-prevention":
        conf += "OnAccessMountPath {tmp}\nOnAccessPrevention yes\n"
        want_exit = 2
        stderr = "ERROR: Clamonacc: OnAccessMountPath and OnAccessPrevention cannot be combined\n"
    elif case == "regular-file":
        conf += "OnAccessDisableDDD yes\nOnAccessIncludePath {conf}\n"
    elif case == "missing-path":
        conf += "OnAccessDisableDDD yes\nOnAccessIncludePath {missing}\n"
    elif case == "disabled-ddd":
        # The first scalar wins, including the later zero thread count.
        conf += "OnAccessMaxThreads 0\nOnAccessDisableDDD yes\nOnAccessIncludePath {tmp}\n"
    elif case == "regex-root-excluded":
        conf += "OnAccessIncludePath {tmp}\nOnAccessExcludePath ^{tmp}$\n"
        stdout = watch
        stderr = "ERROR: ClamInotif: can't exclude '{tmp}'\n"
    elif case == "regex-root-not-matched":
        conf += "OnAccessIncludePath {tmp}\nOnAccessExcludePath ^{tmp}/elsewhere$\n"
        stdout = watch
    elif case == "watch-list-symlink":
        target = Path(fixture) / "target"
        target.mkdir()
        link = Path(fixture) / "link"
        link.symlink_to(target, target_is_directory=True)
        listing = Path(fixture) / "watch-list"
        listing.write_text(str(link) + "\n")
        argv = ["--watch-list=" + str(listing)]
        want_exit = 2
        stderr = f'ERROR: Clamonacc: watch root "{link}" must be a physical directory\n'
    elif case == "root-skipped":
        conf += "OnAccessIncludePath /\n"
        stderr = "ERROR: ClamInotif: Not watching path '/' while DDD is enabled\nERROR: ClamInotif: Please use the OnAccessMountPath option to watch '/'\n"
    elif case in ("watch-list-missing", "exclude-list-missing"):
        conf += "OnAccessIncludePath {tmp}\n"
        argv = ["--" + case.removesuffix("-missing") + "={missing}"]
        kind = "include" if case.startswith("watch") else "exclude"
        stderr = "ERROR: ClamMisc: could not open path list file `{missing}', No such file or directory\nERROR: ClamInotif: could not parse " + kind + " list (Invalid argument passed to function)\n"
        stdout = watch
    else:
        raise ValueError(case)
    onacc = "ClamdConfig {conf}\n" + conf
    scenario = dict(argv=["-c", "{onacc}", "-F"] + argv, conf=clamd, onacc=onacc, clamd="pong", timeout=1)
    run = subprocess.run([sys.executable, "harness/run_scenario.py", "--preload", preload, binary], cwd=app,
                         input=json.dumps(scenario), text=True, capture_output=True, timeout=15)
    assert run.returncode == 0, (run.stdout, run.stderr)
    report = json.loads(run.stdout)
    assert report == dict(exit=want_exit, stdout=stdout, stderr=stderr,
                          clamd_received=["zPING"] * 3), (case, report, run.stderr)

    trace = json.loads(next(line.removeprefix("fanotify: ") for line in run.stderr.splitlines()
                            if line.startswith("fanotify: ")))
    marks = [line for line in trace if line.startswith("mark flags=0x1 ")]
    if case in ("regular-file", "missing-path", "disabled-ddd"):
        assert len(marks) == 1, (case, trace)
        assert marks[0].startswith("mark flags=0x1 mask=0x8000029 path="), trace
    if case in ("root-skipped", "watch-list-missing", "exclude-list-missing", "regex-root-excluded"):
        assert marks == [], (case, trace)

    if case == "regex-root-not-matched":
        assert len(marks) == 2, (case, trace)
        assert sorted(line.split(" mask=")[1].split(" path=")[0] for line in marks) == ["0x400003c0", "0x8000029"], trace
