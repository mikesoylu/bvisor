"""Race PID 1's post-fork signal mask restoration against a new sender."""
import argparse
from pathlib import Path
import subprocess
import tempfile


GUEST = r"""
import ctypes, os, signal, sys
assert os.getpid() == 1
lib = ctypes.CDLL(None)
kind = sys.argv[1]
sig = signal.SIGTERM
if kind == "wait":
    signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
if kind == "caught":
    signal.signal(sig, lambda n, f: os._exit(43))
child = os.fork()
if child == 0:
    if kind == "tgkill":
        rc = lib.syscall(234, 1, 1, sig)
    elif kind == "tkill":
        rc = lib.syscall(200, 1, sig)
    else:
        rc = lib.syscall(62, 1, sig)
    os._exit(0 if rc == 0 else 2)
assert os.waitpid(child, 0) == (child, 0)
if kind == "wait":
    event = signal.sigtimedwait([sig], 1)
    assert event.si_pid == child
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [sig])
    os._exit(0)
os._exit(3)
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--platform", choices=["notify", "ptrace", "systrap", "both"], default="both")
    parser.add_argument("--rounds", type=int, default=25)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("expected positive --rounds")
    platforms = ("notify", "ptrace") if args.platform == "both" else (args.platform,)
    cases = (("kill", 143), ("tkill", 143), ("tgkill", 143), ("wait", 0), ("caught", 43))
    for platform in platforms:
        with tempfile.TemporaryDirectory(prefix="rb-peer-signals-") as folder:
            cmd = [args.runtime, "--root", Path(folder) / "state", "--platform=" + platform,
                   "--signal-unkillable-policy=none", "do", "python3", "-ISB", "-c", GUEST]
            for i in range(args.rounds):
                for kind, expected in cases:
                    p = subprocess.run([*cmd, kind], timeout=10)
                    if p.returncode != expected:
                        raise RuntimeError(f"{platform} round {i+1} {kind} expected {expected}, got {p.returncode}")
            print(f"{platform} passed {args.rounds * len(cases)} peer signal trials", flush=True)


if __name__ == "__main__":
    main()
