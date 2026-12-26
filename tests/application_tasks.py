"""Exercise task lifetimes and signal addressing in regular application guests."""

import argparse
from pathlib import Path
import subprocess
import tempfile


GUEST = r"""
import ctypes as c, errno, fcntl, os, select, signal as s, sys, threading

lib = c.CDLL(None, use_errno=True)
def error(expected, *args):
    result = lib.syscall(*args)
    assert result == -1 and c.get_errno() == expected, (args, result, c.get_errno())

assert os.getpid() == threading.get_native_id() == 1 and os.getppid() == 0
assert os.getpgrp() == os.getpgid(0) == os.getpgid(1)
assert os.getsid(0) == os.getsid(1)
for nr in (121, 124, 434):
    error(errno.ESRCH, nr, 0x7fffffff, 0)
error(errno.EINVAL, 434, 0, 0)
error(errno.EINVAL, 434, -1, 0)
error(errno.EINVAL, 434, 1, 1)
error(errno.EINVAL, 62, 1, 65)
error(errno.EINVAL, 200, 0, 0)
error(errno.EINVAL, 234, 1, 0, 0)
error(errno.ESRCH, 234, 2, 1, 0)
error(errno.ESRCH, 62, 0x7fffffff, 0)
error(errno.ESRCH, 200, 0x7fffffff, 0)

# A mask change commits before oldset is written. The input may alias
# the output, while SIGKILL and SIGSTOP always remain unblocked.
def mask():
    current = c.c_ulong()
    assert lib.syscall(14, -1, 0, c.byref(current), 8) == 0
    return current.value

original = mask()
bit = 1 << (s.SIGUSR2 - 1)
unmaskable = (1 << (s.SIGSTOP - 1)) | (1 << (s.SIGKILL - 1))
bits = c.c_ulong(bit | unmaskable)
error(errno.EINVAL, 14, 0, c.byref(bits), 0, 4)
error(errno.EFAULT, 14, 0, 1, 0, 8)
error(errno.EINVAL, 14, 3, c.byref(bits), 0, 8)
assert mask() == original
error(errno.EFAULT, 14, 0, c.byref(bits), 1, 8)
assert mask() == original | bit
assert lib.syscall(14, 2, c.byref(bits), c.byref(bits), 8) == 0
assert bits.value == original | bit and mask() == bit
error(errno.EINVAL, 127, c.byref(bits), 9)
error(errno.EFAULT, 127, 1, 8)
assert lib.syscall(127, 0, 0) == 0
os.kill(1, s.SIGUSR2)
short = c.c_ulong(-1)
assert lib.syscall(127, c.byref(short), 2) == 0
assert short.value == 0xffffffffffff0000 | bit
assert s.sigpending() == {s.SIGUSR2}
assert s.sigwait({s.SIGUSR2}) == s.SIGUSR2
assert not s.sigpending()
assert lib.syscall(14, 2, c.byref(c.c_ulong(original)), 0, 8) == 0
assert mask() == original

# A new session, explicit process groups and blocked signals all use
# the sender's guest credentials and visible PID.
signo = s.SIGUSR1
s.pthread_sigmask(s.SIG_BLOCK, {signo})
r, w = os.pipe()
child = os.fork()
if child == 0:
    os.close(r)
    me = os.getpid()
    assert me > 1 and me == threading.get_native_id() and os.getppid() == 1
    os.setsid()
    assert os.getpgrp() == os.getpgid(0) == os.getsid(0) == me
    # Inspect raw siginfo_t because libc rewrites SI_TKILL to SI_USER.
    mask = c.c_ulong(1 << (signo - 1))
    timeout = (c.c_long * 2)(2, 0)
    for expected in (0, -6, -6, 0, 0, -1):
        os.write(w, b"s")
        info = (c.c_int * 32)()
        assert lib.syscall(128, c.byref(mask), info, timeout, 8) == signo
        assert info[4:6] == [1, os.getuid()] and info[2] == expected, info[:7]
        if expected == -1:
            assert info[6] == 7
    os._exit(0)
os.close(w)
fd = os.pidfd_open(child, os.O_NONBLOCK)
assert not os.get_inheritable(fd)
assert fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_NONBLOCK
assert f"Pid:\t{child}\n" in open(f"/proc/self/fdinfo/{fd}").read()
assert os.read(r, 1) == b"s"
assert os.getpgid(child) == os.getsid(child) == child
error(errno.ESRCH, 234, 1, child, 0)
os.kill(child, signo)
assert os.read(r, 1) == b"s"
assert lib.syscall(200, child, signo) == 0
assert os.read(r, 1) == b"s"
assert lib.syscall(234, child, child, signo) == 0
assert os.read(r, 1) == b"s"
os.killpg(child, signo)
assert os.read(r, 1) == b"s"
s.pidfd_send_signal(fd, signo)
assert os.read(r, 1) == b"s"
assert lib.sigqueue(child, signo, 7) == 0
assert os.waitpid(child, 0) == (child, 0)
assert select.select([fd], [], [], 1)[0] == [fd]
error(errno.ESRCH, 424, fd, 0, 0, 0)
error(errno.ESRCH, 434, child, 0)
os.close(fd)
os.close(r)

# Verify the distinction between a target process and a nonleader TID.
ready = threading.Event()
received = threading.Event()
events = []
def waiter():
    tid = threading.get_native_id()
    assert os.getpid() == 1 and os.getppid() == 0 and tid != 1
    assert lib.syscall(186) == tid
    ready.set()
    events.append(s.sigtimedwait({signo}, 2))
    received.set()
    events.append(s.sigtimedwait({signo}, 2))

worker = threading.Thread(target=waiter)
worker.start()
assert ready.wait(2)
tid = worker.native_id
error(errno.ESRCH, 234, tid, tid, 0)
fd = os.pidfd_open(tid, 128)
assert lib.syscall(234, 1, tid, signo) == 0
assert received.wait(2)
s.pidfd_send_signal(fd, signo)
worker.join()
assert all(event and event.si_pid == 1 for event in events), events
assert select.select([fd], [], [], 1)[0] == [fd]
os.close(fd)

# Reparent a grandchild to the namespace reaper.
r, w = os.pipe()
first = os.fork()
if first == 0:
    os.close(w)
    second = os.fork()
    if second == 0:
        assert os.read(r, 1) == b"r"
        os._exit(0 if os.getppid() == 1 else 1)
    os._exit(0)
os.close(r)
assert os.waitpid(first, 0) == (first, 0)
os.write(w, b"r")
os.close(w)
assert os.wait()[1] == 0

# An exec from a nonleader replaces the leader and retires the old TID.
def replace():
    assert os.getpid() == 1 and lib.syscall(186) != 1
    os.execl(sys.executable, sys.executable, "-ISB", "-c",
             "import os, threading; assert os.getpid() == threading.get_native_id() == 1 and os.getppid() == 0")
worker = threading.Thread(target=replace)
worker.start()
worker.join()
raise AssertionError("exec did not replace the calling thread")
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--platform", choices=["ptrace", "systrap", "both"], default="both")
    args = parser.parse_args()
    platforms = ("systrap", "ptrace") if args.platform == "both" else (args.platform,)
    for platform in platforms:
        with tempfile.TemporaryDirectory(prefix="bvisor-tasks-") as folder:
            cmd = [args.runtime, "--root", Path(folder) / "state", "--platform=" + platform,
                   "do", "python3", "-ISB", "-c", GUEST]
            status = subprocess.run(cmd, timeout=20).returncode
            if status:
                raise SystemExit(f"{platform} task and signal checks exited {status}")
            print(f"{platform} task and signal checks passed", flush=True)


if __name__ == "__main__":
    main()
