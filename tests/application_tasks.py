"""Exercise task lifetimes and signal addressing in regular application guests."""

import argparse
from pathlib import Path
import subprocess
import tempfile


LINEAGE = r"""
import ctypes, os, threading
lib = ctypes.CDLL(None)
outer = os.getpid()
if outer == 1:
    assert os.getppid() == 0
assert lib.prctl(36, 1, 0, 0, 0) == 0
ready, announce = os.pipe()
seen, sampled = os.pipe()
gate, resume = os.pipe()
middle = os.fork()
if middle == 0:
    os.close(ready)
    os.close(resume)
    before = os.getpid()
    assert os.getppid() == outer
    leaf = os.fork()
    if leaf:
        os.close(sampled)
        os.write(announce, leaf.to_bytes(4, "little"))
        assert os.read(seen, 1) == b"x"
        os._exit(9)
    os.close(announce)
    os.close(seen)
    started, continued = threading.Event(), threading.Event()
    finished = []

    def check(expected):
        assert lib.prctl(15, b"a) R 1 )\n\xff", 0, 0, 0) == 0
        for _ in range(32):
            assert os.getppid() == expected

    def worker():
        check(before)
        started.set()
        assert continued.wait(5)
        check(outer)
        finished.append(True)

    thread = threading.Thread(target=worker)
    thread.start()
    check(before)
    assert started.wait(5)
    assert os.write(sampled, b"x") == 1
    assert os.read(gate, 1) == b"y"
    continued.set()
    check(outer)
    thread.join()
    assert finished == [True]
    os._exit(18)

os.close(announce)
os.close(sampled)
os.close(seen)
os.close(gate)
leaf = int.from_bytes(os.read(ready, 4), "little")
assert leaf > 0 and leaf != middle
assert os.waitpid(middle, 0) == (middle, 9 << 8)
assert os.write(resume, b"y") == 1
assert os.waitpid(leaf, 0) == (leaf, 18 << 8)
"""


PEER_WAIT = r"""
import os, signal, time
sig = signal.SIGTERM
bit = 1 << (sig - 1)
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
child = os.fork()
if child == 0:
    # Wait for Linux to install the temporary wait mask. Sending
    # earlier would exercise an already-pending signal instead.
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        status = open("/proc/1/status").read()
        if not int(status.split("SigBlk:")[1].splitlines()[0], 16) & bit:
            os.kill(1, sig)
            os._exit(0)
        time.sleep(.001)
    os._exit(1)
event = signal.sigtimedwait([sig], 3)
assert event and event.si_pid == child and event.si_signo == sig, event
assert os.waitpid(child, 0) == (child, 0)

assert signal.sigtimedwait([sig], .005) is None
signal.pthread_sigmask(signal.SIG_UNBLOCK, [sig])
os.write(1, b"waited\n")
os.kill(1, sig)
raise AssertionError("wait mask survived timeout")
"""


PEER_REALTIME = r"""
import os, signal, sys
sig = signal.SIGRTMAX
if sys.argv[1] == "blocked":
    signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
os.kill(1, sig)
if sys.argv[1] == "blocked":
    assert sig in signal.sigpending()
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [sig])
raise AssertionError("unhandled real-time signal did not terminate init")
"""


PEER_QUEUED = r"""
import ctypes as c, errno, os, signal, sys
lib = c.CDLL(None, use_errno=True)
mode = sys.argv[1]
sig = signal.SIGUSR1
if mode == "pidfd":
    self_fd = os.pidfd_open(1)
def send():
    info = (c.c_int * 32)(sig, 0, -1, 0, os.getpid(), os.getuid(), 23)
    if mode == "group":
        os.kill(0, sig)
    elif mode == "pidfd":
        signal.pidfd_send_signal(self_fd, sig)
    elif mode == "thread":
        assert lib.syscall(297, 1, 1, sig, info) == 0
    else:
        assert lib.syscall(129, 1, sig, info) == 0

signal.signal(sig, signal.SIG_IGN)
send()
received = []
signal.signal(sig, lambda signo, frame: received.append(signo))
send()
assert received == [sig]
signal.signal(sig, signal.SIG_DFL)
assert lib.syscall(129, 1, sig, 1) == -1 and c.get_errno() == errno.EFAULT
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
send()
assert sig in signal.sigpending()
event = signal.sigtimedwait([sig], 1)
assert event and event.si_pid == 1 and event.si_uid == os.getuid()
if mode not in ("group", "pidfd"):
    assert event.si_code == -1 and event.si_status == 23
signal.pthread_sigmask(signal.SIG_UNBLOCK, [sig])
os.write(1, b"consumed\n")
if mode == "thread":
    signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
    send()
    assert sig in signal.sigpending()
    signal.pthread_sigmask(signal.SIG_UNBLOCK, [sig])
elif mode == "queue":
    child = os.fork()
    if not child:
        send()
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
else:
    send()
raise AssertionError("unhandled signal did not terminate init")
"""


SUBREAPER = r"""
import ctypes as c, errno, os, sys, threading
lib = c.CDLL(None, use_errno=True)


def reap_as(value):
    assert lib.prctl(36, c.c_ulong(value), 0, 0, 0) == 0


def reaping():
    state = c.c_int(-1)
    assert lib.prctl(37, c.byref(state), 0, 0, 0) == 0
    assert state.value in (0, 1)
    return state.value
"""


SUBREAPER_THREADS = SUBREAPER + r"""
turns = int(sys.argv[1])
assert reaping() == 0
ready, done = threading.Event(), threading.Event()


def setter():
    # The second prctl argument is unsigned long, not a 32-bit int.
    reap_as(1 << 32)
    assert reaping() == 1
    ready.set()
    assert done.wait(5)


worker = threading.Thread(target=setter)
worker.start()
assert ready.wait(5)
for _ in range(turns):
    assert reaping() == 1
done.set()
worker.join()
assert reaping() == 1

# Two conflicting setters may commit in either order. A later,
# isolated setter restores a reliable group-wide result.
gate = threading.Barrier(3)
seen = []


def toggle(value):
    for _ in range(6):
        gate.wait(5)
        reap_as(value)
        gate.wait(5)
    seen.append(value)


workers = [threading.Thread(target=toggle, args=(n,)) for n in (0, 1)]
for thread in workers:
    thread.start()
for _ in range(6):
    gate.wait(5)
    assert reaping() in (0, 1)
    gate.wait(5)
for thread in workers:
    thread.join()
assert sorted(seen) == [0, 1]
reap_as(1)
for _ in range(turns):
    assert reaping() == 1
child = os.fork()
if not child:
    os._exit(reaping())
assert os.waitpid(child, 0) == (child, 0)
assert reaping() == 1
reap_as(0)
assert reaping() == 0
"""


SUBREAPER_CHECKPOINT = SUBREAPER + r"""
worker = threading.Thread(target=reap_as, args=(1,))
worker.start()
worker.join()
assert reaping() == 1
barrier()
assert reaping() == 1
reap_as(0)
assert reaping() == 0
os.write(1, b"restored subreaper\n")
"""


GUEST = r"""
import ctypes as c, errno, fcntl, mmap, os, resource, select, signal as s, sys, threading, time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
def error(expected, *args):
    result = lib.syscall(*args)
    assert result == -1 and c.get_errno() == expected, (args, result, c.get_errno())

def wait_class(pid, fd, kind):
    for classes in (0, 0x20000000, 0x40000000, 0x80000000, 0xc0000000):
        flags = classes | os.WNOHANG
        options = flags | os.WEXITED
        for args in ((61, pid, 0, flags, 0),
                     (247, os.P_PID, pid, 0, options, 0),
                     (247, os.P_PIDFD, fd, 0, options, 0)):
            if kind == "worker" or (kind == "process" and classes == 0x80000000) or (
                    kind == "alternate" and classes < 0x40000000):
                error(errno.ECHILD, *args)
            else:
                assert lib.syscall(*args) == 0, (kind, args, c.get_errno())

assert os.getpid() == threading.get_native_id() == 1 and os.getppid() == 0
assert os.getpgrp() == os.getpgid(0) == os.getpgid(1)
assert os.getsid(0) == os.getsid(1)
for nr in (121, 124, 434):
    error(errno.ESRCH, nr, 0x7fffffff, 0)
error(errno.EINVAL, 434, 0, 0)
error(errno.EINVAL, 434, -1, 0)
error(errno.EINVAL, 434, 1, 1)
error(errno.EINVAL, 62, 1, 65)
assert lib.syscall(62, 0, 0) == 0
error(errno.EINVAL, 62, 0, 65)
error(errno.ESRCH, 62, -1, 0)
error(errno.ESRCH, 62, -0x80000000, 0)
error(errno.ESRCH, 62, -0x7fffffff, 0)
error(errno.EINVAL, 200, 0, 0)
error(errno.EINVAL, 234, 1, 0, 0)
error(errno.ESRCH, 234, 2, 1, 0)
error(errno.ESRCH, 62, 0x7fffffff, 0)
error(errno.ESRCH, 200, 0x7fffffff, 0)
error(errno.EINVAL, 109, 0, -1)
error(errno.ESRCH, 109, 0x7fffffff, 0)
error(errno.EBADF, 424, -1, 0, 0, 0)
error(errno.EINVAL, 424, -1, 0, 0, 3)
error(errno.EINVAL, 61, 1, 0, os.WEXITED, 0)
error(errno.ESRCH, 61, -0x80000000, 0, 0, 0)
error(errno.ECHILD, 61, 1, 0, os.WNOHANG, 0)
error(errno.ECHILD, 61, -1, 0, os.WNOHANG, 0)
error(errno.ECHILD, 247, os.P_ALL, 0, 0, os.WEXITED | os.WNOHANG, 0)
error(errno.EINVAL, 247, os.P_PID, 0, 0, os.WEXITED, 0)
error(errno.EFAULT, 247, os.P_PID, 1, 1, os.WEXITED, 0)
info = (c.c_uint * 32)(*([42] * 32))
error(errno.ECHILD, 247, os.P_PID, 1, info, os.WEXITED, 0)
assert list(info) == [0, 0, 0, 42, 0, 0, 0] + [42] * 25

# Copied iovecs stay within the stopped task. Short transfers stop at
# the first inaccessible page, even when it occurs within one vector.
def iov(*fields):
    return (c.c_ulong * len(fields))(*fields)
page = mmap.PAGESIZE
no_flags = c.c_ulong(0)  # Sixth syscall argument travels on the stack.
with mmap.mmap(-1, page * 3) as pages:
    base = c.addressof(c.c_char.from_buffer(pages))
    data = iov(base, 4)
    edge = iov(base + page * 2 - 2, 4)
    pages[:4] = b'abcd'
    pages[page*2-2:page*2] = b'xy'
    assert lib.mprotect(c.c_void_p(base + page*2), page, 0) == 0
    assert lib.syscall(310, 1, data, 1, edge, 1, no_flags) == 2
    assert pages[:4] == b'xycd'
    pages[:4] = b'abcd'
    assert lib.syscall(311, 1, data, 1, edge, 1, no_flags) == 2
    assert pages[page*2-2:page*2] == b'ab'
    assert lib.mprotect(c.c_void_p(base + page*2), page, mmap.PROT_READ) == 0
    readonly = iov(base + page*2, 4)
    error(errno.EFAULT, 311, 1, data, 1, readonly, 1, no_flags)
    error(errno.EFAULT, 310, 1, readonly, 1, data, 1, no_flags)
    for nr in (310, 311):
        error(errno.EPERM, nr, c.c_ulong(2**32 + 1), data, 1, data, 1, no_flags)
        error(errno.EINVAL, nr, 1, data, 1, data, 1, c.c_ulong(2**32))
        error(errno.EINVAL, nr, 1, data, 1, data, 1025, no_flags)
        error(errno.EFAULT, nr, 1, 1, 1, data, 1, no_flags)
        error(errno.EFAULT, nr, 1, data, 1, 1, 1, no_flags)
        assert lib.syscall(nr, 1, iov(0, 0), 1, 1, 1, no_flags) == 0
        assert lib.syscall(nr, 1, data, 1, data, 1, no_flags) == 4
big = c.create_string_buffer(b'z' * 65537)
copied = c.create_string_buffer(65537)
assert lib.syscall(310, 1, iov(c.addressof(copied), 65537), 1, iov(c.addressof(big), 65537), 1, no_flags) == 65537
assert copied.raw == big.value

# Thread names are fixed-size byte arrays. Group controls are shared
# by workers, while parent-death signals are local to one thread.
for option, expected in ((7, 0), (21, 2), (27, 3), (39, 1)):
    assert lib.prctl(option, 0, 0, 0, 0) == expected
assert lib.prctl(38, 1, 0, 0, 0) == 0
assert lib.prctl(42, 0, 0, 0, 0) in (0, 1, 3)
for option in (38, 39, 42):
    error(errno.EINVAL, 157, option, 0, 0, 0, 1)
error(errno.EINVAL, 157, 38, 0, 0, 0, 0)
for option in (2, 16, 37):
    error(errno.EFAULT, 157, option, 1, 0, 0, 0)
name = c.create_string_buffer(16)
assert lib.prctl(16, name, 0, 0, 0) == 0
original_name = name.value
for data in (b'1234567890123456', b'x\n\xff\n', b'', original_name):
    assert lib.prctl(15, data, 0, 0, 0) == 0
    assert lib.prctl(16, name, 0, 0, 0) == 0
    assert name.raw == data[:15].ljust(16, b'\0'), name.raw

def control(option):
    value = c.c_int(-1)
    assert lib.prctl(option, c.byref(value), 0, 0, 0) == 0
    return value.value

assert control(2) == s.SIGKILL and control(37) == 0
assert lib.prctl(36, 2, 0, 0, 0) == 0 and control(37) == 1
child = os.fork()
if not child:
    assert control(2) == control(37) == 0
    assert lib.prctl(1, s.SIGUSR1, 0, 0, 0) == 0
    assert lib.prctl(36, 1, 0, 0, 0) == 0
    states = []
    def inspect_worker():
        states.append((control(2), control(37)))
        assert lib.prctl(1, s.SIGUSR2, 0, 0, 0) == 0
        states.append((control(2), control(37)))
    thread = threading.Thread(target=inspect_worker)
    thread.start()
    thread.join()
    assert states == [(0, 1), (s.SIGUSR2, 1)], states
    assert control(2) == s.SIGUSR1 and control(37) == 1
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)

# Interval timers are shared by the group, cleared at fork and
# preserved across exec, even when different workers arm them.
for kind in (s.ITIMER_REAL, s.ITIMER_VIRTUAL, s.ITIMER_PROF):
    assert s.getitimer(kind) == (0, 0)
error(errno.EINVAL, 36, 3, iov(0, 0, 0, 0))
error(errno.EFAULT, 36, 0, 1)
child = os.fork()
if child == 0:
    assert lib.alarm(120) == 0
    assert s.setitimer(s.ITIMER_PROF, 120, 20) == (0, 0)
    def arm():
        s.setitimer(s.ITIMER_VIRTUAL, 120, 10)
    worker = threading.Thread(target=arm)
    worker.start()
    worker.join()
    for kind in range(3):
        left, period = s.getitimer(kind)
        assert 60 < left < 125 and period == 10 * kind, (kind, left, period)
    fork = os.fork()
    if fork == 0:
        assert all(s.getitimer(kind) == (0, 0) for kind in range(3))
        os._exit(0)
    assert os.waitpid(fork, 0) == (fork, 0)
    os.execl(sys.executable, sys.executable, "-ISB", "-c", '''
import signal as s
for kind in range(3):
    left, period = s.getitimer(kind)
    assert 60 < left < 125 and period == 10 * kind, (kind, left, period)
''')
assert os.waitpid(child, 0) == (child, 0)
assert lib.prctl(36, 0, 0, 0, 0) == 0 and control(37) == 0

# Both legacy limit calls and prlimit64 see the same process state.
for kind in range(16):
    old = iov(0, 0)
    assert lib.syscall(97, kind, old) == 0
    assert tuple(old) == tuple(c.c_ulong(n).value for n in resource.getrlimit(kind))
    explicit = iov(0, 0)
    assert lib.syscall(302, 1, kind, 0, explicit) == 0
    assert explicit[:] == old[:]
    assert lib.syscall(302, 0, kind, 0, 0) == 0
kind = resource.RLIMIT_NOFILE
error(errno.EINVAL, 97, 16, old)
error(errno.EINVAL, 160, kind, iov(2, 1))
error(errno.EINVAL, 302, 0, kind, iov(2, 1), 0)
error(errno.EFAULT, 97, kind, 0)
error(errno.EFAULT, 160, kind, 0)
error(errno.EFAULT, 302, 1, kind, 0, 1)
error(errno.ESRCH, 302, 0x7fffffff, kind, 0, old)
limits = resource.getrlimit(kind)
child = os.fork()
if not child:
    pair = iov(*limits)
    assert lib.syscall(302, 0, kind, pair, pair) == 0
    assert tuple(pair) == limits
    target = min(limits[0], 64)
    assert lib.syscall(160, kind, iov(target, target)) == 0
    assert resource.getrlimit(kind) == (target, target)
    if target < limits[1]:
        error(errno.EPERM, 160, kind, pair)
        error(errno.EPERM, 302, os.getpid(), kind, pair, 0)
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
assert resource.getrlimit(kind) == limits

# Process elapsed time uses the sandbox boot clock. CPU counters
# include completed work in other threads and reaped children.
def uptime():
    with open('/proc/uptime') as source:
        return float(source.read().split()[0])
def ticks():
    with open('/proc/self/stat') as source:
        return tuple(map(int, source.read().rsplit(') ', 1)[1].split()[11:15]))
def burn():
    end = time.process_time() + .035
    while time.process_time() < end:
        pass

error(errno.EFAULT, 100, 1)
before = uptime()
start = os.times()
if sys.argv[1:] != ["notify"]:
    assert before <= start.elapsed <= uptime(), start
child = os.fork()
if not child:
    burn()
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
thread = threading.Thread(target=burn)
thread.start()
thread.join()
fields = iov(0, 0, 0, 0)
before = ticks()
elapsed = lib.syscall(100, fields)
assert elapsed >= 0 and elapsed <= lib.syscall(100, 0)
assert all(a <= b <= d for a, b, d in zip(before, fields, ticks()))
current = os.times()
assert current.elapsed >= start.elapsed >= 0
assert current.children_user + current.children_system > start.children_user + start.children_system
assert current.user + current.system > start.user + start.system

# Negative CPU clocks encode a guest PID or TID. Process clocks are
# visible to other processes, thread clocks only within one group.
def cpu_id(target, counter):
    return (~target << 3) | counter

def cpu_value(target, counter, nr=228):
    value = iov(0, 0)
    assert lib.syscall(nr, cpu_id(target, counter), value) == 0
    assert value[1] < 10**9
    return value[0] * 10**9 + value[1]

for counter in (0, 1, 2, 4, 5, 6):
    assert cpu_value(0, counter) <= cpu_value(1, counter)
    assert cpu_value(1, counter, 229) == cpu_value(0, counter, 229) > 0
    assert lib.syscall(229, cpu_id(1, counter), 0) == 0
    error(errno.EFAULT, 228, cpu_id(1, counter), 0)
    for target in (0, 1):
        if counter < 4:
            assert lib.syscall(230, cpu_id(target, counter), 0, iov(0, 0), 0) == 0
        else:
            error(errno.EINVAL, 230, cpu_id(target, counter), 0, iov(0, 0), 0)
    error(errno.EINVAL, 230, cpu_id(0xffffff, counter), 0, iov(0, 0), 0)
    error(errno.EFAULT, 230, cpu_id(0xffffff, counter), 0, 0, 0)
    error(errno.EINVAL, 230, cpu_id(1, counter), 0, iov(0, 10**9), 0)
    for nr in (228, 229):
        error(errno.EINVAL, nr, cpu_id(0xffffff, counter), 0)
for nr in (228, 229):
    error(errno.EINVAL, nr, cpu_id(1, 7), 0)
error(errno.EFAULT, 230, cpu_id(1, 7), 0, 0, 0)
error(errno.EINVAL, 230, cpu_id(1, 7), 0, iov(0, 0), 0)
error(errno.ENOTSUP, 230, cpu_id(1, 3), 0, 0, 0)

# Ordinary scheduling has only priority zero. FIFO and RR expose
# their priority bounds without granting real-time permissions.
for policy in (os.SCHED_OTHER, os.SCHED_BATCH, os.SCHED_IDLE, 6, 7):
    assert os.sched_get_priority_min(policy) == os.sched_get_priority_max(policy) == 0
for policy in (os.SCHED_FIFO, os.SCHED_RR):
    assert os.sched_get_priority_min(policy) == 1
    assert os.sched_get_priority_max(policy) == 99
for nr in (146, 147):
    for policy in (-1, 4, 8, 0x40000000):
        error(errno.EINVAL, nr, policy)
for pid in (0, 1):
    assert os.sched_getparam(pid).sched_priority == 0
    quantum = iov(0xffffffffffffffff, 0xffffffffffffffff, 123)
    assert lib.syscall(148, pid, quantum) == 0
    assert quantum[0] < 2**63 and quantum[1] < 10**9 and quantum[2] == 123
    assert os.sched_getscheduler(pid) == os.sched_getscheduler(0)
    assert os.getpriority(os.PRIO_PROCESS, pid) == os.getpriority(os.PRIO_PROCESS, 0)
    for size in (48, 49, 55, 56, 64, 4096):
        attr = (c.c_ubyte * 72)(*([255] * 72))
        assert lib.syscall(315, pid, attr, size, 0) == 0
        count = int.from_bytes(bytes(attr[:4]), 'little')
        assert count == min(size, 56)
        assert bytes(attr[count:]) == b'\xff' * (72 - count)
        assert int.from_bytes(bytes(attr[4:8]), 'little') == os.sched_getscheduler(pid)
    error(errno.EFAULT, 315, pid, 1, 56, 0)
    error(errno.EINVAL, 315, pid, attr, 47, 0)
    error(errno.EINVAL, 315, pid, attr, 4097, 0)
    error(errno.EINVAL, 315, pid, attr, 56, 1)
error(errno.EINVAL, 143, 1, 0)
error(errno.EINVAL, 143, -1, 1)
error(errno.EFAULT, 143, 0, 1)
error(errno.ESRCH, 143, 0x7fffffff, 1)
error(errno.EINVAL, 148, -1, 0)
error(errno.EFAULT, 148, 0, 0)
error(errno.ESRCH, 148, 0x7fffffff, 1)
error(errno.EINVAL, 252, 0, 0)
error(errno.EINVAL, 252, 4, 0)
error(errno.ESRCH, 252, 1, 0x7fffffff)
io = lib.syscall(252, 1, 0)
assert io >= 0 and io == lib.syscall(252, 1, 1)
assert lib.syscall(252, 2, 0) >= 0 and lib.syscall(252, 3, 0) >= 0

# An explicit process ID selects the leader's CPU mask, even from
# another thread with different affinity.
cpus = os.sched_getaffinity(0)
assert cpus == os.sched_getaffinity(1)
error(errno.EINVAL, 204, 0, 0, 1)
error(errno.EINVAL, 204, 1, 13, 1)
error(errno.EFAULT, 204, 1, 4096, 1)
error(errno.EPERM, 203, 0x7fffffff, 8, 1)
observed = []
def pinned():
    tid = threading.get_native_id()
    os.sched_setaffinity(tid, {min(cpus)})
    assert all(os.sched_getparam(pid).sched_priority == 0 for pid in (0, tid, 1))
    assert lib.syscall(251, 1, 0, 0x4007) == 0
    assert lib.syscall(252, 1, 0) == lib.syscall(252, 1, tid) == 0x4007
    assert lib.syscall(252, 1, 1) == io
    observed.extend((os.sched_getaffinity(0), os.sched_getaffinity(tid), os.sched_getaffinity(1)))
thread = threading.Thread(target=pinned)
thread.start()
thread.join()
assert observed == [{min(cpus)}, {min(cpus)}, cpus], observed
assert os.sched_getaffinity(0) == cpus

# FS and GS getters read the stopped thread's segment bases. In
# particular the worker's TLS base must differ from its parent's.
def segments():
    base = c.c_ulong()
    result = []
    for op in (0x1003, 0x1004):
        error(errno.EFAULT, 158, op, 1)
        assert lib.syscall(158, op, c.byref(base)) == 0
        result.append(base.value)
    return tuple(result)

leader_segments = segments()
assert leader_segments[0] and segments() == leader_segments
worker_segments = []
thread = threading.Thread(target=lambda: worker_segments.append(segments()))
thread.start()
thread.join()
assert worker_segments[0][0] and worker_segments[0][0] != leader_segments[0]
assert segments() == leader_segments
error(errno.EPERM, 158, 0x1012, 1)

# A robust list and clear_child_tid belong to one live thread.
def registrations():
    tid = threading.get_native_id()
    head, size, clear = c.c_ulong(), c.c_ulong(), c.c_ulong()
    assert lib.syscall(274, 0, c.byref(head), c.byref(size)) == 0
    assert head.value and size.value == 24
    assert lib.prctl(40, c.byref(clear), 0, 0, 0) == 0
    assert clear.value and c.c_int.from_address(clear.value).value == tid
    return head.value, clear.value

head, clear = registrations()
alternate = c.c_int(1)
assert lib.syscall(218, c.byref(alternate)) == 1
assert registrations() == (head, c.addressof(alternate))
assert lib.syscall(218, c.c_ulong(clear)) == 1
assert registrations() == (head, clear)
one = c.c_ulong()
error(errno.EFAULT, 157, 40, 1, 0, 0, 0)
if sys.argv[1:] == ["notify"]:
    error(errno.EPERM, 274, 1, c.byref(one), c.byref(one))
else:
    assert lib.syscall(274, c.c_ulong(2**32 + 1), c.byref(one), c.byref(one)) == 0 and one.value == head
error(errno.EPERM, 274, -1, c.byref(one), c.byref(one))
error(errno.EFAULT, 274, 0, 1, c.byref(one))
assert one.value == 24
error(errno.EFAULT, 274, 0, c.byref(one), 1)
assert one.value == 24
assert lib.syscall(274, 0, c.byref(one), c.byref(one)) == 0 and one.value == head
for length in (0, 7, c.c_ulong(2**32 + 8)):
    error(errno.EINVAL, 13, 1, 0, 0, length)
    error(errno.EINVAL, 130, 0, length)
for length in (0, 23, c.c_ulong(2**32 + 24)):
    error(errno.EINVAL, 273, c.c_ulong(head), length)
assert registrations() == (head, clear)

# Only null, no-output queries can finish without reading mutable
# handlers. SIGKILL and SIGSTOP always return a default disposition.
for signo in (0, 65, -1):
    error(errno.EINVAL, 13, signo, 0, 0, 8)
for signo in (1, s.SIGKILL, s.SIGSTOP, 64):
    assert lib.syscall(13, signo, 0, 0, 8) == 0
for signo in (s.SIGKILL, s.SIGSTOP):
    old = iov(1, 2, 3, 4)
    assert lib.syscall(13, signo, 0, old, 8) == 0
    assert list(old) == [0] * 4
    error(errno.EINVAL, 13, signo, old, 0, 8)
    error(errno.EFAULT, 13, signo, 0, 1, 8)

# A worker and its leader share dispositions. A fork copies that
# table. An exec preserves SIG_IGN but clears flags and mask.
def action(new=0):
    old = iov(9, 9, 9, 9)
    assert lib.syscall(13, s.SIGWINCH, new, old, 8) == 0
    return tuple(old)

initial = action()
assert action() == initial
changed = (1, 0x10000000, 0, 1 << (s.SIGUSR1 - 1))
seen = []
t = threading.Thread(target=lambda: seen.append(action(iov(*changed))))
t.start()
t.join()
assert seen == [initial] and action() == changed
child = os.fork()
if not child:
    assert action(iov(*initial)) == changed
    assert action() == initial
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
assert action() == changed
child = os.fork()
if not child:
    os.execl(sys.executable, sys.executable, "-ISB", "-c", '''
import ctypes as c, signal as s
old = (c.c_ulong * 4)(9, 9, 9, 9)
assert c.CDLL(None).syscall(13, s.SIGWINCH, 0, old, 8) == 0
assert list(old) == [1, 0, 0, 0], list(old)
''')
assert os.waitpid(child, 0) == (child, 0)
assert action(iov(*initial)) == changed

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
poll_time = (c.c_long * 2)(0, 0)
error(errno.EINVAL, 128, c.byref(bits), 0, poll_time, 16)
error(errno.EFAULT, 128, 1, 0, poll_time, 8)
error(errno.EINVAL, 128, c.byref(bits), 0, (c.c_long * 2)(0, 10**9), 8)
error(errno.EAGAIN, 128, c.byref(bits), 0, poll_time, 8)
# The output consists only of the requested low bytes. A pending
# bit beyond the prefix must leave the rest of the destination intact.
def pending_bytes(expected):
    for size in range(1, 9):
        raw = (c.c_ubyte * 9)(*([0xA5] * 9))
        assert lib.syscall(127, raw, size) == 0
        assert bytes(raw) == expected.to_bytes(8, "little")[:size] + b"\xa5" * (9 - size)

pending_bytes(0)
os.kill(1, s.SIGUSR2)
pending_bytes(bit)
for empty in (0, unmaskable):
    error(errno.EAGAIN, 128, c.byref(c.c_ulong(empty)), 1, poll_time, 8)
assert s.sigpending() == {s.SIGUSR2}
assert lib.syscall(128, c.byref(bits), 0, poll_time, 8) == s.SIGUSR2
assert not s.sigpending()
assert lib.syscall(14, 2, c.byref(c.c_ulong(0)), 0, 8) == 0
assert mask() == 0
pending_bytes(0)
error(errno.EFAULT, 127, 1, 8)
highest = c.c_ulong(1 << 63)
assert lib.syscall(14, 2, c.byref(highest), 0, 8) == 0
os.kill(1, 64)
pending_bytes(highest.value)
assert lib.syscall(128, c.byref(highest), 0, poll_time, 8) == 64
assert lib.syscall(14, 2, c.byref(c.c_ulong(bit)), 0, 8) == 0

# A delivered signal interrupts the temporary suspend mask. Returning
# from the handler must restore the blocked mask for this thread.
received_signals = []
previous = s.signal(s.SIGUSR2, lambda signo, frame: received_signals.append(signo))
os.kill(1, s.SIGUSR2)
error(errno.EINTR, 130, c.byref(c.c_ulong(0)), 8)
assert received_signals == [s.SIGUSR2] and mask() == bit
s.signal(s.SIGUSR2, previous)

for nr in (282, 289):
    error(errno.EINVAL, nr, -1, c.byref(bits), 4, 0)
    error(errno.EFAULT, nr, -1, 1, 8, 0)
    bits = c.c_ulong(bit | unmaskable)
    fd = lib.syscall(nr, -1, c.byref(bits), 8, os.O_CLOEXEC | os.O_NONBLOCK)
    assert fd >= 0, (nr, c.get_errno())
    assert os.get_inheritable(fd) == (nr == 282)
    assert os.get_blocking(fd) == (nr == 282)
    alias = os.dup(fd)
    poll = select.epoll()
    poll.register(fd, select.EPOLLIN)
    os.kill(1, s.SIGUSR2)
    assert poll.poll(1) == [(fd, select.EPOLLIN)]
    assert lib.syscall(nr, alias, c.byref(c.c_ulong(0)), 8, 0) == alias
    assert not poll.poll(0)
    assert lib.syscall(nr, alias, c.byref(bits), 8, 0) == alias
    assert poll.poll(1) == [(fd, select.EPOLLIN)]
    event = os.read(alias, 128)
    assert int.from_bytes(event[:4], "little") == s.SIGUSR2
    assert int.from_bytes(event[12:16], "little") == 1
    assert not s.sigpending()
    poll.close()
    os.close(alias)
    os.close(fd)
delivered = []
s.signal(s.SIGUSR2, lambda n, frame: delivered.append(n))
os.kill(1, s.SIGUSR2)
assert not delivered
assert lib.syscall(14, 2, c.byref(c.c_ulong(original)), 0, 8) == 0
assert delivered == [s.SIGUSR2]
s.signal(s.SIGUSR2, s.SIG_DFL)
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
    error(errno.EPERM, 109, 0, 0)
    error(errno.EPERM, 112)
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
assert cpu_value(child, 2) >= 0
assert lib.syscall(230, cpu_id(child, 2), 0, iov(0, 0), 0) == 0
error(errno.EINVAL, 230, cpu_id(child, 6), 0, iov(0, 0), 0)
for nr in (228, 229):
    error(errno.EINVAL, nr, cpu_id(child, 6), iov(0, 0))
error(errno.EPERM, 109, child, child)
record = (c.c_int * 32)(signo)
error(errno.EFAULT, 129, child, signo, 1)
error(errno.EPERM, 129, child, signo, record)
error(errno.EPERM, 297, child, child, signo, record)
error(errno.EPERM, 424, fd, signo, record, 0)
error(errno.EINVAL, 424, fd, s.SIGUSR2, record, 0)
assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOHANG) is None
wait_class(child, fd, "process")
sibling_waits = []
def wait_as_sibling():
    assert lib.syscall(61, child, 0, os.WNOHANG, 0) == 0
    error(errno.ECHILD, 61, child, 0, os.WNOHANG | 0x20000000, 0)
    for selector, target in ((os.P_PID, child), (os.P_PIDFD, fd)):
        flags = os.WEXITED | os.WNOHANG
        assert lib.syscall(247, selector, target, 0, flags, 0) == 0
        error(errno.ECHILD, 247, selector, target, 0, flags | 0x20000000, 0)
    sibling_waits.append(True)
worker = threading.Thread(target=wait_as_sibling)
worker.start()
worker.join()
assert sibling_waits == [True]
status = c.c_int(123)
assert lib.syscall(61, child, c.byref(status), os.WNOHANG, 1) == 0 and status.value == 123
for selector, target in ((os.P_PID, child), (os.P_PIDFD, fd)):
    for observe in (0, os.WNOWAIT):
        flags = os.WEXITED | os.WNOHANG | observe
        blank = [0, 0, 0, 42, 0, 0, 0] + [42] * 25
        info = (c.c_uint * 32)(*([42] * 32))
        assert lib.syscall(247, selector, target, info, flags, 1) == 0
        assert list(info) == blank
        error(errno.EFAULT, 247, selector, target, 1, flags, 0)
info = (c.c_uint * 32)(*([42] * 32))
error(errno.EAGAIN, 247, os.P_PIDFD, fd, info, os.WEXITED, 0)
assert list(info) == blank
error(errno.EAGAIN, 247, os.P_PIDFD, fd, 0, os.WEXITED, 0)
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
assert select.select([fd], [], [], 2)[0] == [fd]
# A pidfd can become readable before the ptrace owner releases the
# exit event to the real parent. Wait without consuming that event.
assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_pid == child
info = os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOWAIT)
assert info.si_pid == child and info.si_status == 0 and info.si_code == os.CLD_EXITED
assert os.waitpid(child, 0) == (child, 0)
assert select.select([fd], [], [], 1)[0] == [fd]
error(errno.ESRCH, 424, fd, 0, 0, 0)
error(errno.ESRCH, 434, child, 0)
error(errno.EINVAL, 228, cpu_id(child, 2), iov(0, 0))
os.close(fd)
os.close(r)

# Non-SIGCHLD clone children require __WCLONE or __WALL. On exec
# the same child becomes an ordinary process that waitpid can reap.
r, w = os.pipe()
child = lib.syscall(56, 0, 0, 0, 0, 0)
assert child >= 0
if child == 0:
    os.close(w)
    assert os.read(r, 1) == b"x"
    os.execv("/bin/true", ["/bin/true"])
os.close(r)
fd = os.pidfd_open(child)
wait_class(child, fd, "alternate")
os.write(w, b"x")
os.close(w)
assert select.select([fd], [], [], 2)[0] == [fd]
assert os.waitpid(child, 0) == (child, 0)
os.close(fd)

# Changing the job of a child that has not execed must update terminal
# group numbering and the wait selectors used by a shell.
r, w = os.pipe()
job = os.fork()
if job == 0:
    os.close(w)
    assert os.read(r, 1) == b"r"
    os._exit(0 if os.getpgid(0) == os.getpid() else 1)
os.close(r)
os.setpgid(job, job)
assert os.getpgid(job) == job
assert os.waitpid(-job, os.WNOHANG) == (0, 0)
assert os.waitid(os.P_PGID, job, os.WEXITED | os.WNOHANG) is None
assert os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG) is None
error(errno.ECHILD, 61, 0, 0, os.WNOHANG, 0)
error(errno.ECHILD, 247, os.P_PGID, 0, 0, os.WEXITED | os.WNOHANG, 0)
os.killpg(job, s.SIGSTOP)
stopped = os.waitid(os.P_PGID, job, os.WSTOPPED)
assert stopped.si_pid == job and stopped.si_status == s.SIGSTOP
os.killpg(job, s.SIGCONT)
pid, status = os.waitpid(-job, os.WCONTINUED)
assert pid == job and os.WIFCONTINUED(status)
os.write(w, b"r")
os.close(w)
assert os.wait4(job, 0)[:2] == (job, 0)

# The group still exists after its leader is reaped. A process-group
# selector must continue to reach the adopted member in that session.
r, w = os.pipe()
job = os.fork()
if job == 0:
    os.close(r)
    os.setsid()
    member = os.fork()
    if member:
        os.write(w, member.to_bytes(4, "little"))
        os._exit(0)
    event = s.sigtimedwait({signo}, 3)
    os._exit(0 if event and event.si_pid == 1 and os.getppid() == 1 else 1)
os.close(w)
member = int.from_bytes(os.read(r, 4), "little")
os.close(r)
assert os.waitpid(job, 0) == (job, 0)
assert member > 1 and os.getpgid(member) == os.getsid(member) == job
error(errno.ESRCH, 62, job, 0)
os.killpg(job, 0)
os.killpg(job, signo)
assert os.waitpid(-job, 0) == (member, 0)

# Verify the distinction between a target process and a nonleader TID.
ready = threading.Event()
received = threading.Event()
events = []
def waiter():
    tid = threading.get_native_id()
    assert os.getpid() == 1 and os.getppid() == 0 and tid != 1
    assert lib.syscall(186) == tid
    for target in (0, 1, tid):
        assert lib.syscall(148, target, iov(0, 0)) == 0
    assert os.getpgid(tid) == os.getpgid(1) == os.getpgrp()
    assert os.getsid(tid) == os.getsid(1) == os.getsid(0)
    assert cpu_value(tid, 2) > 0
    error(errno.EINVAL, 229, cpu_id(tid, 2), iov(0, 0))
    error(errno.EINVAL, 230, cpu_id(tid, 2), 0, iov(0, 0), 0)
    error(errno.EINVAL, 230, cpu_id(tid, 6), 0, iov(0, 0), 0)
    assert lib.syscall(230, cpu_id(1, 6), 0, iov(0, 0), 0) == 0
    worker_head, worker_clear = registrations()
    assert head != worker_head and clear != worker_clear
    ready.set()
    events.append(s.sigtimedwait({signo}, 2))
    received.set()
    events.append(s.sigtimedwait({signo}, 2))

worker = threading.Thread(target=waiter)
worker.start()
assert ready.wait(2)
tid = worker.native_id
assert cpu_value(tid, 6) > 0
assert lib.syscall(230, cpu_id(tid, 6), 0, iov(0, 0), 0) == 0
error(errno.EINVAL, 228, cpu_id(tid, 2), iov(0, 0))
error(errno.EINVAL, 109, tid, 0)
error(errno.ESRCH, 234, tid, tid, 0)
fd = os.pidfd_open(tid, 128)
wait_class(tid, fd, "worker")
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

# A worker replacing its leader by exec retains the worker's own
# parent-death signal. The subreaper flag still belongs to the group.
# Check the delivered signal after adoption as well as the getters.
after_exec = r'''
import ctypes as c, os, signal as s, sys
lib = c.CDLL(None, use_errno=True)
def control(option):
    value = c.c_int(-1)
    assert lib.prctl(option, c.byref(value), 0, 0, 0) == 0
    return value.value
ready, release, expected = map(int, sys.argv[1:])
assert control(2) == expected and control(37) == 1
assert os.getppid() > 1
os.write(ready, b"r")
assert os.read(release, 1) == b"x" and os.getppid() == 1
event = s.sigtimedwait({s.SIGUSR1, s.SIGUSR2}, 0)
assert (event.si_signo if event else 0) == expected, event
'''
for selected in (0, s.SIGUSR2):
    ready, announce = os.pipe()
    release, resume = os.pipe()
    parent = os.fork()
    if not parent:
        os.close(resume)
        task = os.fork()
        if not task:
            os.close(ready)
            os.set_inheritable(announce, True)
            os.set_inheritable(release, True)
            s.pthread_sigmask(s.SIG_BLOCK, {s.SIGUSR1, s.SIGUSR2})
            assert lib.prctl(1, s.SIGUSR1, 0, 0, 0) == 0
            assert lib.prctl(36, 1, 0, 0, 0) == 0
            def launch():
                assert control(2) == 0
                if selected:
                    assert lib.prctl(1, selected, 0, 0, 0) == 0
                os.execl(sys.executable, sys.executable, "-ISB", "-c", after_exec,
                         str(announce), str(release), str(int(selected)))
            worker = threading.Thread(target=launch)
            worker.start()
            worker.join()
            os._exit(1)
        os.close(announce)
        assert os.read(ready, 1) == b"r"
        error(errno.EACCES, 109, task, task)
        assert os.waitpid(task, os.WNOHANG) == (0, 0)
        assert os.waitid(os.P_PGID, 0, os.WEXITED | os.WNOHANG) is None
        os._exit(0)
    os.close(announce)
    os.close(ready)
    os.close(release)
    assert os.waitpid(parent, 0) == (parent, 0)
    os.write(resume, b"x")
    os.close(resume)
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
            cmd[4:] = ["--signal-unkillable-policy=none", "do", "python3", "-ISB", "-c", PEER_WAIT]
            process = subprocess.run(cmd, timeout=10, stdout=subprocess.PIPE)
            if process.returncode != 143 or process.stdout != b"waited\n":
                raise SystemExit(f"{platform} init signal wait failed with {process.returncode} and {process.stdout!r}")
            for mode in ("direct", "blocked"):
                peer = subprocess.run(cmd[:-1] + [PEER_REALTIME, mode], timeout=10)
                if peer.returncode != 192:
                    raise SystemExit(f"{platform} {mode} real-time signal exited {peer.returncode}")
            for mode in ("queue", "thread", "group", "pidfd"):
                peer = subprocess.run(cmd[:-1] + [PEER_QUEUED, mode], timeout=10, stdout=subprocess.PIPE)
                if peer.returncode != 138 or peer.stdout != b"consumed\n":
                    raise SystemExit(f"{platform} {mode} failed with {peer.returncode} and {peer.stdout!r}")
            print(f"{platform} task and signal checks passed", flush=True)


if __name__ == "__main__":
    main()
