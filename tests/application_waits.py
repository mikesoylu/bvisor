"""Exit observation and consumption in an application PID namespace."""

GUEST = r"""
import ctypes as c, errno, os, select, signal, threading
lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
mask = {signal.SIGCHLD}
signal.pthread_sigmask(signal.SIG_BLOCK, mask)
peek = os.WEXITED | os.WNOWAIT
flags = peek | os.WNOHANG


def error(code, *args):
    assert lib.syscall(*args) == -1 and c.get_errno() == code, (args, c.get_errno())


def inspect(child, fd, code, status, group=0):
    assert select.select([fd], [], [], 3)[0]
    event = os.waitid(os.P_PID, child, peek)
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (child, os.getuid(), code, status), event
    expected = [signal.SIGCHLD, 0, code, 43, child, os.getuid(), status] + [43] * 25
    for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_PGID, group), (os.P_ALL, 0)):
        for options in (peek, flags, flags | 0x20000000, flags | 0x40000000):
            raw = (c.c_uint * 32)(*([43] * 32))
            assert lib.syscall(247, kind, target, raw, options, 0) == 0, (kind, c.get_errno())
            assert raw[:] == expected, (kind, raw[:], expected)
        assert lib.syscall(247, kind, target, 0, flags, 0) == 0
        error(errno.EFAULT, 247, kind, target, 1, flags, 0)
        error(errno.ECHILD, 247, kind, target, 0, flags | 0x80000000, 0)
    # A request for rusage still goes through the caller's wait queue.
    usage = (c.c_long * 18)(*([-1] * 18))
    assert lib.syscall(247, os.P_PID, child, raw, flags, usage) == 0
    assert usage[0] >= 0 and usage[2] >= 0
    assert select.select([fd], [], [], 0)[0]


for result in (0, 255, -signal.SIGTERM):
    child = os.fork()
    if not child:
        assert lib.prctl(15, b"x ) Z 1 ) \n", 0, 0, 0) == 0
        if result < 0:
            signal.signal(-result, signal.SIG_DFL)
            signal.pthread_sigmask(signal.SIG_UNBLOCK, {-result})
            os.kill(os.getpid(), -result)
            os._exit(99)
        os._exit(result)
    fd = os.pidfd_open(child)
    inspect(child, fd, os.CLD_EXITED if result >= 0 else os.CLD_KILLED, abs(result))
    assert signal.SIGCHLD in signal.sigpending()
    queued = signal.sigtimedwait(mask, 2)
    assert queued and queued.si_pid == child and queued.si_uid == os.getuid()
    assert os.waitpid(child, 0) == (child, result << 8 if result >= 0 else -result)
    for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0)):
        error(errno.ECHILD, 247, kind, target, 0, flags, 0)
    os.close(fd)

# A non-SIGCHLD clone remains an alternate wait class until exec.
child = lib.syscall(56, 0, 0, 0, 0, 0)
assert child >= 0
if not child:
    os._exit(23)
fd = os.pidfd_open(child)
for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0)):
    for extra in (0x80000000, 0x40000000):
        raw = (c.c_uint * 32)()
        assert lib.syscall(247, kind, target, raw, peek | extra, 0) == 0
        assert raw[:7] == [signal.SIGCHLD, 0, os.CLD_EXITED, 0, child, os.getuid(), 23]
    error(errno.ECHILD, 247, kind, target, raw, flags, 0)
status = c.c_int()
assert lib.syscall(61, child, c.byref(status), 0x80000000, 0) == child
assert status.value == 23 << 8
os.close(fd)

# A thread in the parent's group can observe by either selector.
# Another thread reaps the same zombie exactly once. The held pidfd
# cannot keep an already consumed status visible to the observer.
for consume_fd in (False, True):
    child = os.fork()
    if not child:
        os._exit(69)
    fd = os.pidfd_open(child)
    assert os.waitid(os.P_PID, child, peek).si_status == 69
    observed = []
    ready, reaped = threading.Event(), threading.Event()

    def sibling():
        for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd)):
            error(errno.ECHILD, 247, kind, target, 0, flags | 0x20000000, 0)
            event = os.waitid(kind, target, flags)
            assert event.si_pid == child and event.si_uid == os.getuid()
            observed.append(event.si_status)
        ready.set()
        assert reaped.wait(3)
        for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd)):
            error(errno.ECHILD, 247, kind, target, 0, flags, 0)
        observed.append("gone")

    def reap():
        assert ready.wait(3)
        if consume_fd:
            event = os.waitid(os.P_PIDFD, fd, os.WEXITED)
            observed.append((event.si_pid, event.si_status << 8))
        else:
            observed.append(os.waitpid(child, 0))
        reaped.set()

    workers = [threading.Thread(target=fn) for fn in (sibling, reap)]
    for worker in workers:
        worker.start()
    for worker in workers:
        worker.join()
    assert observed == [69, 69, (child, 69 << 8), "gone"], observed
    error(errno.ECHILD, 247, os.P_PID, child, 0, flags, 0)
    os.close(fd)

# Each thread owns a child in a different process group. __WNOTHREAD
# must exclude the sibling's zombie, even with both exits available.
def spawn_exit(code, **options):
    return os.posix_spawn("/bin/sh", ["sh", "-c", f"exit {code}"], os.environ, **options)


leader_child = spawn_exit(51)
leader_fd = os.pidfd_open(leader_child)
assert os.waitid(os.P_PID, leader_child, peek).si_status == 51
local_only = flags | 0x20000000
pending = []
both, checked, taken = threading.Event(), threading.Event(), threading.Event()

def expect_local(pid, fd, pgid, result):
    for kind, target in ((os.P_PID, pid), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, pgid)):
        event = os.waitid(kind, target, local_only)
        assert (event.si_pid, event.si_uid, event.si_status) == (pid, os.getuid(), result)
    assert os.waitid(os.P_PGID, pgid, flags).si_pid == pid

def expect_other(pid, fd, pgid):
    for kind, target in ((os.P_PID, pid), (os.P_PIDFD, fd), (os.P_PGID, pgid)):
        error(errno.ECHILD, 247, kind, target, 0, local_only, 0)
        assert os.waitid(kind, target, flags).si_pid == pid

def own_job():
    pid = spawn_exit(74, setpgroup=0)
    fd = os.pidfd_open(pid)
    assert os.waitid(os.P_PID, pid, peek).si_status == 74
    pending.append((pid, fd))
    both.set()
    expect_local(pid, fd, pid, 74)
    expect_other(leader_child, leader_fd, 0)
    checked.set()
    assert taken.wait(4)
    assert os.waitid(os.P_ALL, 0, flags).si_pid == pid
    assert os.waitpid(pid, 0) == (pid, 74 << 8)
    os.close(fd)
    pending.append("reaped")

worker = threading.Thread(target=own_job)
worker.start()
assert both.wait(4)
pid, fd = pending[0]
expect_local(leader_child, leader_fd, 0, 51)
expect_other(pid, fd, pid)
assert checked.wait(4)
assert os.waitpid(leader_child, 0) == (leader_child, 51 << 8)
os.close(leader_fd)
error(errno.ECHILD, 247, os.P_ALL, 0, 0, local_only, 0)
assert os.waitid(os.P_ALL, 0, flags).si_pid == pid
taken.set()
worker.join()
assert pending[-1] == "reaped"

# A concurrent observer can see the original exit or ECHILD. After
# the consuming wait returns, the same pidfd must always give ECHILD.
for turn in range(8):
    child = os.fork()
    if child == 0:
        os._exit(42 + turn)
    fd = os.pidfd_open(child)
    assert os.waitid(os.P_PID, child, peek).si_status == 42 + turn
    start = threading.Barrier(2, timeout=3)
    seen = []

    def observe():
        kind, target = (os.P_PIDFD, fd) if turn & 1 else (os.P_PID, child)
        start.wait()
        try:
            result = os.waitid(kind, target, flags)
        except ChildProcessError:
            seen.append("consumed")
        else:
            seen.append((result.si_pid, result.si_uid, result.si_status))

    worker = threading.Thread(target=observe)
    worker.start()
    start.wait()
    assert os.waitpid(child, 0) == (child, (42 + turn) << 8)
    worker.join()
    assert seen in (["consumed"], [(child, os.getuid(), 42 + turn)]), seen
    error(errno.ECHILD, 247, os.P_PIDFD, fd, 0, flags, 0)
    os.close(fd)

# The creator can also race a sibling reaping its local child. A
# retained exit may be observed before the reap, never afterwards.
for turn in range(8):
    pid = spawn_exit(60 + turn)
    fd = os.pidfd_open(pid)
    assert os.waitid(os.P_PID, pid, peek).si_status == 60 + turn
    kind, target = ((os.P_ALL, 0), (os.P_PGID, 0), (os.P_PID, pid), (os.P_PIDFD, fd))[turn % 4]
    barrier = threading.Barrier(2, timeout=4)
    results = []

    def consume():
        barrier.wait()
        results.append(os.waitpid(pid, 0))

    worker = threading.Thread(target=consume)
    worker.start()
    barrier.wait()
    try:
        event = os.waitid(kind, target, peek | 0x20000000)
    except ChildProcessError:
        pass
    else:
        assert (event.si_pid, event.si_uid, event.si_status) == (pid, os.getuid(), 60 + turn)
    worker.join()
    assert results == [(pid, (60 + turn) << 8)]
    error(errno.ECHILD, 247, kind, target, 0, local_only, 0)
    os.close(fd)

# A new subreaper inherits a grandchild in a different process group.
# The last PID of a dead group leader is still a valid job selector.
sub = os.fork()
if not sub:
    assert lib.prctl(36, 1, 0, 0, 0) == 0
    out, announce = os.pipe()
    gate, go = os.pipe()
    leader = os.fork()
    if not leader:
        os.setsid()
        adopted = os.fork()
        if adopted:
            os.write(announce, adopted.to_bytes(4, "little"))
            os._exit(0)
        os.close(go)
        assert os.read(gate, 1) == b"x"
        os._exit(42)
    os.close(announce)
    jid = int.from_bytes(os.read(out, 4), "little")
    assert os.waitpid(leader, 0) == (leader, 0)
    assert os.getpgid(jid) == leader
    fd = os.pidfd_open(jid)
    os.write(go, b"x")
    inspect(jid, fd, os.CLD_EXITED, 42, leader)
    error(errno.ECHILD, 247, os.P_PGID, 0, 0, flags, 0)
    assert os.waitpid(-leader, 0) == (jid, 42 << 8)
    os._exit(0)
assert os.waitpid(sub, 0) == (sub, 0)

# A parent that ignores SIGCHLD still gets no waitable status.
signal.signal(signal.SIGCHLD, signal.SIG_IGN)
child = os.fork()
if not child:
    os._exit(3)
error(errno.ECHILD, 247, os.P_PID, child, 0, peek, 0)
"""


COUNTER = r"""
import ctypes as c, os, sys, threading
lib = c.CDLL(None)
rounds = int(sys.argv[1])
child = os.fork()
if child == 0:
    os._exit(83)
fd = os.pidfd_open(child)
event = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
assert event.si_code == os.CLD_EXITED and event.si_status == 83
selectors = ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, 0))
out = (c.c_uint * 32)()
for i in range(rounds):
    for kind, target in selectors:
        assert lib.syscall(247, kind, target, out, os.WEXITED | os.WNOWAIT, 0) == 0
        assert out[4] == child and out[6] == 83
observed = []
ready, inspected = threading.Event(), threading.Event()
def sibling():
    status = (c.c_uint * 32)()
    ready.set()
    for _ in range(rounds):
        for kind, target in selectors[:2]:
            assert lib.syscall(247, kind, target, status, os.WEXITED | os.WNOWAIT, 0) == 0
            assert status[4] == child and status[6] == 83
    assert inspected.wait(6)
    observed.append(True)
worker = threading.Thread(target=sibling)
worker.start()
assert ready.wait(3)
for i in range(rounds):
    for extra, cases in ((0, selectors[2:]), (0x20000000, selectors)):
        for kind, target in cases:
            assert lib.syscall(247, kind, target, out, os.WEXITED | os.WNOWAIT | extra, 0) == 0
            assert out[4] == child and out[6] == 83
inspected.set()
worker.join()
assert observed == [True]
assert os.waitpid(child, 0) == (child, 83 << 8)
os.close(fd)
read, write = os.pipe()
children = []
for i in range(3):
    child = os.fork()
    if not child:
        os.close(write)
        os.read(read, 1)
        os._exit(0)
    children.append(child)
for i in range(rounds):
    assert os.waitpid(-1, os.WNOHANG) == (0, 0)
    assert os.waitid(os.P_PGID, 0, os.WEXITED | os.WNOHANG) is None
# A supervisor may have several independent jobs and an adopted
# child whose original process and session leader already exited.
os.setpgid(children[1], 0)
assert lib.prctl(36, 1, 0, 0, 0) == 0
ready, announce = os.pipe()
leader = os.fork()
if not leader:
    os.close(write)
    os.setsid()
    member = os.fork()
    if member:
        os.write(announce, member.to_bytes(4, "little"))
        os._exit(0)
    os.read(read, 1)
    os._exit(0)
member = int.from_bytes(os.read(ready, 4), "little")
assert os.waitpid(leader, 0) == (leader, 0)
fd = os.pidfd_open(member)
late = os.fork()
if not late:
    os.setpgid(0, 0)
    os._exit(7)
assert os.waitid(os.P_PID, late, os.WEXITED | os.WNOWAIT).si_status == 7
for i in range(rounds):
    assert os.waitpid(-children[1], os.WNOHANG) == (0, 0)
    assert os.waitid(os.P_PGID, 0, os.WEXITED | os.WNOHANG) is None
    assert os.waitpid(-leader, os.WNOHANG) == (0, 0)
    assert os.waitid(os.P_PGID, leader, os.WEXITED | os.WNOHANG) is None
    assert os.waitpid(member, os.WNOHANG) == (0, 0)
    assert os.waitid(os.P_PIDFD, fd, os.WEXITED | os.WNOHANG) is None
    assert os.waitid(os.P_PGID, late, os.WEXITED | os.WNOWAIT).si_pid == late
    assert os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOWAIT).si_pid == late
assert os.waitpid(late, 0) == (late, 7 << 8)
os.close(write)
for child in children + [member]:
    assert os.waitpid(child, 0) == (child, 0)
"""


NESTED = r"""
import os, sys
assert os.getpid() == 1
status = int(sys.argv[1])
child = os.fork()
if not child:
    os._exit(status)
assert child == 2, child
fd = os.pidfd_open(child)
for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0)):
    event = os.waitid(kind, target, os.WEXITED | os.WNOWAIT)
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (2, os.getuid(), os.CLD_EXITED, status), event
assert os.waitpid(child, 0) == (2, status << 8)
"""
