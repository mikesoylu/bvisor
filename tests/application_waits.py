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

# Even when another thread does the wait, the original parent is the
# only process that can consume the status.
child = os.fork()
if not child:
    os._exit(69)
assert os.waitid(os.P_PID, child, peek).si_status == 69
observed = []
def sibling():
    error(errno.ECHILD, 247, os.P_PID, child, 0, flags | 0x20000000, 0)
    observed.append(os.waitid(os.P_PID, child, flags).si_status)
    observed.append(os.waitpid(child, 0))
worker = threading.Thread(target=sibling)
worker.start()
worker.join()
assert observed == [69, (child, 69 << 8)]
error(errno.ECHILD, 247, os.P_PID, child, 0, flags, 0)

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
import ctypes as c, os, sys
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
