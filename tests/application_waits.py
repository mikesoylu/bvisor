"""Stop and exit observation in an application PID namespace."""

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

# A parent polls by positive PID before and after child exec. Linux
# must still deliver the stop and continue, honor alternate wait flags
# and let a sibling collect the terminal event exactly once.
read_cmd, send_cmd = os.pipe()
read_ack, send_ack = os.pipe()
child = os.fork()
if child == 0:
    os.close(send_cmd)
    os.close(read_ack)
    assert os.read(read_cmd, 1) == b"x"
    os.dup2(read_cmd, 0)
    os.dup2(send_ack, 1)
    os.execl("/bin/sh", "sh", "-c", "echo ready; read line; exit 47")
os.close(read_cmd)
os.close(send_ack)
pin = os.pidfd_open(child)

def poll_child():
    for _ in range(32):
        assert os.waitpid(child, os.WNOHANG) == (0, 0)
        assert os.waitid(os.P_PID, child, flags) is None
    error(errno.ECHILD, 61, child, 0, os.WNOHANG | 0x80000000, 0)
    error(errno.EFAULT, 247, os.P_PID, child, 1, flags, 0)
    assert os.waitid(os.P_PIDFD, pin, flags) is None

poll_child()
os.kill(child, signal.SIGSTOP)
stopped = os.waitid(os.P_PID, child, os.WSTOPPED)
assert stopped.si_pid == child and stopped.si_status == signal.SIGSTOP
poll_child()
os.kill(child, signal.SIGCONT)
assert os.waitid(os.P_PID, child, os.WCONTINUED).si_pid == child
os.write(send_cmd, b"x")
assert os.read(read_ack, 6) == b"ready\n"
poll_child()
os.close(pin)
reaped = []

def sibling_reap():
    error(errno.ECHILD, 61, child, 0, os.WNOHANG | 0x20000000, 0)
    reaped.append(os.waitpid(child, 0))

worker = threading.Thread(target=sibling_reap)
worker.start()
os.write(send_cmd, b"exit\n")
worker.join()
assert reaped == [(child, 47 << 8)]
error(errno.ECHILD, 61, child, 0, os.WNOHANG, 0)
error(errno.ECHILD, 247, os.P_PID, child, 0, flags, 0)
os.close(send_cmd)
os.close(read_ack)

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


ADOPTED_STATUS = r"""
import ctypes as c, os, signal, sys, threading, time

mode = sys.argv[1]
repeats = int(sys.argv[2])
lib = c.CDLL(None, use_errno=True)
assert lib.prctl(36, 1, 0, 0, 0) == 0
ready, ack = os.pipe()
read, write = os.pipe()
go = threading.Event()
done = threading.Event()
retire = threading.Event()
errors = []
local = 0x20000000

def verify(target, options, code, status):
    event = os.waitid(*target, options)
    assert event and (event.si_pid, event.si_uid, event.si_status,
                      event.si_code, event.si_signo) == (
        child, uid, status, code, signal.SIGCHLD), (target, options, event)

def sibling():
    try:
        for _ in range(2):
            assert go.wait(6)
            go.clear()
            for target in selectors[:2]:
                try:
                    os.waitid(*target, options | local | os.WNOHANG)
                except ChildProcessError:
                    pass
                else:
                    raise AssertionError(('foreign child in local list', target))
                for i in range(repeats):
                    verify(target, options | os.WNOHANG, code, status)
            done.set()
        assert retire.wait(6)
    except BaseException as e:
        errors.append(e)
        done.set()

def spawn():
    script = '''
import os, signal, sys
read = int(sys.argv[1])
ack = int(sys.argv[2])
os.write(ack, os.getpid().to_bytes(4, 'little'))
if sys.argv[3] != 'stopped':
    assert os.read(read, 1) == b's'
os.kill(os.getpid(), signal.SIGSTOP)
assert os.read(read, 1) == b'e'
os._exit(47)
'''
    return os.posix_spawn(sys.executable, [sys.executable, "-ISB", "-c", script,
                          str(read), str(ack), mode], os.environ, setpgroup=0,
                          file_actions=[(os.POSIX_SPAWN_DUP2, read, read),
                                        (os.POSIX_SPAWN_DUP2, ack, ack)])

# The main thread is the only possible adopter.
if mode == 'worker':
    creator = threading.Thread(target=spawn)
    creator.start()
    creator.join()
    for _ in range(200):
        if lib.syscall(234, os.getpid(), creator.native_id, 0) == -1:
            break
        time.sleep(.001)
else:
    parent = os.fork()
    if not parent:
        own = spawn()
        if mode == 'stopped':
            assert os.waitid(os.P_PID, own, os.WSTOPPED | os.WNOWAIT).si_status == signal.SIGSTOP
        os._exit(0)
    assert os.waitpid(parent, 0) == (parent, 0)

child = int.from_bytes(os.read(ready, 4), 'little')
uid = os.getuid()
reader = threading.Thread(target=sibling, daemon=True)
reader.start()
fd = os.pidfd_open(child)
selectors = [(os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, child)]
if mode != 'stopped':
    os.write(write, b's')
for event, code, status in [(os.WSTOPPED, os.CLD_STOPPED, signal.SIGSTOP),
                            (os.WEXITED, os.CLD_EXITED, 47)]:
    options = event | os.WNOWAIT
    verify(selectors[0], options, code, status)
    # Linux can report the event before the tracer gets its separate
    # group-stop or terminal report. Count only steady-state peeks.
    time.sleep(.025)
    go.set()
    for i in range(repeats):
        for target in selectors:
            for flags in [options, options | local | os.WNOHANG]:
                verify(target, flags, code, status)
    assert done.wait(6)
    done.clear()
    assert not errors, errors
    if event == os.WSTOPPED:
        verify(selectors[0], os.WSTOPPED, code, status)
        for target in selectors:
            assert os.waitid(*target, options | os.WNOHANG) is None
        os.kill(child, signal.SIGCONT)
        verify(selectors[0], os.WCONTINUED, os.CLD_CONTINUED, signal.SIGCONT)
        os.write(write, b'e')
    else:
        assert os.waitpid(child, 0) == (child, 47 << 8)
retire.set()
reader.join()
assert not errors, errors
os.close(fd)
"""


STOPPED = r"""
import ctypes as c, errno, os, signal, threading
lib = c.CDLL(None, use_errno=True)
peek = os.WSTOPPED | os.WNOWAIT
flags = peek | os.WNOHANG
stops = (signal.SIGSTOP, signal.SIGTSTP, signal.SIGTTIN, signal.SIGTTOU)
source, command = os.pipe()
ready, response = os.pipe()
child = os.fork()
if not child:
    os.close(command)
    os.close(ready)
    os.setpgid(0, 0)
    assert lib.prctl(15, b"x ) t 1 ) \n", 0, 0, 0) == 0
    for signum in stops[1:]:
        signal.signal(signum, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_UNBLOCK, stops[1:])
    os.write(response, b"r")
    while os.read(source, 1):
        os.write(response, b"r")
    os._exit(35)
os.close(source)
os.close(response)
assert os.read(ready, 1) == b"r"
fd = os.pidfd_open(child)
selectors = ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, child))


def stopped(event, sig):
    assert event is not None
    assert (event.si_signo, event.si_pid, event.si_uid, event.si_code, event.si_status) == (
        signal.SIGCHLD, child, os.getuid(), os.CLD_STOPPED, sig), event


def continued():
    os.kill(child, signal.SIGCONT)
    event = os.waitid(os.P_PID, child, os.WCONTINUED)
    assert (event.si_code, event.si_status) == (os.CLD_CONTINUED, signal.SIGCONT), event
    os.write(command, b"r")
    assert os.read(ready, 1) == b"r"


for turn, sig in enumerate(stops * 2):
    os.kill(child, sig)
    stopped(os.waitid(os.P_PID, child, peek), sig)
    for kind, target in selectors:
        # Raw siginfo preserves padding. EFAULT and WNOWAIT leave the
        # event available, including to the other thread below.
        expected = [signal.SIGCHLD, 0, os.CLD_STOPPED, 43, child, os.getuid(), sig] + [43] * 25
        info = (c.c_uint * 32)(*([43] * 32))
        assert lib.syscall(247, kind, target, 1, flags, 0) == -1 and c.get_errno() == errno.EFAULT
        assert lib.syscall(247, kind, target, info, flags, 0) == 0
        assert info[:] == expected, (info[:], expected)
        usage = (c.c_long * 18)(*([-1] * 18))
        assert lib.syscall(247, kind, target, info, flags, usage) == 0
        assert info[:] == expected and usage[0] >= 0 and usage[2] >= 0

    # A racing observer may see either result. Once a sibling consumes
    # the stop or continues the child, the old event must be gone.
    begin = threading.Barrier(2, timeout=4)
    result = []

    def release():
        stopped(os.waitid(os.P_PIDFD, fd, flags), sig)
        begin.wait()
        if turn % 2:
            continued()
        else:
            stopped(os.waitid(os.P_PIDFD, fd, os.WSTOPPED), sig)
        result.append(True)

    worker = threading.Thread(target=release)
    worker.start()
    begin.wait()
    for kind, target in selectors:
        race = os.waitid(kind, target, flags)
        if race is not None:
            stopped(race, sig)
    worker.join()
    assert result == [True]
    for kind, target in selectors:
        assert os.waitid(kind, target, flags) is None
    if not turn % 2:
        # Consuming the event did not continue the process.
        assert open(f"/proc/{child}/stat").read().rsplit(") ", 1)[1][0] in "tT"
        continued()
os.close(command)
assert os.waitpid(child, 0) == (child, 35 << 8)
os.close(ready)
os.close(fd)
"""


REAPS = r"""
import ctypes as c, errno, os, signal, sys, threading, time
lib = c.CDLL(None, use_errno=True)
rounds = int(sys.argv[1])
signal.signal(signal.SIGALRM, lambda sig, frame: None)
read, write = os.pipe()
child = os.fork()
if child == 0:
    os.close(write)
    os.read(read, 1)
    os._exit(37)
os.close(read)
usage = (c.c_ulong * 18)()
for nr in (61, 247):
    info = (c.c_uint * 32)()
    signal.setitimer(signal.ITIMER_REAL, 0.05)
    if nr == 61:
        ret = lib.syscall(nr, child, info, 0, 0)
    else:
        ret = lib.syscall(nr, os.P_PID, child, info, os.WEXITED, 0)
    assert ret == -1 and c.get_errno() == errno.EINTR
    for _ in range(rounds):
        assert lib.syscall(98, -1, usage) == 0 and not any(usage)
os.close(write)
assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_status == 37
assert os.waitid(os.P_PID, child, os.WEXITED).si_status == 37
for _ in range(rounds):
    assert lib.syscall(98, -1, usage) == 0
assert lib.syscall(98, -1, usage) == 0 and any(usage)

# An old WNOWAIT result remains available after reaping many newer
# children. Linux still changes the real wait and accounting state.
anchor = os.fork()
if not anchor:
    os._exit(63)
peek = os.WEXITED | os.WNOWAIT
assert os.waitid(os.P_PID, anchor, peek).si_status == 63
for n in range(260):
    pid = os.fork()
    if not pid:
        os._exit(n % 64)
    if n % 2:
        assert os.waitpid(pid, 0) == (pid, (n % 64) << 8)
    else:
        assert os.waitid(os.P_PID, pid, os.WEXITED).si_status == n % 64
for _ in range(rounds):
    assert os.waitid(os.P_PID, anchor, peek).si_status == 63
assert os.waitpid(anchor, 0) == (anchor, 63 << 8)

# A syscall return is the receipt. Do not infer collection from a
# caller buffer, including successful data copied before a later fault.
bad = os.fork()
if not bad:
    os._exit(5)
assert lib.syscall(61, bad, 1, 0, 0) == -1 and c.get_errno() == errno.EFAULT
try:
    os.waitpid(bad, os.WNOHANG)
except ChildProcessError:
    pass
else:
    raise AssertionError('status fault should follow collection')

# Two siblings can observe the same child, but only one collects it.
read, write = os.pipe()
child = os.fork()
if child == 0:
    os.close(write)
    os.read(read, 1)
    os._exit(17)
os.close(read)
barrier = threading.Barrier(3)
done = []
def waiter():
    barrier.wait()
    try:
        done.append(os.waitpid(child, 0))
    except ChildProcessError:
        done.append(None)
workers = [threading.Thread(target=waiter) for _ in range(2)]
for worker in workers:
    worker.start()
barrier.wait()
time.sleep(.01)
os.close(write)
for worker in workers:
    worker.join()
assert len(done) == 2 and (child, 17 << 8) in done and None in done
"""


MIXED = r"""
import os, signal, sys, threading, time
rounds = int(sys.argv[1])
peek = os.WNOWAIT
both = os.WSTOPPED | os.WEXITED | peek
all_events = both | os.WCONTINUED
stop_options = (both, both | os.WNOHANG, all_events, os.WSTOPPED | os.WCONTINUED | peek)
exit_options = (both, both | os.WNOHANG, all_events, os.WEXITED | os.WCONTINUED | peek)
read, command = os.pipe()
child = os.fork()
if child == 0:
    os.setpgid(0, 0)
    os.close(command)
    os.kill(os.getpid(), signal.SIGSTOP)
    os.read(read, 1)
    os._exit(23)
os.close(read)
assert os.waitid(os.P_PID, child, os.WSTOPPED | peek).si_status == signal.SIGSTOP
fd = os.pidfd_open(child)
exact = ((os.P_PID, child), (os.P_PIDFD, fd))
jobs = ((os.P_ALL, 0), (os.P_PGID, child))


def check_event(target, code, status, event):
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (
        target, os.getuid(), code, status), event


def verify(options, code, status):
    done = []
    def sibling():
        for kind, target in exact:
            check_event(child, code, status, os.waitid(kind, target, all_events))
        done.append(True)
    t = threading.Thread(target=sibling)
    t.start()
    t.join()
    assert done == [True]
    time.sleep(.015)
    for turn in range(rounds):
        for kind, target in exact + jobs:
            for flags in options:
                check_event(child, code, status, os.waitid(kind, target, flags))


# The first child has a pending group stop. A later child in its job
# has already exited. A mixed peek must follow the child list.
second = os.fork()
if second == 0:
    os.setpgid(0, child)
    os._exit(17)
check_event(second, os.CLD_EXITED, 17, os.waitid(os.P_PID, second, os.WEXITED | peek))
verify(stop_options, os.CLD_STOPPED, signal.SIGSTOP)
check_event(child, os.CLD_STOPPED, signal.SIGSTOP, os.waitid(os.P_ALL, 0, os.WSTOPPED))
for kind, target in jobs:
    check_event(second, os.CLD_EXITED, 17, os.waitid(kind, target, all_events))
for kind, target in exact:
    assert os.waitid(kind, target, all_events | os.WNOHANG) is None
os.kill(child, signal.SIGCONT)
for kind, target in exact + jobs:
    check_event(child, os.CLD_CONTINUED, signal.SIGCONT, os.waitid(kind, target, all_events))
check_event(child, os.CLD_CONTINUED, signal.SIGCONT, os.waitid(os.P_PID, child, os.WCONTINUED))
assert os.waitpid(second, 0) == (second, 17 << 8)
os.close(command)
check_event(child, os.CLD_EXITED, 23, os.waitid(os.P_PID, child, os.WEXITED | peek))
verify(exit_options, os.CLD_EXITED, 23)
assert os.waitpid(child, 0) == (child, 23 << 8)
os.close(fd)
"""


STOPPED_JOB = r"""
import ctypes as c, errno, os, signal, sys, threading, time
rounds = int(sys.argv[1])
lib = c.CDLL(None, use_errno=True)
peek = os.WSTOPPED | os.WNOWAIT
flags = peek | os.WNOHANG


def start(job):
    ready, announce = os.pipe()
    command, send = os.pipe()
    pid = os.fork()
    if not pid:
        os.close(ready)
        os.close(send)
        os.setpgid(0, job)
        parked = threading.Event()
        for _ in range(2):
            threading.Thread(target=parked.wait, daemon=True).start()
        os.write(announce, b"r")
        os.read(command, 1)
        os._exit(17)
    os.close(announce)
    os.close(command)
    assert os.read(ready, 1) == b"r"
    os.close(ready)
    return pid, send


# Stop two multithreaded processes in reverse birth order. Linux
# scans the caller's child list, not stop arrival order.
first, send1 = start(0)
second, send2 = start(first)
for pid in (second, first):
    os.kill(pid, signal.SIGSTOP)
    assert os.waitid(os.P_PID, pid, peek).si_status == signal.SIGSTOP
fd = os.pidfd_open(first)
jobs = ((os.P_ALL, 0), (os.P_PGID, first))
selectors = jobs + ((os.P_PID, first), (os.P_PIDFD, fd))
observed = []


def sibling():
    for kind, target in selectors:
        info = (c.c_uint * 32)()
        assert lib.syscall(247, kind, target, info, flags | 0x20000000, 0) == -1
        assert c.get_errno() == errno.ECHILD
        assert os.waitid(kind, target, flags).si_pid == first
    observed.append(True)


worker = threading.Thread(target=sibling)
worker.start()
worker.join()
assert observed == [True]
# Allow the tracer to receive each worker's independent group stop.
time.sleep(0.025)
info = (c.c_uint * 32)()
for turn in range(rounds):
    for kind, target in selectors:
        for options in (peek, flags, flags | 0x20000000, flags | 0x40000000):
            assert lib.syscall(247, kind, target, info, options, 0) == 0
            assert info[2] == os.CLD_STOPPED and info[4] == first and info[6] == signal.SIGSTOP, info[:]
for kind, target in jobs:
    assert os.waitid(kind, target, flags).si_pid == first
assert os.waitid(os.P_PGID, first, os.WSTOPPED).si_pid == first
# The first child is still stopped, but only the second event remains.
for kind, target in jobs:
    assert os.waitid(kind, target, flags).si_pid == second
assert os.waitid(os.P_ALL, 0, os.WSTOPPED).si_pid == second
for kind, target in selectors:
    assert os.waitid(kind, target, flags) is None
os.killpg(first, signal.SIGCONT)
for pid in (first, second):
    assert os.waitid(os.P_PID, pid, os.WCONTINUED).si_status == signal.SIGCONT
os.close(fd)
for pid, send in ((first, send1), (second, send2)):
    os.write(send, b"x")
    assert os.waitpid(pid, 0) == (pid, 17 << 8)
    os.close(send)
"""


COUNTER = r"""
import ctypes as c, os, signal, sys, threading, time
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
started, running = os.pipe()
children = []
for i in range(3):
    child = os.fork()
    if not child:
        os.close(write)
        if i == 0:
            os.write(running, b"r")
        os.read(read, 1)
        os._exit(0)
    children.append(child)
# A newborn can enter its first trace stop with a job-control signal.
# Only measure group stops made after the child really started.
assert os.read(started, 1) == b"r"
os.close(started)
os.close(running)
for i in range(rounds):
    assert os.waitpid(-1, os.WNOHANG) == (0, 0)
    assert os.waitid(os.P_PGID, 0, os.WEXITED | os.WNOHANG) is None
    for child in children:
        assert os.waitpid(child, os.WNOHANG) == (0, 0)
        assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOHANG | os.WNOWAIT) is None
# Four non-consuming observations per round on a stopped child.
stopped = children[0]
pin = os.pidfd_open(stopped)
os.kill(stopped, signal.SIGSTOP)
peek = os.WSTOPPED | os.WNOWAIT
assert os.waitid(os.P_PID, stopped, peek).si_status == signal.SIGSTOP
# The parent can observe the initial stop before the tracer receives
# its independent group-stop event. Let the supervisor drain that
# event before measuring repeated non-consuming reads.
time.sleep(0.025)
for i in range(rounds):
    for kind, target in ((os.P_PID, stopped), (os.P_PIDFD, pin)):
        for options in (peek, peek | os.WNOHANG):
            event = os.waitid(kind, target, options)
            assert event.si_pid == stopped and event.si_code == os.CLD_STOPPED
assert os.waitid(os.P_PIDFD, pin, os.WSTOPPED).si_status == signal.SIGSTOP
assert os.waitid(os.P_PID, stopped, peek | os.WNOHANG) is None
os.kill(stopped, signal.SIGCONT)
assert os.waitid(os.P_PID, stopped, os.WCONTINUED).si_code == os.CLD_CONTINUED
os.close(pin)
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
import os, signal, sys
assert os.getpid() == 1
status = int(sys.argv[1])
child = os.fork()
if not child:
    os.kill(os.getpid(), signal.SIGSTOP)
    os._exit(status)
assert child == 2, child
fd = os.pidfd_open(child)
for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0)):
    event = os.waitid(kind, target, os.WSTOPPED | os.WNOWAIT)
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (
        2, os.getuid(), os.CLD_STOPPED, signal.SIGSTOP), event
assert os.waitid(os.P_PID, child, os.WSTOPPED).si_pid == child
os.kill(child, signal.SIGCONT)
for kind, target in ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0)):
    event = os.waitid(kind, target, os.WEXITED | os.WNOWAIT)
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (2, os.getuid(), os.CLD_EXITED, status), event
assert os.waitpid(child, 0) == (2, status << 8)
"""


PIDFD_REAPS = r"""
import ctypes as c, errno, os, sys, threading, time
lib = c.CDLL(None, use_errno=True)

def collect(flags, status, peek=True, nohang=False):
    read, write = os.pipe()
    if peek:
        script = "import os,sys;assert os.read(int(sys.argv[1]),1)==b'r';os._exit(int(sys.argv[2]))"
        child = os.posix_spawn(sys.executable,
            [sys.executable, "-ISB", "-c", script, str(read), str(status)], os.environ,
            file_actions=[(os.POSIX_SPAWN_DUP2, read, read)])
    else:
        child = os.fork()
        if not child:
            assert os.read(read, 1) == b'r'
            time.sleep(.015)
            os._exit(status)
    os.close(read)
    fd = os.pidfd_open(child, flags)
    handle = os.dup(fd)
    os.close(fd)
    assert os.waitid(os.P_PIDFD, handle, os.WEXITED | os.WNOHANG) is None
    if flags & os.O_NONBLOCK:
        try:
            os.waitid(os.P_PIDFD, handle, os.WEXITED)
        except BlockingIOError as error:
            assert error.errno == errno.EAGAIN
        else:
            raise AssertionError("nonblocking wait on live child")
    os.write(write, b'r')
    os.close(write)
    if peek:
        assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_status == status
        event = os.waitid(os.P_PIDFD, handle, os.WEXITED | os.WNOWAIT)
        assert (event.si_pid, event.si_status) == (child, status)
    opts = os.WEXITED | (os.WNOHANG if nohang else 0)
    event = os.waitid(os.P_PIDFD, handle, opts)
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (
        child, os.getuid(), os.CLD_EXITED, status)
    try:
        os.waitid(os.P_PIDFD, handle, os.WEXITED)
    except ChildProcessError:
        pass
    else:
        raise AssertionError("collected a child twice")
    os.close(handle)

for number, flags in enumerate((0, os.O_NONBLOCK, 128, 128 | os.O_NONBLOCK)):
    collect(flags, 20 + number, peek=number != 0)
# The retained exit disambiguates this poll from an empty one.
collect(0, 31, nohang=True)
# An unrelated worker prevents claiming a private descriptor table.
ready = threading.Event()
release = threading.Event()
def sibling():
    ready.set()
    release.wait(4)

worker = threading.Thread(target=sibling)
worker.start()
assert ready.wait(3)
try:
    collect(0, 32)
finally:
    release.set()
    worker.join()
collect(0, 33)
if len(sys.argv) > 1:
    # A successful table split establishes private ownership again.
    assert lib.syscall(436, 1000, 1001, 2) == 0
    collect(0, 34)
"""


POOL_REAPS = r"""
import ctypes as c, errno, os, signal, sys
lib = c.CDLL(None, use_errno=True)
turns = int(sys.argv[1])
rounds = int(sys.argv[2])


def spawn(code, group=None):
    ready, ack = os.pipe()
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        if group is not None:
            os.setpgid(0, group)
        os.write(ack, b"r")
        os.read(read, 1)
        os._exit(code)
    assert os.read(ready, 1) == b"r"
    for fd in (ready, ack, read):
        os.close(fd)
    return pid, write


def release(entry):
    pid, write = entry
    os.write(write, b"x")
    os.close(write)
    return pid


def empty():
    for _ in range(rounds):
        for target in (-1, 0):
            assert lib.syscall(61, target, 0, os.WNOHANG, 0) == -1 and c.get_errno() == errno.ECHILD
        for which in (os.P_ALL, os.P_PGID):
            assert lib.syscall(247, which, 0, 0, os.WEXITED, 0) == -1 and c.get_errno() == errno.ECHILD


for turn in range(turns):
    first = spawn(40)
    lead = spawn(41, 0)
    peer = spawn(42, lead[0])
    sibling = spawn(43)
    last = spawn(44)
    for target in (-1, 0, -lead[0]):
        assert os.waitpid(target, os.WNOHANG) == (0, 0)
    if turn == 1:
        signal.signal(signal.SIGALRM, lambda *_: None)
        signal.setitimer(signal.ITIMER_REAL, .06, .06)
        try:
            assert lib.syscall(61, -1, 0, 0, 0) == -1 and c.get_errno() == errno.EINTR
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    pid = release(peer)
    event = os.waitid(os.P_PGID, lead[0], os.WEXITED | os.WNOWAIT)
    assert event.si_pid == pid and event.si_status == 42
    assert os.waitpid(-lead[0], os.WNOHANG) == (pid, 42 << 8)
    pid = release(sibling)
    assert os.waitpid(0, 0) == (pid, 43 << 8)
    pid = release(lead)
    assert os.waitpid(-1, 0) == (pid, 41 << 8)
    new = spawn(45)
    pid = release(new)
    assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_status == 45
    assert os.waitpid(-1, os.WNOHANG) == (pid, 45 << 8)
    pid = release(first)
    assert os.waitpid(pid, 0) == (pid, 40 << 8)
    # A confirmed collection can turn a pool back into a single job.
    for _ in range(rounds):
        assert os.waitpid(-1, os.WUNTRACED | os.WCONTINUED | os.WNOHANG) == (0, 0)
        assert os.waitid(os.P_ALL, 0, os.WNOHANG | os.WEXITED) is None
    pid = release(last)
    which = os.P_ALL if turn % 2 == 0 else os.P_PGID
    event = os.waitid(which, 0, os.WEXITED)
    assert event.si_pid == pid and event.si_status == 44
    empty()
"""


POLL_CHILDREN = POOL_REAPS.split("def empty():")[0] + r"""
import threading

poll = os.WEXITED | os.WNOHANG


def exited(entry, status):
    pid = release(entry)
    event = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
    assert (event.si_pid, event.si_status) == (pid, status)
    return pid


def absent(which, value):
    try:
        os.waitid(which, value, poll)
    except ChildProcessError:
        return
    raise AssertionError((which, value, "found an unexpected child"))


def collect(which, value, pid, status):
    event = os.waitid(which, value, poll)
    assert (event.si_pid, event.si_uid, event.si_code, event.si_status) == (
        pid, os.getuid(), os.CLD_EXITED, status)
    absent(which, value)


"""


POLL_REAPS = POLL_CHILDREN + r"""
if turns:
    for turn in range(turns):
        for which, explicit in ((os.P_PID, False), (os.P_PIDFD, False),
                                (os.P_ALL, False), (os.P_PGID, True), (os.P_PGID, False)):
            entry = spawn(32 + turn, 0 if explicit else None)
            pid = entry[0]
            target = pid if which == os.P_PID or explicit else 0
            if which == os.P_PIDFD:
                target = os.pidfd_open(pid, os.O_NONBLOCK if turn & 1 else 0)
            assert os.waitid(which, target, poll) is None
            exited(entry, 32 + turn)
            if explicit:
                absent(os.P_PGID, 0)
            collect(which, target, pid, 32 + turn)
            if which == os.P_PIDFD:
                os.close(target)

        # Explicit selectors distinguish two already released children.
        first, second = spawn(71), spawn(72)
        handle = os.pidfd_open(first[0])
        exited(first, 71)
        exited(second, 72)
        collect(os.P_PID, second[0], second[0], 72)
        collect(os.P_PIDFD, handle, first[0], 71)
        os.close(handle)
        absent(os.P_ALL, 0)
else:
    # A poll of all children could select either of these two exits.
    first, second = spawn(53), spawn(54)
    pending = {exited(first, 53): 53, exited(second, 54): 54}
    for _ in range(2):
        event = os.waitid(os.P_ALL, 0, poll)
        assert event.si_status == pending.pop(event.si_pid)
    absent(os.P_ALL, 0)
    pid = exited(spawn(55), 55)
    assert os.waitid(os.P_PID, pid, poll | os.WSTOPPED).si_status == 55
    absent(os.P_PID, pid)

    # Real resource counters and invalid copy destinations stay native.
    status, usage = c.create_string_buffer(128), c.create_string_buffer(144)
    pid = exited(spawn(56), 56)
    assert lib.syscall(247, os.P_PID, pid, status, poll, usage) == 0
    assert int.from_bytes(status.raw[16:20], "little") == pid
    assert int.from_bytes(status.raw[24:28], "little") == 56
    absent(os.P_PID, pid)
    pid = exited(spawn(57), 57)
    assert lib.syscall(247, os.P_PID, pid, 1, poll, 0) == -1 and c.get_errno() == errno.EFAULT
    absent(os.P_PID, pid)

    # Even a passive sibling invalidates the single-waiter proof.
    entry = spawn(58)
    fd = os.pidfd_open(entry[0])
    done = threading.Event()
    sibling = threading.Thread(target=done.wait, args=(3,))
    sibling.start()
    try:
        collect(os.P_PIDFD, fd, exited(entry, 58), 58)
    finally:
        done.set()
        sibling.join()
        os.close(fd)
    pid = exited(spawn(59), 59)
    collect(os.P_PID, pid, pid, 59)
"""


PEEKED_REAPS = POLL_CHILDREN + r"""
for turn in range(3):
    first, second = spawn(42), spawn(44)
    a, b = first[0], second[0]
    fd = os.pidfd_open(a)
    exited(first, 42)
    exited(second, 44)
    # The remembered observation belongs to b. The private pidfd
    # names a, so selection must use its own terminal status.
    collect(os.P_PIDFD, fd, a, 42)
    os.close(fd)
    assert os.waitid(os.P_PID, b, os.WEXITED | os.WNOWAIT).si_status == 44
    assert os.waitid(os.P_PID, b, os.WEXITED | os.WNOWAIT).si_status == 44
    collect(os.P_PGID, 0, b, 44)
entry = spawn(61)
pid = exited(entry, 61)

# An invalid destination can still consume the only event.
assert lib.syscall(247, os.P_PID, pid, 1, poll, 0) == -1 and c.get_errno() == errno.EFAULT
absent(os.P_PID, pid)
"""


RELEASED_MIXED = POLL_CHILDREN + r"""
# A completed stop and a pending continuation can coexist with
# the final exit. Linux returns the terminal status first.
mixed = os.WSTOPPED | os.WCONTINUED
polling = os.WNOHANG
for turn in range(turns):
    for mode in ("pid", "fd", "all", "job", "own", "waitpid", "waitany", "waitjob"):
        group = 0 if mode in ("job", "waitjob") else None
        code = 61 + turn
        entry = spawn(code, group)
        pid = entry[0]
        handle = os.pidfd_open(pid, 0) if mode == "fd" else None
        os.kill(pid, signal.SIGSTOP)
        event = os.waitid(os.P_PID, pid, os.WSTOPPED | os.WNOWAIT)
        assert (event.si_pid, event.si_code) == (pid, os.CLD_STOPPED)
        os.kill(pid, signal.SIGCONT)
        if turn & 1:
            assert os.waitid(os.P_PID, pid, os.WCONTINUED).si_code == os.CLD_CONTINUED
        exited(entry, code)
        flags = mixed | (polling if turn & 2 else 0)
        if mode.startswith("wait"):
            target = dict(waitpid=pid, waitany=-1, waitjob=-pid)[mode]
            assert os.waitpid(target, flags) == (pid, code << 8)
        else:
            which, target = dict(pid=(os.P_PID, pid), fd=(os.P_PIDFD, handle),
                                 all=(os.P_ALL, 0), job=(os.P_PGID, pid),
                                 own=(os.P_PGID, 0))[mode]
            status = os.waitid(which, target, flags | os.WEXITED)
            assert (status.si_pid, status.si_code, status.si_status) == (pid, os.CLD_EXITED, code)
        if handle is not None:
            os.close(handle)
        absent(os.P_ALL, 0)

if not turns:
    # A live job has no such guarantee. A consumed stop cannot
    # account for a later exit of the same generation.
    entry = spawn(57)
    pid = entry[0]
    os.kill(pid, signal.SIGSTOP)
    info = os.waitid(os.P_ALL, 0, os.WEXITED | mixed)
    assert (info.si_pid, info.si_code) == (pid, os.CLD_STOPPED)
    os.kill(pid, signal.SIGCONT)
    info = os.waitid(os.P_PID, pid, os.WEXITED | mixed)
    assert (info.si_pid, info.si_code) == (pid, os.CLD_CONTINUED)
    assert os.waitid(os.P_PID, pid, os.WEXITED | mixed | polling) is None
    exited(entry, 57)
    # Failed status copies may occur after Linux has reaped a child.
    assert lib.syscall(247, os.P_PID, pid, 1, os.WEXITED | mixed, 0) == -1
    assert c.get_errno() == errno.EFAULT
    absent(os.P_PID, pid)
"""


RELEASED_GROUPS = POLL_CHILDREN + r"""
own = os.getpgrp()
assert own > 0
if turns:
    for turn in range(turns):
        # Reap four distinct jobs while another process group stays
        # live. Both syscall variants return zero on success.
        hold = spawn(72, 0)
        for i, (group, flags) in enumerate(((None, poll), (0, poll),
                                            (None, os.WEXITED), (0, os.WEXITED))):
            entry = spawn(40 + i, group)
            target = 0 if group is None else entry[0]
            assert os.waitid(os.P_PGID, target, poll) is None
            pid = exited(entry, 40 + i)
            event = os.waitid(os.P_PGID, target, flags)
            assert (event.si_pid, event.si_status) == (pid, 40 + i)
            absent(os.P_PGID, target)
        collect(os.P_ALL, 0, exited(hold, 72), 72)
else:
    # Move the live sibling into the selected job before the other
    # child exits. The status is real but membership cannot identify
    # a unique collection. Decline the receipt for both polls.
    lead = spawn(51, 0)
    peer = spawn(52)
    os.setpgid(peer[0], lead[0])
    pid = exited(lead, 51)
    first = os.waitid(os.P_PGID, lead[0], poll)
    assert (first.si_pid, first.si_status) == (pid, 51)
    assert os.waitid(os.P_PGID, lead[0], poll) is None
    other = exited(peer, 52)
    collect(os.P_ALL, 0, other, 52)
"""


POOL_FALLBACK = POOL_REAPS.split("for turn in range(turns):")[0] + r"""
mode = sys.argv[3]
if mode == "ignored":
    signal.signal(signal.SIGCHLD, signal.SIG_IGN)
    launch = spawn(61)
    release(launch)
    try:
        os.waitpid(-1, 0)
        raise AssertionError("SIG_IGN should have reaped the child")
    except ChildProcessError:
        pass
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
children = [spawn(i + 50) for i in range(turns)]
for i in range(turns - 1, -1, -1):
    pid = release(children[i])
    if i > 0 and mode == "waitid":
        event = os.waitid(os.P_ALL, 0, os.WEXITED)
        assert event.si_pid == pid and event.si_status == 50 + i
    else:
        assert os.waitpid(-1, 0) == (pid, (50 + i) << 8)
empty()
"""


SHELL_EVENTS = r"""
import os, signal, sys
rounds = int(sys.argv[1])
continued = os.WCONTINUED
mixed = os.WCONTINUED | os.WUNTRACED


def launch(group):
    ready, ack = os.pipe()
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        if group:
            os.setpgid(0, 0)
        # A Python handler can be deferred between the interpreter's
        # last signal check and a blocking read. Block before publishing
        # readiness so even an immediate continuation is acknowledged.
        mask = {signal.SIGCONT}
        signal.pthread_sigmask(signal.SIG_BLOCK, mask)
        os.write(ack, b"r")
        assert signal.sigwait(mask) == signal.SIGCONT
        os.write(ack, b"c")
        os.read(read, 1)
        os._exit(31)
    assert os.read(ready, 1) == b"r"
    os.close(ack)
    os.close(read)
    return pid, ready, write


def resume(item):
    pid, ready, _ = item
    os.kill(pid, signal.SIGCONT)
    assert os.read(ready, 1) == b"c"


def release(item):
    pid, ready, write = item
    os.write(write, b"x")
    os.close(write)
    os.close(ready)
    return pid


a = launch(False)
b = launch(True)
fd = os.pidfd_open(a[0])
# A continuation signal alone does not produce a WCONTINUED event.
resume(a)
resume(b)
targets = ((os.P_PID, a[0]), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, b[0]))
for _ in range(rounds):
    for flags in (continued, mixed):
        for target in (a[0], -1, -b[0], 0):
            assert os.waitpid(target, flags | os.WNOHANG) == (0, 0)
        for which, target in targets:
            for extra in (0, os.WNOWAIT, os.WEXITED, os.WEXITED | os.WNOWAIT):
                assert os.waitid(which, target, flags | extra | os.WNOHANG) is None

pid = release(b)
assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_status == 31
assert os.waitpid(-1, mixed | os.WNOHANG) == (pid, 31 << 8)
pid = release(a)
event = os.waitid(os.P_PGID, 0, mixed | os.WEXITED)
assert event.si_pid == pid and event.si_status == 31
os.close(fd)

# One actual stop permanently ends the no-stop proof for this child.
# The stop, continuation and final exit each appear exactly once.
c = launch(False)
pid = c[0]
os.kill(pid, signal.SIGSTOP)
event = os.waitid(os.P_PID, pid, os.WSTOPPED | os.WNOWAIT)
assert event.si_code == os.CLD_STOPPED
observed, status = os.waitpid(-1, mixed)
assert observed == pid and os.WSTOPSIG(status) == signal.SIGSTOP
resume(c)
event = os.waitid(os.P_PID, pid, continued | os.WNOWAIT)
assert event.si_code == os.CLD_CONTINUED
observed, status = os.waitpid(-1, mixed | os.WNOHANG)
assert observed == pid and os.WIFCONTINUED(status)
assert os.waitpid(-1, mixed | os.WNOHANG) == (0, 0)
release(c)
# The event has to be released before the mixed wait to qualify.
assert os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT).si_status == 31
assert os.waitpid(-1, mixed) == (pid, 31 << 8)
"""


EXEC_POOL = r"""
import ctypes as c, errno, os, signal, sys, time
lib = c.CDLL(None, use_errno=True)
rounds = int(sys.argv[1])
mixed = os.WUNTRACED | os.WCONTINUED


def later(code):
    ready, ack = os.pipe()
    pid = os.fork()
    if not pid:
        # Establish the clean birth before the parent requests job events.
        os.write(ack, b"r")
        time.sleep(.04)
        os.execv(sys.executable, [sys.executable, "-ISB", "-c", f"import os; os._exit({code})"])
    os.close(ack)
    assert os.read(ready, 1) == b"r"
    os.close(ready)
    return pid


def holding(code):
    ready, ack = os.pipe()
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        os.set_inheritable(ack, True)
        os.set_inheritable(read, True)
        body = f"import os; os.write({ack}, b'r'); os.read({read}, 1); os._exit({code})"
        command = [sys.executable, "-ISB", "-c", body]
        os.execv(sys.executable, [sys.executable, "-ISB", "-c",
                 f"import os; os.execv({sys.executable!r}, {command!r})"])
    os.close(ack)
    os.close(read)
    assert os.read(ready, 1) == b"r"
    os.close(ready)
    return pid, write


pid = later(34)
assert os.waitpid(-1, mixed) == (pid, 34 << 8)
pid = later(35)
assert os.waitpid(pid, 0) == (pid, 35 << 8)
pid = later(36)
event = os.waitid(os.P_ALL, 0, os.WEXITED | mixed)
assert event.si_pid == pid and event.si_status == 36
a, tx = holding(37)
b, ty = holding(38)
for _ in range(rounds):
    assert os.waitpid(-1, mixed | os.WNOHANG) == (0, 0)
    assert os.waitpid(0, os.WNOHANG) == (0, 0)
os.write(ty, b"x")
assert os.waitpid(-1, 0) == (b, 38 << 8)
os.write(tx, b"x")
assert os.waitpid(0, mixed) == (a, 37 << 8)
for _ in range(rounds):
    assert lib.syscall(61, -1, 0, 0, 0) == -1 and c.get_errno() == errno.ECHILD

# The earlier stop survives exec in the supervisor's history. A
# mixed exit wait must still be left to Linux without a receipt.
pid = os.fork()
if not pid:
    os.kill(os.getpid(), signal.SIGSTOP)
    os.execv(sys.executable, [sys.executable, "-ISB", "-c", "import os; os._exit(39)"])
observed, status = os.waitpid(-1, os.WUNTRACED)
assert observed == pid and os.WSTOPSIG(status) == signal.SIGSTOP
os.kill(pid, signal.SIGCONT)
assert os.waitpid(-1, os.WUNTRACED) == (pid, 39 << 8)
"""


EXEC_UNCERTAIN = r"""
import os, sys, threading
mode = sys.argv[1]
pid = os.fork()
if not pid:
    if mode == "parent":
        os._exit(40)
    def replace():
        os.execv(sys.executable, [sys.executable, "-ISB", "-c", "import os; os._exit(41)"])
    if mode == "worker":
        thread = threading.Thread(target=replace)
        thread.start()
        thread.join()
    else:
        thread = threading.Thread(target=lambda: None)
        thread.start()
        thread.join()
        replace()
    os._exit(1)
if mode == "parent":
    os.execv(sys.executable, [sys.executable, "-ISB", "-c",
             f"import os; assert os.waitpid(-1, 0) == ({pid}, 40 << 8)"])
assert os.waitpid(-1, 0) == (pid, 41 << 8)
"""


GROUP_POOL = r"""
import ctypes as c, errno, os, sys, time
rounds = int(sys.argv[1])
lib = c.CDLL(None, use_errno=True)
current = os.getpgrp()
assert current > 0
mixed = os.WNOHANG | os.WUNTRACED | os.WCONTINUED


def launch(code, group=None):
    ready, ack = os.pipe()
    read, write = os.pipe()
    pid = os.fork()
    if not pid:
        if group is not None:
            os.setpgid(0, group)
        os.write(ack, b"r")
        action = os.read(read, 4)
        if action != b"exit":
            time.sleep(.08)
            if action != b"hold":
                os.setpgid(0, int.from_bytes(action, "little"))
        os._exit(code)
    for fd in (ack, read):
        os.close(fd)
    assert os.read(ready, 1) == b"r"
    os.close(ready)
    return pid, write


def release(item, action=b"hold"):
    os.write(item[1], action)
    os.close(item[1])


def absent(pid):
    assert lib.syscall(61, -pid, 0, mixed, 0) == -1 and c.get_errno() == errno.ECHILD
    info = (c.c_uint * 32)()
    assert lib.syscall(247, os.P_PGID, pid, info, os.WEXITED | os.WNOHANG, 0) == -1
    assert c.get_errno() == errno.ECHILD and not any(info)


own = launch(44)
lead = launch(45, 0)
peer = launch(46, lead[0])
other = launch(47, 0)
for _ in range(rounds):
    for target in (0, lead[0], other[0]):
        assert os.waitpid(-target, mixed) == (0, 0)
        assert os.waitid(os.P_PGID, target, mixed | os.WEXITED) is None
    # A child PID need not also identify its process group.
    absent(own[0])
    absent(peer[0])

os.setpgid(peer[0], current)
release(lead)
assert os.waitid(os.P_PGID, lead[0], os.WEXITED).si_pid == lead[0]
absent(lead[0])
os.setpgid(peer[0], 0)
release(own)
assert os.waitid(os.P_PGID, 0, os.WEXITED).si_pid == own[0]
release(peer)
assert os.waitid(os.P_PGID, peer[0], os.WEXITED).si_pid == peer[0]
release(other, b"exit")
assert os.waitpid(-1, 0) == (other[0], 47 << 8)

# A second child joins the selected group during a blocking wait.
# A zero waitid return no longer identifies the original candidate.
lead = launch(48, 0)
joining = launch(49)
release(joining, lead[0].to_bytes(4, "little"))
event = os.waitid(os.P_PGID, lead[0], os.WEXITED)
assert event.si_pid == joining[0] and event.si_status == 49
release(lead, b"exit")
assert os.waitpid(lead[0], 0) == (lead[0], 48 << 8)
"""


FAMILY_POLL_LIFETIME = r"""
import os, sys
mixed = os.WNOHANG | os.WUNTRACED | os.WCONTINUED
assert os.getpgrp() > 0


def start(code):
    ready, ack = os.pipe()
    read, send = os.pipe()
    pid = os.fork()
    if not pid:
        for fd in (ack, read):
            os.set_inheritable(fd, True)
        os.write(ack, b"r")
        if os.read(read, 1) == b"e":
            script = f"import os; os.write({ack}, b'e'); os.read({read}, 1); os._exit({code})"
            os.execv(sys.executable, [sys.executable, "-ISB", "-c", script])
        os._exit(code)
    os.close(ack)
    os.close(read)
    assert os.read(ready, 1) == b"r"
    return pid, ready, send, code


def warm():
    for _ in range(4):
        assert os.waitpid(-1, mixed) == (0, 0)
        assert os.waitid(os.P_PGID, 0, os.WEXITED | os.WNOHANG) is None


def collect(entry):
    pid, ready, send, code = entry
    os.write(send, b"x")
    assert os.waitpid(-1, mixed & ~os.WNOHANG) == (pid, code << 8)
    os.close(ready)
    os.close(send)


jobs = [start(i + 30) for i in range(8)]
for i in range(3):
    warm()
    pid, ready, send, _ = jobs[i]
    os.write(send, b"e")
    assert os.read(ready, 1) == b"e"
    warm()
    # Switch between the one-child and whole-job polling paths.
    assert os.waitpid(pid, mixed) == (0, 0)
    warm()
    collect(jobs.pop())
    warm()
    jobs.append(start(50 + i))
while jobs:
    warm()
    collect(jobs.pop())
"""


JOB_REAPS = r"""
import ctypes as c, errno, os, time
lib = c.CDLL(None, use_errno=True)
assert lib.prctl(36, 1, 0, 0, 0) == 0
peek = os.WEXITED | os.WNOWAIT
for turn in range(6):
    selector = turn // 2
    ready, ack = os.pipe()
    read, write = os.pipe()
    child = os.fork()
    if not child:
        if selector == 2:
            os.setpgid(0, 0)
        os.write(ack, b"r")
        os.read(read, 1)
        os._exit(61 + turn)
    assert os.read(ready, 1) == b"r"
    target = (-1, 0, -child)[selector]
    assert os.waitpid(target, os.WNOHANG) == (0, 0)
    os.write(write, b"x")
    if turn & 1:
        assert os.waitid(os.P_PID, child, peek).si_status == 61 + turn
    assert os.waitpid(target, turn & 1) == (child, (61 + turn) << 8)
    for job in (-1, 0, -child):
        assert lib.syscall(61, job, 0, os.WNOHANG, 0) == -1 and c.get_errno() == errno.ECHILD
    info = (c.c_uint * 32)()
    assert lib.syscall(247, os.P_ALL, 0, info, os.WEXITED, 0) == -1 and c.get_errno() == errno.ECHILD
    assert lib.syscall(247, os.P_PIDFD, 9999, info, os.WEXITED, 0) == -1 and c.get_errno() == errno.EBADF
    assert lib.syscall(247, os.P_ALL, 0, info, 0, 0) == -1 and c.get_errno() == errno.EINVAL
    for fd in (ready, ack, read, write):
        os.close(fd)

# The only child creates a descendant while its parent waits. The
# descendant outlives its creator, so no empty list can be inferred.
read, write = os.pipe()
ready, ack = os.pipe()
child = os.fork()
if not child:
    os.write(ack, b"r")
    time.sleep(.04)
    descendant = os.fork()
    if not descendant:
        os.read(read, 1)
        os._exit(69)
    os.write(ack, descendant.to_bytes(4, "little"))
    os._exit(68)
assert os.read(ready, 1) == b"r"
assert os.waitpid(-1, 0) == (child, 68 << 8)
adopted = int.from_bytes(os.read(ready, 4), "little")
assert os.waitpid(-1, os.WNOHANG) == (0, 0)
os.write(write, b"x")
assert os.waitpid(-1, 0) == (adopted, 69 << 8)
"""


EXTRA_CHILD = r"""
import os, signal, sys, threading
mode = sys.argv[1]
options = os.WNOHANG | os.WUNTRACED
read, write = os.pipe()
ready, ack = os.pipe()
held = os.fork()
if not held:
    os.write(ack, b"r")
    os.read(read, 1)
    if mode == "exec":
        os.execv(sys.executable, [sys.executable, "-ISB", "-c",
                 "import os,signal; os.kill(os.getpid(), signal.SIGSTOP); os._exit(58)"])
    os._exit(57)
assert os.read(ready, 1) == b"r"
assert os.waitpid(-1, options) == (0, 0)
children = []


def spawn():
    if mode == "worker":
        command = [sys.executable, "-ISB", "-c",
                   "import os,signal; os.kill(os.getpid(), signal.SIGSTOP); os._exit(58)"]
        pid = os.posix_spawn(sys.executable, command, os.environ)
    else:
        pid = os.fork()
        if not pid:
            os.kill(os.getpid(), signal.SIGSTOP)
            os._exit(58)
    children.append(pid)


if mode == "exec":
    os.write(write, b"e")
    children.append(held)
elif mode == "worker":
    thread = threading.Thread(target=spawn)
    thread.start()
    thread.join()
else:
    spawn()
child, = children
peek = os.WSTOPPED | os.WNOWAIT
assert os.waitid(os.P_PID, child, peek).si_code == os.CLD_STOPPED
for _ in range(8):
    info = os.waitid(os.P_ALL, 0, peek | os.WEXITED | os.WNOHANG)
    assert info.si_pid == child and info.si_status == signal.SIGSTOP
pid, status = os.waitpid(-1, options)
assert pid == child and os.WIFSTOPPED(status)
os.kill(child, signal.SIGCONT)
assert os.waitpid(child, 0) == (child, 58 << 8)
if held != child:
    os.write(write, b"x")
    assert os.waitpid(held, 0) == (held, 57 << 8)
"""


SINGLE_CHILD = r"""
import os, signal, sys
rounds = int(sys.argv[1])
options = os.WNOHANG | os.WUNTRACED
mixed = options | os.WNOWAIT | os.WEXITED
for turn in range(4):
    read, write = os.pipe()
    ready, ack = os.pipe()
    child = os.fork()
    if not child:
        os.setpgid(0, 0)
        os.write(ack, b"r")
        os.read(read, 1)
        os._exit(41 + turn)
    assert os.read(ready, 1) == b"r"
    for _ in range(rounds):
        assert os.waitpid(-1, options) == (0, 0)
        assert os.waitpid(-child, options) == (0, 0)
        assert os.waitid(os.P_ALL, 0, mixed) is None
        assert os.waitid(os.P_PGID, child, mixed) is None
        # A group slot must still resolve positive PIDs separately.
        assert os.waitpid(child, options) == (0, 0)
        assert os.waitid(os.P_ALL, 0, os.WEXITED | os.WNOHANG) is None
    os.write(write, b"x")
    assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_status == 41 + turn
    assert os.waitpid(child, turn & 1) == (child, (41 + turn) << 8)
    for fd in (read, write, ready, ack):
        os.close(fd)
"""


ADOPTED_JOB = r"""
import ctypes, os, signal
assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0
options = os.WNOHANG | os.WUNTRACED
peek = os.WSTOPPED | os.WEXITED | os.WNOWAIT
ready, ack = os.pipe()
read, write = os.pipe()
parent = os.fork()
if not parent:
    os.setpgid(0, 0)
    os.write(ack, b"r")
    os.read(read, 1)
    descendant = os.fork()
    if not descendant:
        os.kill(os.getpid(), signal.SIGSTOP)
        os._exit(52)
    os.write(ack, descendant.to_bytes(4, "little"))
    os._exit(51)
assert os.read(ready, 1) == b"r"
assert os.waitpid(-1, options) == (0, 0)
os.write(write, b"g")
adopted = int.from_bytes(os.read(ready, 4), "little")
assert os.waitpid(parent, 0) == (parent, 51 << 8)
assert os.waitid(os.P_PID, adopted, peek).si_code == os.CLD_STOPPED
# A second direct child is running while the orphan's event is ready.
second = os.fork()
if not second:
    os.read(read, 1)
    os._exit(53)
for _ in range(12):
    assert os.waitpid(second, options) == (0, 0)
    for kind, selector in ((os.P_ALL, 0), (os.P_PGID, parent)):
        state = os.waitid(kind, selector, peek | os.WNOHANG)
        assert state.si_pid == adopted and state.si_status == signal.SIGSTOP
pid, status = os.waitpid(-1, options)
assert pid == adopted and os.WIFSTOPPED(status)
os.kill(adopted, signal.SIGCONT)
assert os.waitid(os.P_PID, adopted, os.WEXITED | os.WNOWAIT).si_status == 52
assert os.waitpid(-parent, options) == (adopted, 52 << 8)
os.write(write, b"e")
assert os.waitpid(second, 0) == (second, 53 << 8)
"""


EXTERNAL_JOB = r"""
import time
read, write = os.pipe()
ready, ack = os.pipe()
child = os.fork()
if not child:
    os.write(ack, b"r")
    os.read(read, 1)
    os._exit(55)
assert os.read(ready, 1) == b"r"
flags = os.WNOHANG | os.WUNTRACED
assert os.waitpid(-1, flags) == (0, 0)
barrier()
deadline = time.monotonic() + 3
while True:
    pid, state = os.waitpid(-1, flags)
    if pid:
        break
    assert time.monotonic() < deadline
    time.sleep(.01)
assert pid != child and state == 54 << 8
os.write(write, b"x")
assert os.waitpid(child, 0) == (child, 55 << 8)
os.write(1, b"both collected\n")
"""


RUNNING = r"""
import ctypes as c, os, signal, sys, threading
lib = c.CDLL(None)
rounds = int(sys.argv[1])
ready, started = os.pipe()
read, send = os.pipe()
child = os.fork()
if not child:
    os.setpgid(0, 0)
    # A caught stop signal is not a group stop.
    signal.signal(signal.SIGTSTP, lambda sig, frame: os.write(started, b"c"))
    os.write(started, b"r")
    assert os.read(read, 1) == b"w"
    worker = threading.Thread(target=lambda: (os.write(started, b"w"), os.read(read, 1)))
    worker.start()
    worker.join()
    os._exit(47)
assert os.read(ready, 1) == b"r"
fd = os.pidfd_open(child)
targets = ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, child))
stops = os.WNOHANG | os.WSTOPPED


def empty(job=True):
    selectors = (child, -1, -child) if job else (child, -1)
    for target in selectors:
        status = c.c_uint(0xa5a5a5a5)
        assert lib.syscall(61, target, c.byref(status), stops, 0) == 0
        assert status.value == 0xa5a5a5a5
    out = (c.c_uint * 32)()
    for kind, target in targets:
        for extra in (0, os.WNOWAIT, os.WEXITED, os.WEXITED | os.WNOWAIT):
            c.memset(out, 0xa5, c.sizeof(out))
            assert lib.syscall(247, kind, target, out, stops | extra, 0) == 0
            assert not any(out[:3] + out[4:7]), out[:]
            assert out[7:] == [0xa5a5a5a5] * 25


def stop(job=True):
    os.kill(child, signal.SIGSTOP)
    # Race the live-child poll against actual delivery.
    info = os.waitid(os.P_PID, child, stops | os.WEXITED | os.WNOWAIT)
    if info is None:
        info = os.waitid(os.P_PID, child, os.WSTOPPED | os.WNOWAIT)
    assert info.si_pid == child and info.si_code == os.CLD_STOPPED
    observed, state = os.waitpid(child, stops)
    assert observed == child and os.WSTOPSIG(state) == signal.SIGSTOP
    empty(job)
    os.kill(child, signal.SIGCONT)
    # Empty stop polls must leave a continuation queued.
    assert os.waitid(os.P_PID, child, stops) is None
    assert os.waitid(os.P_PIDFD, fd, os.WCONTINUED).si_code == os.CLD_CONTINUED


empty()
for turn in range(rounds):
    empty()
os.kill(child, signal.SIGTSTP)
assert os.read(ready, 1) == b"c"
empty()
stop()
os.write(send, b"w")
assert os.read(ready, 1) == b"w"
empty()
stop()
os.write(send, b"x")
assert os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT).si_status == 47
assert os.waitpid(child, os.WNOHANG) == (child, 47 << 8)
os.close(fd)

# A real stop may occur before the tracer has seen the child's first
# syscall. It may not have reached its first guest instruction at all.
for _ in range(8):
    child = os.fork()
    if not child:
        os.read(read, 1)
        os._exit(11)
    fd = os.pidfd_open(child)
    targets = ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0))
    stop(job=False)
    os.close(fd)
    os.write(send, b"x")
    assert os.waitpid(child, 0) == (child, 11 << 8)
"""


def observe_children():
    import ctypes as c
    import errno
    import json
    import os
    import resource
    import select
    import signal

    libc = c.CDLL(None, use_errno=True)
    libc.syscall.restype = c.c_long
    seen = {}
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGCHLD])

    def call(nr, *args):
        rc = libc.syscall(nr, *args)
        return errno.errorcode.get(c.get_errno(), "unknown") if rc == -1 else rc

    def decoded(info):
        return [info[0], info[1], info[2], info[4] == child, info[5] == os.getuid(), info[6]]

    def child_signal():
        info = (c.c_int * 32)()
        mask = c.c_ulong(1 << (signal.SIGCHLD - 1))
        duration = (c.c_long * 2)(2, 0)
        rc = call(128, c.byref(mask), info, duration, 8)
        return decoded(info) if rc == signal.SIGCHLD else rc

    def observe(events, kind=os.P_PID, target=None):
        info = (c.c_int * 32)()
        if target is None:
            target = child
        flags = events | os.WNOHANG | os.WNOWAIT
        rc = call(247, kind, target, info, flags, 0)
        return rc or (decoded(info) if info[4] else "empty")

    def peek_all(label, events):
        for kind, target, name in [(os.P_PID, child, "pid"), (os.P_PGID, child, "group"),
                                   (os.P_ALL, 0, "all"), (os.P_PIDFD, handle, "pidfd")]:
            if isinstance(target, int):
                seen[f"{label} by {name}"] = observe(events, kind, target)
        if isinstance(handle, int):
            seen[f"{label} readable"] = bool(select.select([handle], [], [], 0)[0])

    def totals():
        ru = resource.getrusage(resource.RUSAGE_CHILDREN)
        ticks = os.times()
        return [ru.ru_utime + ru.ru_stime, ticks.children_user + ticks.children_system]

    read, write = os.pipe()
    started, ready = os.pipe()
    initial = totals()
    child = os.fork()
    if not child:
        os.close(write)
        os.close(started)
        os.setpgid(0, 0)
        os.write(ready, b"r")
        if not os.read(read, 1):
            os._exit(1)
        os.kill(os.getpid(), signal.SIGSTOP)
        os.write(ready, b"c")
        if not os.read(read, 1):
            os._exit(1)
        # Keep CPU work above a clock tick, independent of elapsed time.
        sum(range(6_000_000))
        os._exit(43)
    os.close(read)
    os.close(ready)
    collected = False
    try:
        assert os.read(started, 1) == b"r"
        handle = call(434, child, 0)
        seen["job pidfd"] = 0 if isinstance(handle, int) else handle
        combined = os.WSTOPPED | os.WEXITED
        peek_all("live", combined)
        seen["job poll"] = call(61, -child, 0, os.WNOHANG | os.WUNTRACED, 0)
        os.write(write, b"s")
        seen["stop signal"] = child_signal()
        peek_all("stop", combined)
        # A parent may consume the event only once. Do not block on
        # a missing status when comparing a runtime without job control.
        status = c.c_int()
        rc = call(61, -child, c.byref(status), os.WNOHANG | os.WUNTRACED, 0)
        seen["stop consume"] = [rc == child, os.WIFSTOPPED(status.value), os.WSTOPSIG(status.value)]
        seen["stop consumed"] = observe(combined)
        os.kill(child, signal.SIGCONT)
        assert os.read(started, 1) == b"c"
        seen["continued signal"] = child_signal()
        peek_all("continued", os.WCONTINUED)
        rc = call(61, child, c.byref(status), os.WNOHANG | os.WCONTINUED, 0)
        seen["continue consume"] = [rc == child, os.WIFCONTINUED(status.value)]
        seen["continue consumed"] = observe(os.WCONTINUED)
        os.write(write, b"e")
        seen["exit signal"] = child_signal()
        peek_all("exit", combined)
        seen["peek accounting"] = totals() == initial
        pid, status, usage = os.wait4(child, 0)
        collected = True
        seen["normal status"] = [pid == child, os.waitstatus_to_exitcode(status)]
        final = totals()
        seen["accounting advanced"] = [a > b for a, b in zip(final, initial)]
        cumulative = resource.getrusage(resource.RUSAGE_CHILDREN)
        seen["child usage"] = [usage.ru_utime + usage.ru_stime > 0,
                               usage.ru_maxrss > 0, usage.ru_minflt > 0]
        seen["first cumulative result"] = list(usage) == list(cumulative)
        seen["after reap"] = observe(combined)
        if isinstance(handle, int):
            seen["pidfd after reap"] = observe(os.WEXITED, os.P_PIDFD, handle)
            os.close(handle)
    finally:
        os.close(started)
        os.close(write)
        if not collected:
            try:
                os.kill(child, signal.SIGKILL)
                os.waitpid(child, 0)
            except (ChildProcessError, ProcessLookupError):
                pass

    child = os.fork()
    if not child:
        signal.signal(signal.SIGTERM, signal.SIG_DFL)
        signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGTERM])
        os.kill(os.getpid(), signal.SIGTERM)
        os._exit(21)
    seen["termination signal"] = child_signal()
    seen["signal status"] = observe(os.WEXITED)
    pid, status = os.waitpid(child, 0)
    seen["signal consume"] = [pid == child, os.waitstatus_to_exitcode(status)]
    seen["final accounting"] = all(a >= b for a, b in zip(totals(), final))
    print(json.dumps(seen, sort_keys=True))


CONTINUED_JOB = r'''
import os, select, signal, sys, threading

turns = int(sys.argv[1])
ready, started = os.pipe()
read, write = os.pipe()
child = os.fork()
if not child:
    for _ in range(2):
        os.kill(os.getpid(), signal.SIGSTOP)
        os.write(started, b"c")
        # Leave the child in a readiness wait. A competing read
        # syscall stop is also visible to the tracer's waitid and
        # deliberately sends an ambiguous observation back to Linux.
        select.select([read], [], [])
        assert os.read(read, 1) == b"r"
    os._exit(23)
fd = os.pidfd_open(child)
targets = ((os.P_PID, child), (os.P_PIDFD, fd))
peek = os.WCONTINUED | os.WNOWAIT

def continued(event):
    assert event.si_pid == child and event.si_uid == os.getuid(), event
    assert event.si_signo == signal.SIGCHLD and event.si_code == os.CLD_CONTINUED, event
    assert event.si_status == signal.SIGCONT, event

def no_event():
    for kind, value in targets:
        assert os.waitid(kind, value, peek | os.WNOHANG) is None

for cycle in range(2):
    observed, state = os.waitpid(child, os.WUNTRACED)
    assert observed == child and os.WSTOPSIG(state) == signal.SIGSTOP
    no_event()
    os.kill(child, signal.SIGCONT)
    assert os.read(ready, 1) == b"c"
    for _ in range(turns):
        for kind, target in targets:
            continued(os.waitid(kind, target, peek))
            continued(os.waitid(kind, target, peek | os.WEXITED | os.WSTOPPED | os.WNOHANG))
    if not cycle:
        observed, state = os.waitpid(child, os.WCONTINUED | os.WNOHANG)
        assert observed == child and os.WIFCONTINUED(state)
    else:
        result = []
        thread = threading.Thread(target=lambda: result.append(os.waitid(os.P_PIDFD, fd, os.WCONTINUED)))
        thread.start()
        thread.join()
        continued(result.pop())
    no_event()
    os.kill(child, signal.SIGCONT)
    no_event()
    assert os.write(write, b"r") == 1
assert os.waitpid(child, 0) == (child, 23 << 8)
os.close(fd)
'''


CONTINUED_GROUPS = r'''
import os, select, signal, sys

repeats = int(sys.argv[1])
ready, started = os.pipe()
read, release = os.pipe()
children = []
for i in range(2):
    child = os.fork()
    if not child:
        os.setpgid(0, 0)
        os.kill(os.getpid(), signal.SIGSTOP)
        os.write(started, b"c")
        # Leave the child in a readiness wait. A competing read
        # syscall stop is also visible to the tracer's waitid and
        # deliberately sends an ambiguous observation back to Linux.
        select.select([read], [], [])
        assert os.read(read, 1) == b"r"
        os._exit(17 + i)
    children.append(child)
    got, state = os.waitpid(child, os.WUNTRACED)
    assert got == child and os.WSTOPSIG(state) == signal.SIGSTOP

first, second = children
peek = os.WCONTINUED | os.WNOWAIT
mixed = peek | os.WEXITED | os.WSTOPPED | os.WNOHANG

def check(kind, target, flags, child):
    event = os.waitid(kind, target, flags)
    assert event and (event.si_pid, event.si_uid) == (child, os.getuid()), event
    assert (event.si_signo, event.si_code, event.si_status) == (signal.SIGCHLD, os.CLD_CONTINUED, signal.SIGCONT), event

# The first child is stopped and has no continuation. It must not
# hide the second child's event from the all-children selector.
os.kill(second, signal.SIGCONT)
assert os.read(ready, 1) == b"c"
check(os.P_ALL, 0, peek, second)
for _ in range(repeats):
    check(os.P_PGID, second, peek, second)
    check(os.P_PGID, second, mixed, second)
check(os.P_PGID, second, os.WCONTINUED, second)
assert os.waitid(os.P_PGID, second, mixed) is None

# Move the first child before consuming its continuation. The old
# group must not keep the event and the new selector must find it.
os.kill(first, signal.SIGCONT)
assert os.read(ready, 1) == b"c"
os.setpgid(first, second)
try:
    os.waitid(os.P_PGID, first, mixed)
except ChildProcessError:
    pass
else:
    raise AssertionError("wait after moving child out of process group")
for _ in range(repeats):
    check(os.P_PGID, second, peek, first)
    check(os.P_PGID, second, mixed, first)
    check(os.P_ALL, 0, peek, first)
    check(os.P_ALL, 0, mixed, first)
check(os.P_ALL, 0, os.WCONTINUED, first)
assert os.waitid(os.P_PGID, second, mixed) is None
assert os.waitid(os.P_ALL, 0, mixed) is None
assert os.write(release, b"rr") == 2
for i, child in enumerate(children):
    assert os.waitpid(child, 0) == (child, (17 + i) << 8)
'''


CONTINUED_WORKER = r"""
import os, select, signal, sys, threading

ready, started = os.pipe()
read, release = os.pipe()
child = os.fork()
if not child:
    os.setpgid(0, 0)
    parked = threading.Event()
    def task():
        # A worker starts the group stop. A continuation is a process
        # event even when the stopped leader did not send the signal.
        signal.pthread_kill(threading.get_ident(), signal.SIGSTOP)
        parked.set()
        select.select([read], [], [])
        assert os.read(read, 1) == b"j"
    worker = threading.Thread(target=task)
    worker.start()
    parked.wait()
    os.write(started, b"w")
    worker.join()
    os.write(started, b"l")
    select.select([read], [], [])
    assert os.read(read, 1) == b"r"
    os._exit(8)

fd = os.pidfd_open(child)
status = os.waitpid(child, os.WUNTRACED)
assert status[0] == child and os.WSTOPSIG(status[1]) == signal.SIGSTOP
os.kill(child, signal.SIGCONT)
targets = ((os.P_PID, child), (os.P_PIDFD, fd), (os.P_ALL, 0), (os.P_PGID, child))
peek = os.WNOWAIT | os.WCONTINUED
for phase in range(2):
    assert os.read(ready, 1) == (b"l" if phase else b"w")
    for _ in range(int(sys.argv[1])):
        for kind, target in targets:
            for extra in (0, os.WNOHANG):
                event = os.waitid(kind, target, peek | extra)
                assert event.si_pid == child and event.si_uid == os.getuid(), event
                assert (event.si_code, event.si_status) == (os.CLD_CONTINUED, signal.SIGCONT), event
    if not phase:
        os.write(release, b"j")
assert os.waitid(os.P_PID, child, os.WCONTINUED).si_code == os.CLD_CONTINUED
for kind, target in targets:
    assert os.waitid(kind, target, peek | os.WNOHANG) is None
os.write(release, b"r")
assert os.waitpid(child, 0) == (child, 8 << 8)
os.close(fd)
"""
