"""Compare task-directed and process-wide signal consumption with runsc."""

import inspect


def observe_delivery():
    import ctypes as c
    import errno
    import json
    import os
    import signal
    import struct
    import threading
    import time

    lib = c.CDLL(None, use_errno=True)
    lib.syscall.restype = c.c_long
    seen = {}
    value = 0x17EA
    sig = int(signal.SIGRTMIN) + 2
    signals = {sig}
    signal.pthread_sigmask(signal.SIG_BLOCK, signals)
    bits = c.c_uint64(1 << (sig-1))

    def call(*args):
        rc = lib.syscall(*args)
        return errno.errorcode.get(c.get_errno(), "unknown") if rc == -1 else rc

    def create(target=0):
        event = struct.pack("Qiii", value, sig, 4 if target else 0, target).ljust(64, b"\0")
        timer = c.c_int(-1)
        result = call(222, 1, event, c.byref(timer))
        return result or timer.value

    def settime(timer, delay, period=0):
        return call(223, timer, 0, (c.c_long * 4)(0, period, 0, delay), 0)

    def poll(ms):
        raw = (c.c_int * 32)()
        limit = (c.c_long * 2)(ms // 1000, (ms % 1000) * 10**6)
        result = call(128, c.byref(bits), raw, limit, 8)
        if result != sig:
            return result, 0, -1, 0, 0
        return result, raw[2], raw[4], raw[5], raw[6]

    def waited(timer, ms=500):
        result, code, number, over, payload = poll(ms)
        return [0 if result == sig else result, code, number == timer, over > 0, payload == value], over

    def drain():
        for _ in range(8):
            if poll(0)[0] != sig:
                break

    fd = call(289, -1, c.byref(bits), 8, os.O_NONBLOCK | os.O_CLOEXEC)
    seen["signalfd"] = 0 if isinstance(fd, int) else fd
    # Reserve ID zero so a missing ssi_tid cannot look like a valid ID.
    reserved = create()
    timer = create()
    seen["timer create"] = 0 if isinstance(timer, int) else timer
    if isinstance(timer, int):
        seen["initial overrun"] = call(225, timer)
        seen["periodic arm"] = settime(timer, 1000000, 5000000)
        time.sleep(.085)
        seen["blocked pending"] = sig in signal.sigpending()
        seen["before first read"] = call(225, timer)
        seen["first wait"], over = waited(timer)
        seen["last overrun"] = [call(225, timer) == over for _ in range(2)]
        time.sleep(.055)
        seen["still last overrun"] = call(225, timer) == over
        if isinstance(fd, int):
            try:
                data = os.read(fd, 128)
                words = struct.unpack("32i", data)
                seen["fd timer ID"] = words[6] == timer and timer != 0
                seen["fd receive"] = [words[0] == sig, words[2], words[8] > 0, words[11] == value]
                seen["last fd overrun"] = call(225, timer) == words[8]
            except OSError as exc:
                seen["fd receive"] = errno.errorcode[exc.errno]
        seen["disarm"] = settime(timer, 0)
        seen["disarmed overrun"] = call(225, timer) == 0
        drain()
        seen["rearm"] = settime(timer, 1)
        seen["one shot"], over = waited(timer)
        seen["one shot overrun"] = call(225, timer)
        seen["empty again"] = poll(0)[0]
        seen["delete"] = call(226, timer)
        seen["after delete"] = call(225, timer)

    for label in ("process", "thread"):
        barrier = threading.Barrier(3, timeout=3)
        ready = threading.Barrier(3, timeout=3)
        results, masks = {}, {}

        def reader(i):
            before = signal.pthread_sigmask(signal.SIG_BLOCK, [])
            barrier.wait()
            ready.wait()
            results[i] = poll(200)
            masks[i] = signal.pthread_sigmask(signal.SIG_BLOCK, []) == before

        workers = [threading.Thread(target=reader, args=(i,)) for i in range(2)]
        for worker in workers:
            worker.start()
        barrier.wait()
        timer = create(workers[1].native_id if label == "thread" else 0)
        ready.wait()
        if isinstance(timer, int):
            seen[label + " arm"] = settime(timer, 10000000)
        else:
            seen[label + " arm"] = timer
        for worker in workers:
            worker.join(1)
        winning = [i for i, event in results.items() if event[0] == sig]
        seen[label + " one waiter"] = len(winning) == 1
        if label == "thread":
            seen[label + " target"] = winning == [1]
        seen[label + " masks"] = all(masks.values()) and len(masks) == 2
        if len(winning) == 1:
            i = winning[0]
            seen[label + " event"] = results[i] == (sig, -2, timer, 0, value)
            seen[label + " losing waiter"] = results[1 - i][0] in ("EINTR", "EAGAIN")
        if isinstance(timer, int):
            call(226, timer)
        drain()
    if isinstance(fd, int):
        # Both readers use the process queue. After the first dequeue,
        # the other nonblocking reader must see an empty queue.
        # The timer ID comparison is separate so this result does not
        # depend on which API won the race.
        timer = create()
        if isinstance(timer, int):
            barrier = threading.Barrier(3, timeout=3)
            contenders = {}

            def consume_fd():
                barrier.wait()
                try:
                    words = struct.unpack("32i", os.read(fd, 128))
                    contenders["fd"] = words[0], words[2], words[8], words[11]
                except BlockingIOError:
                    contenders["fd"] = "EAGAIN"

            def consume_wait():
                barrier.wait()
                record = poll(0)
                contenders["wait"] = record[:2] + record[3:] if record[0] == sig else record[0]

            readers = [threading.Thread(target=fn) for fn in (consume_fd, consume_wait)]
            for reader in readers:
                reader.start()
            seen["mixed arm"] = settime(timer, 1)
            for _ in range(100):
                if sig in signal.sigpending():
                    break
                time.sleep(.001)
            seen["mixed pending"] = sig in signal.sigpending()
            barrier.wait()
            for reader in readers:
                reader.join(1)
            events = list(contenders.values())
            seen["mixed event"] = events.count((sig, -2, 0, value)) == 1
            seen["mixed loser"] = events.count("EAGAIN") == 1
            seen["mixed consumed"] = poll(0)[0] == "EAGAIN"
            call(226, timer)
        os.close(fd)
    if isinstance(reserved, int):
        call(226, reserved)
    print(json.dumps(seen, sort_keys=True))


GUEST = inspect.getsource(observe_delivery) + "\nobserve_delivery()\n"


COUNTER = r"""
import ctypes, errno, os, signal, threading
lib = ctypes.CDLL(None, use_errno=True)
sig = signal.SIGUSR2
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
# The legacy fallback must preserve the entire sixth register.
assert lib.syscall(310, os.getpid(), 0, 0, 0, 0, ctypes.c_ulong(1 << 32)) == -1
assert ctypes.get_errno() == errno.EINVAL

def consume(count):
    for _ in range(count):
        assert signal.sigtimedwait([sig], 0) is None
        assert lib.syscall(234, os.getpid(), threading.get_native_id(), sig) == 0
        assert signal.sigtimedwait([sig], 0).si_signo == sig

consume(3)
workers = [threading.Thread(target=consume, args=(20,)) for _ in range(2)]
for worker in workers:
    worker.start()
for worker in workers:
    worker.join()
pid = os.fork()
if pid == 0:
    consume(4)
    os._exit(0)
assert os.waitpid(pid, 0) == (pid, 0)
bits = ctypes.c_ulong(1 << (sig - 1))
# Linux removes the event before copying out. EFAULT is not a
# successful receipt even though the queue becomes empty.
os.kill(os.getpid(), sig)
assert lib.syscall(128, ctypes.byref(bits), 1, (ctypes.c_long * 2)(), 8) == -1
assert ctypes.get_errno() == errno.EFAULT
assert signal.sigtimedwait([sig], 0) is None
fd = lib.syscall(289, -1, ctypes.byref(bits), 8, os.O_NONBLOCK)
assert fd >= 0
os.kill(os.getpid(), sig)
assert len(os.read(fd, 128)) == 128
os.close(fd)
"""


WORKER_WAIT = r"""
import threading
blocked = {signal.SIGUSR1, signal.SIGUSR2}
signal.pthread_sigmask(signal.SIG_SETMASK, blocked)
done = []
def worker():
    event = signal.sigwaitinfo([signal.SIGUSR2])
    done.append((event.si_signo, signal.pthread_sigmask(signal.SIG_BLOCK, [])))
t = threading.Thread(target=worker)
t.start()
barrier()
os.kill(os.getpid(), signal.SIGUSR2)
t.join()
assert done == [(signal.SIGUSR2, blocked)], done
os.write(1, b"worker received\n")
"""


CHILD_PIPE_COPIES = r"""
import ctypes, os, signal, sys
lib = ctypes.CDLL(None, use_errno=True)
signal.signal(signal.SIGCHLD, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGCHLD])

# Copy exactly once as a writer exits. A lost completion can turn a
# successful splice into EOF or tee the same input a second time.
for duplicate in (False, True):
    for step in range(int(sys.argv[1])):
        source, tx = os.pipe()
        sink, out = os.pipe()
        pid = os.fork()
        if not pid:
            assert os.write(tx, b"x") == 1
            os._exit(0)
        os.close(tx)
        if duplicate:
            n = lib.tee(source, out, 64, 0)
        else:
            n = os.splice(source, out, 64)
        assert os.waitpid(pid, 0) == (pid, 0)
        os.close(out)
        data = os.read(sink, 64)
        assert n == 1 and data == b"x", (duplicate, step, n, data)
        assert os.read(sink, 1) == b""
        assert os.read(source, 64) == (b"x" if duplicate else b"")
        os.close(source)
        os.close(sink)
"""


CHILD_PIPE_EXIT = r"""
import ctypes as c, os, signal, sys
lib = c.CDLL(None, use_errno=True)
signal.signal(signal.SIGCHLD, signal.SIG_DFL)
signal.pthread_sigmask(signal.SIG_UNBLOCK, [signal.SIGCHLD])


def current(nr, fd, byte):
    # Skip an empty vector and transfer exactly one byte at the
    # current position with preadv2 or pwritev2.
    vectors = (c.c_ulong * 4)(0, 0, c.addressof(byte), 1)
    return lib.syscall(nr, fd, vectors, 2, c.c_long(-1), 0, 0)


def send(mode, fd):
    if mode == "scalar":
        return os.write(fd, b"x")
    if mode == "vector":
        return os.writev(fd, [b"", b"x"])
    return current(328, fd, c.c_char(b"x"))


def receive(mode, fd):
    if mode == "scalar":
        return os.read(fd, 1)
    if mode == "vector":
        byte = bytearray(1)
        count = os.readv(fd, [bytearray(), byte])
        return bytes(byte[:count])
    byte = c.c_char()
    count = current(327, fd, byte)
    assert count in (0, 1), c.get_errno()
    return byte.value if count else b""


# SIGCHLD can arrive between a successful pipe transfer and the
# return to the guest. Reads must keep the byte. Writes must not
# be replayed if the kernel restarts an interrupted syscall.
for mode in ("scalar", "vector", "current"):
    for receiving in (True, False):
        for step in range(int(sys.argv[1])):
            rx, tx = os.pipe()
            if sys.argv[2:] == ["high"]:
                os.dup2(rx, 520)
                os.dup2(tx, 521)
                os.close(rx)
                os.close(tx)
                rx, tx = 520, 521
            pid = os.fork()
            if not pid:
                if receiving:
                    assert send(mode, tx) == 1
                os._exit(0)
            if not receiving:
                assert send(mode, tx) == 1
            os.close(tx)
            if receiving:
                data = receive(mode, rx)
            assert os.waitpid(pid, 0) == (pid, 0)
            if not receiving:
                data = os.read(rx, 64)
            assert data == b"x", (mode, receiving, step, data)
            assert os.read(rx, 1) == b""
            os.close(rx)
"""


GROUP_TARGETS = r"""
import ctypes as c, errno, os, signal
lib = c.CDLL(None, use_errno=True)
caller, uid = os.getpid(), os.getuid()
current = os.getpgrp()
assert current > 0
signals = (signal.SIGUSR1, signal.SIGUSR2)
signal.pthread_sigmask(signal.SIG_BLOCK, signals)


def member(group, expected):
    read, send = os.pipe()
    pid = os.fork()
    if not pid:
        if group is not None:
            os.setpgid(0, group)
        os.write(send, b"r")
        for sig in expected:
            info = signal.sigtimedwait(signals, 3)
            assert info and (info.si_signo, info.si_pid, info.si_uid) == (sig, caller, uid), info
            os.write(send, b"s")
        os._exit(0)
    os.close(send)
    assert os.read(read, 1) == b"r"
    return pid, read


def absent(group):
    assert group > 1 and group != current
    for signo in (0, 65):
        assert lib.syscall(62, -group, signo) == -1 and c.get_errno() == errno.ESRCH


lead, first = member(0, signals[:1])
peer, second = member(lead, signals)
other, third = member(None, signals[1:])
absent(peer)
absent(other)
os.kill(-lead, signals[0])
assert os.read(first, 1) == os.read(second, 1) == b"s"
assert os.waitpid(lead, 0) == (lead, 0)
# The original leader has disappeared, but its group still exists.
os.kill(-lead, 0)
os.kill(-lead, signals[1])
assert os.read(second, 1) == b"s"
assert os.waitpid(peer, 0) == (peer, 0)
absent(lead)
os.setpgid(other, 0)
os.kill(-other, signals[1])
assert os.read(third, 1) == b"s"
assert os.waitpid(other, 0) == (other, 0)
absent(other)
assert not signal.sigpending().intersection(signals)
"""


THREAD_POOL = r"""
import ctypes as c, errno, os, signal, sys, threading, time
lib = c.CDLL(None, use_errno=True)
pid = os.getpid()
sig = int(signal.SIGRTMIN) + 4
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])


def expect_error(code, *args):
    assert lib.syscall(*args) == -1 and c.get_errno() == code, c.get_errno()


def expect_gone(tid):
    for _ in range(100):
        if lib.syscall(234, pid, tid, 0) != 0:
            break
        time.sleep(.001)
    expect_error(errno.ESRCH, 234, pid, tid, 0)


def wave(base):
    gate = threading.Event()
    done = []
    registered = threading.Barrier(7)
    def receive(slot):
        assert lib.syscall(186) == threading.get_native_id()
        registered.wait(3)
        assert gate.wait(3)
        bits = c.c_ulong(1 << (sig - 1))
        info = (c.c_int * 32)()
        for seq in range(3):
            assert lib.syscall(128, c.byref(bits), info, (c.c_long * 2)(2, 0), 8) == sig
            assert info[2] == -1 and info[4] == pid and info[5] == os.getuid(), info[:7]
            assert info[6] == base + seq * 10 + slot, info[:7]
        done.append(slot)
    pool = [threading.Thread(target=receive, args=(i,)) for i in range(6)]
    for worker in pool:
        worker.start()
    tids = [worker.native_id for worker in pool]
    registered.wait(3)
    def send(seq):
        assert os.getpid() == pid
        for slot, tid in enumerate(tids):
            expect_error(errno.ESRCH, 234, pid + 99999, tid, 0)
            info = (c.c_int * 32)(sig, 0, 0, 0, pid, os.getuid(), base + seq * 10 + slot)
            expect_error(errno.EPERM, 297, pid, tid, sig, info)
            info[2] = -1
            assert lib.syscall(297, pid, tid, sig, info) == 0
    # The first valid send carries a queued payload, without a signal-zero warmup.
    send(0)
    for tid in tids:
        assert lib.syscall(234, pid, tid, 0) == 0
    sibling = threading.Thread(target=send, args=(1,))
    sibling.start()
    sibling.join()
    send(2)
    gate.set()
    for worker in pool:
        worker.join()
    assert sorted(done) == list(range(len(pool)))
    for tid in tids:
        expect_gone(tid)


if sys.argv[1] == "after":
    assert pid == int(sys.argv[2])
    for tid in sys.argv[3:]:
        expect_gone(int(tid))
    wave(300)
    print("received")
else:
    if sys.argv[1] == "nested":
        assert pid == 1
    wave(100)
    wave(200)
    # Exec from a worker while other active siblings still have routes.
    blocked = threading.Event()
    peers = [threading.Thread(target=blocked.wait, daemon=True) for _ in range(3)]
    for worker in peers:
        worker.start()
    tids = [worker.native_id for worker in peers]
    for tid in tids:
        assert lib.syscall(234, pid, tid, 0) == 0
    def replace():
        command = sys.orig_argv[sys.orig_argv.index("-c") + 1]
        os.execv(sys.executable, [sys.executable, "-ISB", "-c", command, "after", str(pid), *map(str, tids)])
    thread = threading.Thread(target=replace)
    thread.start()
    thread.join()
    raise AssertionError("worker exec returned")
"""


PROCESS_TARGETS = r"""
import ctypes as c, errno, os, signal, struct, sys, threading
lib = c.CDLL(None, use_errno=True)
thread_sig, shared_sig = signal.SIGUSR1, signal.SIGUSR2
private, shared = int(signal.SIGRTMIN) + 4, int(signal.SIGRTMIN) + 5
blocked = {thread_sig, shared_sig, private, shared}
signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
parent = os.getpid()
ready, ack = os.pipe()
start, go = os.pipe()
child = os.fork()

def expect(code, *args):
    assert lib.syscall(*args) == -1 and c.get_errno() == code, c.get_errno()

if not child:
    os.close(go)
    os.close(ready)
    gate = threading.Event()
    done = []
    def receive():
        assert gate.wait(4)
        assert signal.sigpending().intersection(blocked) == {thread_sig, private}
        for sig, value in [(thread_sig, 0)] + [(private, n) for n in range(41, 45)]:
            bits = c.c_ulong(1 << (sig - 1))
            info = (c.c_int * 32)()
            assert lib.syscall(128, c.byref(bits), info, (c.c_long * 2)(2, 0), 8) == sig
            assert info[2] == (-6 if value == 0 else -1)
            assert (info[4], info[5], info[6]) == (parent, os.getuid(), value), info[:7]
        assert not signal.sigpending().intersection(blocked)
        done.append(True)
    worker = threading.Thread(target=receive)
    worker.start()
    os.write(ack, struct.pack("I", worker.native_id))
    assert os.read(start, 1) == b"s"
    assert signal.sigpending().intersection(blocked) == {shared_sig, shared}
    bits = c.c_ulong(sum(1 << (sig - 1) for sig in blocked))
    fd = lib.syscall(289, -1, c.byref(bits), 8, os.O_NONBLOCK)
    assert fd >= 0
    for sig, value in [(shared_sig, 0)] + [(shared, n) for n in range(61, 65)]:
        record = os.read(fd, 128)
        assert struct.unpack_from("IiiII", record) == (sig, 0, -1 if value else 0, parent, os.getuid())
        assert struct.unpack_from("i", record, 44)[0] == value
    os.close(fd)
    assert not signal.sigpending().intersection(blocked)
    gate.set()
    worker.join()
    assert done == [True]
    os.set_inheritable(ack, True)
    os.execl(sys.executable, sys.executable, "-ISB", "-c", sys.argv[1], str(ack), str(parent))

os.close(ack)
os.close(start)
tid, = struct.unpack("I", os.read(ready, 4))
assert tid != child
assert lib.syscall(200, tid, 0) == 0
expect(errno.ESRCH, 234, parent, tid, 0)
for _ in range(16):
    assert lib.syscall(234, child, tid, 0) == 0
    assert lib.syscall(200, tid, 0) == 0
for _ in range(3):
    assert lib.syscall(200, tid, thread_sig) == 0
for n in range(41, 45):
    info = (c.c_int * 32)(private, 0, -1, 0, parent, os.getuid(), n)
    assert lib.syscall(297, child, tid, private, info) == 0
    expect(errno.ESRCH, 297, parent, tid, private, info)

for _ in range(3):
    os.kill(child, shared_sig)
for n in range(61, 65):
    info = (c.c_int * 32)(shared, 0, -1, 0, parent, os.getuid(), n)
    assert lib.syscall(129, child, shared, info) == 0
assert lib.syscall(234, child, tid, 0) == 0
os.write(go, b"s")
assert os.read(ready, 1) == b"e"
expect(errno.ESRCH, 234, child, tid, 0)
expect(errno.ESRCH, 200, tid, 0)
os.kill(child, shared_sig)
assert os.waitpid(child, 0) == (child, 0)
expect(errno.ESRCH, 62, child, 0)
os.close(ready)
os.close(go)
"""

PROCESS_TARGET_EXEC = r"""
import os, signal, sys
assert signal.SIGUSR2 in signal.pthread_sigmask(signal.SIG_BLOCK, [])
os.write(int(sys.argv[1]), b"e")
event = signal.sigtimedwait([signal.SIGUSR2], 3)
assert event and event.si_pid == int(sys.argv[2]) and event.si_uid == os.getuid()
"""


THREAD_TARGETS = r"""
import ctypes as c, errno, os, signal, threading, time
lib = c.CDLL(None, use_errno=True)
pid = os.getpid()
normal = signal.SIGUSR1
queued = int(signal.SIGRTMIN) + 3
signal.pthread_sigmask(signal.SIG_BLOCK, [normal, queued])

def expect(code, *args):
    assert lib.syscall(*args) == -1 and c.get_errno() == code, c.get_errno()

def receive(sig, code, value):
    bits = c.c_ulong(1 << (sig - 1))
    info = (c.c_int * 32)()
    assert lib.syscall(128, c.byref(bits), info, (c.c_long * 2)(2, 0), 8) == sig
    assert info[2] == code and info[4] == pid and info[5] == os.getuid(), info[:7]
    if value:
        assert info[6] == value, info[:7]

for turn in range(4):
    gate = threading.Event()
    done = []
    value = 700 + turn
    def worker():
        assert gate.wait(2)
        receive(normal, -6, 0)
        receive(queued, -1, value)
        done.append(True)

    t = threading.Thread(target=worker)
    t.start()
    tid = t.native_id
    for _ in range(32):
        assert lib.syscall(234, pid, tid, 0) == 0
    # A cached target never authorizes another group or a privileged
    # siginfo code. Neither a worker nor its route outlives the thread.
    expect(errno.ESRCH, 234, pid + 99999, tid, 0)
    event = (c.c_int * 32)(queued, 0, 0, 0, pid, os.getuid(), value)
    expect(errno.EPERM, 297, pid, tid, queued, event)
    assert lib.syscall(234, pid, tid, normal) == 0
    event[2] = -1
    assert lib.syscall(297, pid, tid, queued, event) == 0
    gate.set()
    t.join()
    assert done == [True]
    for _ in range(100):
        if lib.syscall(234, pid, tid, 0) != 0:
            break
        time.sleep(.001)
    expect(errno.ESRCH, 234, pid, tid, 0)
    expect(errno.ESRCH, 297, pid, tid, queued, event)
"""


SIGNAL_INSTALL = r"""
import ctypes as c, errno, os, signal, sys, threading
lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
Action = c.c_ulong * 4
Stack = c.c_ulong * 3
first = signal.SIGUSR1


def call(nr, *args, error=0):
    c.set_errno(0)
    rc = lib.syscall(nr, *args)
    assert (rc, c.get_errno()) == (-int(bool(error)), error), (nr, rc, c.get_errno())


def action():
    old = Action()
    call(13, first, None, old, 8)
    return old[:]


def stack():
    old = Stack()
    call(131, None, old)
    return old[:]


def cycle_stack():
    original = stack()
    area = c.create_string_buffer(65536)
    expected = [c.addressof(area), 0, len(area)]
    saved = Stack(*expected)
    call(131, saved, saved)
    assert saved[:] == original and stack() == expected
    call(131, Stack(1, 0, 1), None, error=errno.ENOMEM)
    assert stack() == expected
    call(131, saved, None)
    assert stack() == original


counts = []
signal.signal(first, lambda sig, frame: counts.append(sig))
before = action()
both = Action(1, 0, 0, (1 << 64)-1)
call(13, first, both, both, 8)
assert both[:] == before
installed = action()
assert installed == [1, 0, 0, 0xfffffffffffbfeff], installed
call(13, first, c.c_void_p(1), None, 8, error=errno.EFAULT)
assert action() == installed
call(13, first, both, c.c_void_p(1), 8, error=errno.EFAULT)
assert action() == before
os.kill(os.getpid(), first)
assert counts == [first]
cycle_stack()
success = []
def worker():
    cycle_stack()
    assert action() == before
    success.append(True)

job = threading.Thread(target=worker)
job.start()
job.join()
assert success == [True]
if sys.argv[1] == "stress":
    ticks = []
    signal.signal(signal.SIGALRM, lambda sig, frame: ticks.append(sig))
    signal.siginterrupt(signal.SIGALRM, True)
    update = Action(1, 0, 0, 0)
    disable = Stack(0, 2, 0)
    signal.setitimer(signal.ITIMER_REAL, .0003, .0003)
    try:
        for _ in range(256):
            call(13, signal.SIGUSR2, update, None, 8)
            call(131, disable, None)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
    assert set(ticks) <= {signal.SIGALRM}
"""


REGISTRATION_ROLLBACK = r"""
import ctypes as c, errno
lib = c.CDLL(None, use_errno=True)
seen = []
signal.signal(signal.SIGUSR1, lambda sig, frame: seen.append(sig))
area = c.create_string_buffer(65536)
Stack = c.c_ulong * 3
original = Stack(c.addressof(area), 0, len(area))
assert lib.sigaltstack(original, None) == 0
bad = c.c_void_p(1)
assert lib.syscall(13, signal.SIGUSR1, bad, None, 8) == -1 and c.get_errno() == errno.EFAULT
assert lib.syscall(131, bad, None) == -1 and c.get_errno() == errno.EFAULT
barrier()
actual = Stack()
assert lib.sigaltstack(None, actual) == 0 and actual[:] == original[:]
os.kill(os.getpid(), signal.SIGUSR1)
assert seen == [signal.SIGUSR1]
os.write(1, b'old handler and stack preserved\n')
"""


SIGNAL_POLL = r"""
import signal
guest = sys.argv[1:2] in (['guest'], ['notify'])
tracked = sys.argv[1:2] == ['guest']
first, second = int(signal.SIGUSR1), int(signal.SIGRTMIN) + 2
signal.pthread_sigmask(signal.SIG_BLOCK, {first, second})

def unexpected(signum, frame):
    raise AssertionError(f"blocked signal {signum} reached its handler")

if sys.argv[2:]:
    # An update that overlapped a sibling cannot become trustworthy
    # merely because that sibling later exited.
    mode = sys.argv[2]
    if mode in ("settled", "overlap"):
        hold = threading.Event()
        sibling = threading.Thread(target=hold.wait)
        sibling.start()
        try:
            if mode == "overlap":
                signal.signal(second, unexpected)
                tracked = False
        finally:
            hold.set()
            sibling.join()
        end = time.monotonic() + 5
        while lib.syscall(234, os.getpid(), sibling.native_id, 0) == 0:
            assert time.monotonic() < end
            time.sleep(.002)
        assert c.get_errno() == errno.ESRCH
    if mode == "reaped":
        old = os.fork()
        if not old:
            os._exit(0)
        assert os.waitpid(old, 0) == (old, 0)
    if mode != "overlap":
        signal.signal(second, unexpected)
    if mode == "reset":
        record = (word * 4)()
        assert call(13, second, 0, addr(record), 8) == 0
        record[1] |= 0x80000000  # SA_RESETHAND
        assert call(13, second, addr(record), 0, 8) == 0
        tracked = False

def selector(fd, sig):
    mask = word(1 << (sig - 1))
    return call(289, fd, addr(mask), 8, os.O_CLOEXEC | os.O_NONBLOCK)

fd = selector(-1, first)
alias = os.dup(fd)

def receive(sig):
    packet = os.read(fd, 128)
    assert len(packet) == 128
    number, pid = struct.unpack_from("<I8xI", packet)
    assert (number, pid) == (sig, os.getpid()), (number, pid)
    return struct.unpack_from("<i", packet, 44)[0]

def exercise(child):
    context = setup()
    ring = Ring(4)
    counter = os.eventfd(0, os.EFD_NONBLOCK)
    events = select.POLLIN | select.POLLRDNORM

    def observe():
        requests = [block(target, 5, events, tag=8+i, flags=1, resfd=counter)
                    for i, target in enumerate((fd, alias))]
        assert submit(context, *requests) == 2
        assert sorted(get(context, 2)) == [
            (8+i, addr(item), select.POLLIN, 0) for i, item in enumerate(requests)]
        assert os.eventfd_read(counter) == 2
        for i, target in enumerate((alias, fd)):
            ring.push(6, 21+i, fd=target, op_flags=events)
        assert ring.submit(2, minimum=2) == 2
        assert sorted([ring.pop(), ring.pop()]) == [(21, 1, 0), (22, 1, 0)]

    def unavailable(flags=select.POLLIN):
        if not guest:
            return
        item = block(alias, 5, flags)
        submit(context, item, error=errno.EOPNOTSUPP)
        assert get(context, 0, timeout=(0, 0)) == []
        ring.push(6, 42, fd=fd, op_flags=flags)
        assert ring.submit(1, minimum=1) == 1
        assert ring.pop() == (42, -errno.EOPNOTSUPP, 0)

    if child:
        # The description is inherited. The parent's queue is not.
        unavailable()
        os.kill(os.getpid(), first)
    observe()
    unavailable(select.POLLPRI)
    if guest:
        ring.push(6, 43, fd=fd, length=1, op_flags=select.POLLIN)
        assert ring.submit(1, minimum=1) == 1
        assert ring.pop() == (43, -errno.EOPNOTSUPP, 0)
    receive(first)
    unavailable()
    signal.pthread_kill(threading.get_ident(), first)
    observe()
    receive(first)
    if not child:
        for value in (117, 121):
            assert lib.sigqueue(os.getpid(), second, word(value)) == 0
        unavailable()
        assert selector(alias, second) == alias
        observe()
        assert receive(second) == 117
        observe()
        assert receive(second) == 121
        unavailable()
        # Two aliases and both poll APIs must observe the issuing thread.
        # Leave a private notification queued to the worker throughout
        # the parent checks. Neither poll consumes a notification.
        def private_ready():
            if tracked or not guest:
                observe()
            else:
                unavailable()

        started = threading.Event()
        work = threading.Event()
        done = threading.Event()
        released = threading.Event()
        result = []
        def other():
            started.set()
            try:
                assert work.wait(5)
                private_ready()
                receive(second)
                private_ready()
                receive(second)
                unavailable()
                result.append(True)
            finally:
                done.set()
                released.wait(5)
        worker = threading.Thread(target=other)
        worker.start()
        try:
            assert started.wait(3)
            os.kill(os.getpid(), second)
            unavailable()
            receive(second)
            for _ in range(2):
                signal.pthread_kill(worker.ident, second)
            unavailable()
            signal.pthread_kill(threading.get_ident(), second)
            assert selector(alias, first) == alias
            unavailable()
            assert selector(fd, second) == fd
            private_ready()
            receive(second)
            unavailable()
            work.set()
            assert done.wait(5) and result == [True]
            # A changed shared action, even if set to its old value,
            # prevents virtual readiness while a sibling can change it.
            signal.signal(second, signal.SIG_DFL)
            signal.pthread_kill(threading.get_ident(), second)
            unavailable()
            receive(second)
        finally:
            work.set()
            released.set()
            worker.join()
    call(207, context)
    os.close(counter)
    ring.close()

os.kill(os.getpid(), first)
child = os.fork()
if not child:
    exercise(True)
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
exercise(False)
os.close(alias)
os.close(fd)
"""


IMMEDIATE_MASK = r"""
import signal
guest = sys.argv[1:] == ["guest"]
extra = int(signal.SIGUSR2)
blocked = int(signal.SIGRTMAX)
signal.pthread_sigmask(signal.SIG_BLOCK, {blocked})
signal.pthread_sigmask(signal.SIG_UNBLOCK, {extra})

def current():
    out = word()
    assert call(14, 0, 0, addr(out), 8) == 0
    return out.value

def exercise():
    old = current()
    requested = word(old | (1 << (extra-1)) | (1 << 8) | (1 << 18))
    short = (word * 2)()
    later = (word * 2)(2, 0)
    argument = (word * 3)(addr(requested), 8, addr(short))
    events = (word * 8)()
    ctx = setup()
    ring = Ring(4)
    fd = os.eventfd(1, os.EFD_NONBLOCK)
    signal.pthread_kill(threading.get_ident(), blocked)
    try:
        # No sleep is required for an empty poll or a full batch.
        assert call(333, ctx, 0, 2, addr(events), 0, addr(argument)) == 0
        assert call(333, ctx, 1, 2, addr(events), addr(short), addr(argument)) == 0
        call(426, ring.fd, 0, 1, 9, addr(argument), 24, error=errno.ETIME)
        assert current() == old and blocked in signal.sigpending()
        op = block(fd, 5, select.POLLIN)
        assert submit(ctx, op) == 1
        if guest:
            # Output failure keeps the queued event. An unmet minimum
            # with a future timeout must never park a changed mask.
            call(333, ctx, 1, 2, 1, 0, addr(argument), error=errno.EFAULT)
            call(333, ctx, 2, 2, addr(events), addr(later), addr(argument), error=errno.EOPNOTSUPP)
        assert call(333, ctx, 1, 2, addr(events), addr(later), addr(argument)) == 1
        assert events[:4] == [7, addr(op), select.POLLIN, 0]
        assert submit(ctx, op) == 1
        assert call(333, ctx, 2, 2, addr(events), addr(short), addr(argument)) == 1
        assert events[:4] == [7, addr(op), select.POLLIN, 0]
        ring.push(0, 92)
        assert ring.submit(1) == 1
        assert call(426, ring.fd, 0, 2, 9, addr(argument), 24) == 0
        assert ring.pop() == (92, 0, 0)
        if guest:
            argument[2] = addr(later)
            call(426, ring.fd, 0, 1, 9, addr(argument), 24, error=errno.EOPNOTSUPP)
            call(426, ring.fd, 0, 1, 1, addr(requested), 8, error=errno.EOPNOTSUPP)
            # Unblocking even one signal is never equivalent to a poll.
            argument[2] = addr(short)
            requested.value &= ~(1 << (blocked-1))
            call(333, ctx, 0, 1, addr(events), 0, addr(argument), error=errno.EOPNOTSUPP)
            call(426, ring.fd, 0, 1, 9, addr(argument), 24, error=errno.EOPNOTSUPP)
        assert current() == old and blocked in signal.sigpending()
        assert signal.sigwait({blocked}) == blocked
    finally:
        call(207, ctx)
        os.close(fd)
        ring.close()

exercise()
done = []
def worker():
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})
    exercise()
    done.append(True)
job = threading.Thread(target=worker)
job.start()
job.join()
assert done == [True]
"""


EXPLICIT_MASK = r"""
import signal
guest = sys.argv[1:] == ['guest']
high = int(signal.SIGRTMAX)
first = int(signal.SIGUSR1)
signal.pthread_sigmask(signal.SIG_BLOCK, {first, high, signal.SIGURG})
def current():
    out = word()
    assert call(14, 0, 0, addr(out), 8) == 0
    return out.value

def exercise(worker):
    before = current()
    assert before & (1 << (high - 1))
    assert bool(before & (1 << (first - 1))) != worker
    # SIGSTOP and SIGKILL are always excluded.
    same = word(before | (1 << 18) | (1 << 8))
    changed = word(before & ~(1 << (signal.SIGURG - 1)))
    immediate = (word * 2)()
    pair = (word * 3)(addr(same), 8, addr(immediate))
    context = setup()
    item = (word * 4)()
    event = os.eventfd(0)
    ring = Ring(4)
    signal.pthread_kill(threading.get_ident(), high)
    try:
        def aio(error=None):
            return call(333, context, 1, 1, addr(item), addr(immediate), addr(pair), error=error)

        def extended(error=None):
            return call(426, ring.fd, 0, 1, 9, addr(pair), 24, error=error)

        assert aio() == 0
        extended(errno.ETIME)
        limits = [(1, 8, errno.EFAULT), (addr(same), 4, errno.EINVAL),
                  (1, 4, errno.EINVAL)]
        if guest:
            limits.append((addr(changed), 8, errno.EOPNOTSUPP))
        for pointer, size, error in limits:
            pair[0], pair[1] = pointer, size
            aio(error)
            extended(error)
            call(426, ring.fd, 0, 1, 1, pointer, size, error=error)
            # A call without a wait, or with enough completions, never
            # installs a temporary mask. Even a bad pointer is unused.
            assert call(426, ring.fd, 1, 0, 0, pointer, size) == 0
            assert call(426, ring.fd, 0, 0, 1, pointer, size) == 0
            ring.push(0, 12)
            assert ring.submit(1) == 1
            assert call(426, ring.fd, 0, 1, 1, pointer, size) == 0
            assert extended() == 0
            assert ring.pop() == (12, 0, 0)
        pair[0], pair[1] = addr(same), 8
        delay = (word * 2)(3, 0)
        pair[2] = addr(delay)
        # Actual waits on eventfd prove the caller can still sleep,
        # with its thread-directed realtime signal remaining pending.
        for api in ("aio", "basic", "extended"):
            if api == "aio":
                op = block(event, 5, select.POLLIN)
                assert submit(context, op) == 1
            else:
                ring.push(6, 22, fd=event, op_flags=select.POLLIN)
                assert ring.submit(1) == 1
            def wake():
                time.sleep(.03)
                os.eventfd_write(event, 1)
            writer = threading.Thread(target=wake)
            writer.start()
            if api == "aio":
                assert call(333, context, 1, 1, addr(item), addr(delay), addr(pair)) == 1
                assert list(item) == [7, addr(op), select.POLLIN, 0]
            else:
                if api == "basic":
                    assert call(426, ring.fd, 0, 1, 1, addr(same), 8) == 0
                else:
                    assert extended() == 0
                assert ring.pop() == (22, 1, 0)
            writer.join()
            assert os.eventfd_read(event) == 1
            assert current() == before and high in signal.sigpending()
        assert signal.sigwait({high}) == high
    finally:
        os.close(event)
        call(207, context)
        ring.close()

exercise(False)
done = []
def sibling():
    signal.pthread_sigmask(signal.SIG_UNBLOCK, {first})
    exercise(True)
    done.append(True)
t = threading.Thread(target=sibling)
t.start()
t.join()
assert done == [True]
assert current() & (1 << (first - 1))
"""


SIGNAL_RECORDS = r"""
import ctypes as c, errno, mmap, os, signal, sys, threading
lib = c.CDLL(None, use_errno=True)
Action = c.c_uint64 * 4
target = signal.SIGUSR2
all_bits = 2**64 - 1
allowed = all_bits & ~((1 << (signal.SIGKILL - 1)) | (1 << (signal.SIGSTOP - 1)))


def change(data, old=None, number=target):
    assert lib.syscall(13, number, data, old, 8) == 0, c.get_errno()


def current(number=target):
    output = Action()
    change(None, output, number)
    return output


def record(flags, offset=0):
    area = mmap.mmap(-1, mmap.PAGESIZE * 2, flags=flags | mmap.MAP_ANONYMOUS,
                     prot=mmap.PROT_READ | mmap.PROT_WRITE)
    contents = Action.from_buffer(area, offset)
    contents[:] = [1, 0x10000004, 0, all_bits]
    return contents


private = record(mmap.MAP_PRIVATE, mmap.PAGESIZE - 16)
expected = [1, 0x10000004, 0, allowed]
change(private, private)
assert private[0] == signal.SIG_DFL
assert current()[:] == expected
private[:] = [0, 0, 0, 0]
assert current()[:] == expected

if sys.argv[1] != "family":
    if sys.argv[1] in ("shared", "shared-output", "failed-output"):
        candidate = record(mmap.MAP_SHARED)
        change(candidate)
        candidate[:] = [0, 0, 0, 0]
    if sys.argv[1] == "oneshot":
        candidate = record(mmap.MAP_PRIVATE)
        candidate[1] |= 0x80000000
        expected[1] |= 0x80000000
        change(candidate)
    if sys.argv[1] == "fault":
        assert lib.syscall(13, target, c.c_void_p(1), None, 8) == -1 and c.get_errno() == errno.EFAULT
    if sys.argv[1] == "copy":
        assert lib.syscall(13, target, private, c.c_void_p(1), 8) == -1 and c.get_errno() == errno.EFAULT
        expected = [0, 0, 0, 0]
    for _ in range(int(sys.argv[2])):
        if sys.argv[1] == "shared-output":
            change(None, candidate)
            assert candidate[:] == expected
            candidate[:] = [0, 0, 0, 0]
        elif sys.argv[1] == "failed-output":
            assert lib.syscall(13, target, None, c.c_void_p(1), 8) == -1 and c.get_errno() == errno.EFAULT
        else:
            assert current()[:] == expected
    sys.exit(0)

# An interrupted signal-handler frame may update an action itself.
seen = []
def caught(signum, frame):
    seen.append(signum)
    change(private)

signal.signal(signal.SIGUSR1, caught)
installed = current(signal.SIGUSR1)
change(installed, number=signal.SIGUSR1)
assert current(signal.SIGUSR1)[:] == installed[:]
os.kill(os.getpid(), signal.SIGUSR1)
assert seen == [signal.SIGUSR1] and current()[:] == [0, 0, 0, 0]
# A one-shot handler resets on delivery without another setter.
installed[1] |= 0x80000000
change(installed, number=signal.SIGUSR1)
os.kill(os.getpid(), signal.SIGUSR1)
assert len(seen) == 2 and current(signal.SIGUSR1)[0] == signal.SIG_DFL

private[:] = expected
change(private)
child = os.fork()
if not child:
    assert current()[:] == expected
    change(Action())
    assert current()[:] == [0, 0, 0, 0]
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
assert current()[:] == expected
def update():
    assert current()[:] == expected
    change(Action())

w = threading.Thread(target=update)
w.start()
w.join()
assert current()[:] == [0, 0, 0, 0]

# Ignore survives exec while flags, restorer and mask are reset.
change(private)
os.execl(sys.executable, sys.executable, "-ISB", "-c", '''
import ctypes as c, signal
after = (c.c_uint64 * 4)()
assert c.CDLL(None).syscall(13, signal.SIGUSR2, None, after, 8) == 0
assert after[:] == [1, 0, 0, 0], after[:]
''')
"""
