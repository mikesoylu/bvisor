"""Process-local POSIX timer deadlines, ownership and signal delivery."""


def with_host_disarm(program):
    """Match the host's timer_gettime after disarm across Linux backports."""
    import ctypes as c
    import struct

    lib = c.CDLL(None, use_errno=True)
    event = struct.pack("Qii", 0, 0, 1).ljust(64, b"\0")
    timer = c.c_int(-1)
    spec = c.c_long * 4
    assert lib.syscall(222, 1, event, c.byref(timer)) == 0
    try:
        assert lib.syscall(223, timer, 0, spec(0, 0, 60, 0), 0) == 0
        assert lib.syscall(223, timer, 0, spec(), 0) == 0
        result = spec()
        assert lib.syscall(224, timer, result) == 0
        return f"keep_expiry = {any(result[2:])}\n" + r"""
def disarmed(value, seconds):
    assert value[:2] == [0, 0], value[:]
    if keep_expiry:
        assert seconds - 15 <= value[2] <= seconds, value[:]
    else:
        assert value[2:] == [0, 0], value[:]
""" + program
    finally:
        assert lib.syscall(226, timer) == 0


GUEST = r"""
import ctypes as c, errno, os, signal, struct, threading, time
lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
ns = 10**9
Spec = c.c_long * 4
none = struct.pack("Qiii", 15, 0, 1, 0).ljust(64, b"\0")


def call(nr, *args, error=0):
    c.set_errno(0)
    result = lib.syscall(nr, *args)
    if error:
        assert result == -1 and c.get_errno() == error, (nr, result, c.get_errno())
    else:
        assert result == 0, (nr, result, c.get_errno())


def create(clock, event=none):
    timer = c.c_int(-1)
    call(222, clock, event, c.byref(timer))
    assert timer.value >= 0
    return timer.value


def value(spec):
    return spec[2]*ns+spec[3], spec[0]*ns+spec[1]


def setting(delay, period=0):
    return Spec(*divmod(period, ns), *divmod(delay, ns))


def state(timer):
    out = Spec()
    call(224, timer, out)
    return value(out)


def deleted(timer):
    call(224, timer, Spec(), error=errno.EINVAL)
    call(224, timer, 0, error=errno.EINVAL)
    call(225, timer, error=errno.EINVAL)
    call(226, timer, error=errno.EINVAL)


deleted(-1)
deleted(123456)
for missing in (-1, 123456):
    call(223, missing, 0, 0, 0, error=errno.EINVAL)
    call(223, missing, 0, 1, 0, error=errno.EFAULT)
    call(223, missing, 0, setting(1), 1, error=errno.EINVAL)
for bad_clock in (2, 3, 8, 9):
    call(222, bad_clock, none, c.byref(c.c_int()), error=errno.EPERM)
for clock in (0, 1, 7, 11):
    timer = create(clock)
    assert state(timer) == (0, 0)
    call(225, timer)
    call(224, timer, 0, error=errno.EFAULT)
    call(223, timer, 0, 0, 0, error=errno.EINVAL)
    call(223, timer, 0, 1, 0, error=errno.EFAULT)
    for bad in (Spec(0, ns, 0, 1), Spec(0, 0, -1, 0), Spec(0, 0, 1, -1)):
        call(223, timer, 0, bad, 0, error=errno.EINVAL)
    assert state(timer) == (0, 0)
    period = 11*ns + 157
    old = Spec(-1, -1, -1, -1)
    call(223, timer, 0, setting(60*ns, period), old)
    assert value(old) == (0, 0)
    left, interval = state(c.c_long(timer + 2**32))
    assert 50*ns < left <= 60*ns and interval == period
    call(223, timer, 0, setting(30*ns), 1, error=errno.EFAULT)
    left, interval = state(timer)
    assert 20*ns < left <= 30*ns and interval == 0
    now = time.clock_gettime_ns(clock)
    deadline = now - 2*period - ns
    both = setting(deadline, period)
    call(223, timer, 1, both, both)
    left, interval = value(both)
    assert 20*ns < left <= 30*ns and interval == 0
    before = time.clock_gettime_ns(clock)
    left, interval = state(timer)
    after = time.clock_gettime_ns(clock)
    assert 0 < left <= period and interval == period
    assert before+left-1000000 <= deadline+3*period <= after+left+1000000
    call(225, timer)
    call(223, timer, 0, setting(1), 0)
    time.sleep(.001)
    assert state(timer) == (0, 0)
    call(223, timer, 0, setting(0, period), 0)
    assert state(timer) == (0, 0)
    # Some Linux kernels retain the last sampled expiry on disarm.
    # Reading a periodic timer can advance that expiry even when
    # the output copy fails. Newer backports clear it on disarm.
    for action in ("unsampled", "overrun", "get", "alias", "bad_get", "bad_old"):
        deadline = time.clock_gettime_ns(clock) - 2*period - ns
        call(223, timer, 1, setting(deadline, period), 0)
        zero = setting(0, period)
        if action == "get":
            left, interval = state(timer)
            assert 0 < left <= period and interval == period
        if action == "overrun":
            call(225, timer)
        if action == "bad_get":
            call(224, timer, 0, error=errno.EFAULT)
        if action == "alias":
            call(223, timer, 0, zero, zero)
            left, interval = value(zero)
            assert 0 < left <= period and interval == period
        elif action == "bad_old":
            call(223, timer, 0, zero, 1, error=errno.EFAULT)
        else:
            call(223, timer, 0, zero, 0)
        left, interval = state(timer)
        assert interval == 0
        if not keep_expiry or action in ("unsampled", "overrun"):
            assert left == 0, (action, left)
        else:
            assert 5*ns < left <= period, (action, left)
        call(223, timer, 0, setting(0), old)
        saved, interval = value(old)
        assert interval == 0 and 0 <= saved <= left
        call(223, timer, 0, setting(30*ns), old)
        rearmed, interval = value(old)
        assert interval == 0 and 0 <= rearmed <= saved
        assert bool(rearmed) == bool(left)
    call(226, timer)
    deleted(timer)

# A thread shares its process timer IDs. A child, including a child
# which uses the same numeric ID, gets an independent table.
parent = create(1)
call(223, parent, 0, setting(20*ns), 0)
observed = []
def worker():
    observed.append(state(parent))
    call(223, parent, 0, setting(40*ns), 0)

thread = threading.Thread(target=worker)
thread.start()
thread.join()
assert observed and 0 < observed[0][0] <= 20*ns
assert 30*ns < state(parent)[0] <= 40*ns
child = os.fork()
if not child:
    deleted(parent)
    own = create(1)
    call(223, own, 0, setting(60*ns), 0)
    assert 50*ns < state(own)[0] <= 60*ns
    # The new program starts without any POSIX timers.
    os.execv("/usr/bin/python3", ["python3", "-ISB", "-c",
             "import ctypes as c; lib=c.CDLL(None,use_errno=True); "
             f"assert lib.syscall(225,{own})==-1 and c.get_errno()==22"])
assert os.waitpid(child, 0) == (child, 0)
assert 20*ns < state(parent)[0] <= 40*ns
call(226, parent)
deleted(parent)

# One thread can create an ID while another is still deleting one.
# Each worker owns one live timer, all sharing the same group table.
start = threading.Barrier(3)
finished = []
def churn(period):
    timer = create(1)
    for _ in range(12):
        start.wait(timeout=3)
        call(223, timer, 0, setting(60*ns, period), 0)
        left, interval = state(timer)
        assert 40*ns < left <= 60*ns and interval == period
        call(225, timer)
        call(226, timer)
        call(224, timer, Spec(), error=errno.EINVAL)
        timer = create(1)
    call(226, timer)
    finished.append(period)

threads = [threading.Thread(target=churn, args=(i,)) for i in (21, 22, 23)]
for worker in threads:
    worker.start()
for worker in threads:
    worker.join()
assert sorted(finished) == [21, 22, 23]
assert not open("/proc/self/timers").read()

# An actual signal timer must deliver the kernel's SI_TIMER payload.
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
event = struct.pack("Qiii", 123, sig, 0, 0).ljust(64, b"\0")
loud = create(1, event)
# Disarming an idle timer still validates both timespecs. A fault
# writing the previous setting leaves the timer disarmed.
call(223, loud, 0, Spec(-1, 0, 0, 0), 0, error=errno.EINVAL)
call(223, loud, 0, Spec(0, ns, 0, 0), 0, error=errno.EINVAL)
call(223, loud, 0, 1, 0, error=errno.EFAULT)
call(223, loud, 0, Spec(), 1, error=errno.EFAULT)
for flags in (0, 1):
    same = Spec(2, 7, 0, 0)
    call(223, loud, flags, same, same)
    assert list(same) == [0, 0, 0, 0]
assert state(loud) == (0, 0)
call(225, loud)
call(223, loud, 0, setting(1000000), 0)
info = signal.sigtimedwait([sig], 2)
assert info is not None and info.si_code == -2 and info.si_status == 123, info
call(225, loud)
assert state(loud) == (0, 0)
call(226, loud)
deleted(loud)
assert not open("/proc/self/timers").read()

# Native active periodic timers preserve queued overruns and the
# last-delivered count across repeated reads. Use the raw ABI because
# Python's sigwaitinfo wrapper omits the timer fields.
periodic = create(1, event)
call(223, periodic, 0, setting(1000000, 1000000), 0)
time.sleep(.045)
raw = (c.c_int * 32)()
mask = c.c_uint64(1 << (sig - 1))
timeout = (c.c_long * 2)(3, 0)
assert lib.syscall(128, c.byref(mask), raw, timeout, 8) == sig
assert (raw[0], raw[2], raw[4], raw[6]) == (sig, -2, periodic, 123), raw[:]
assert raw[5] > 0
for _ in range(8):
    assert lib.syscall(225, periodic) == raw[5]
    remaining, interval = state(periodic)
    assert remaining > 0 and interval == 1000000
call(226, periodic)
deleted(periodic)
assert not open("/proc/self/timers").read()

# Results can cross a page boundary. A read-only second page makes
# the destination invalid. The timer itself must remain unchanged.
import mmap
protected = mmap.mmap(-1, 8192, flags=mmap.MAP_PRIVATE, prot=3)
ptr = c.addressof(c.c_char.from_buffer(protected))
crossing = c.c_void_p(ptr+4080)
quiet = create(1)
call(223, quiet, 0, setting(60*ns, 17), 0)
call(224, quiet, crossing)
left, interval = value(Spec.from_address(crossing.value))
assert 40*ns < left <= 60*ns and interval == 17
assert lib.mprotect(c.c_void_p(ptr+4096), 4096, 1) == 0
call(224, quiet, crossing, error=errno.EFAULT)
call(224, quiet, c.c_void_p(ptr+4100), error=errno.EFAULT)
assert lib.mprotect(c.c_void_p(ptr+4096), 4096, 3) == 0
call(224, quiet, crossing)
left, interval = value(Spec.from_address(crossing.value))
assert 40*ns < left <= 60*ns and interval == 17
call(226, quiet)
protected.close()

# A nonzero CPU sleep waits in the caller. A real-time interval signal
# must interrupt it and preserve the remaining CPU duration.
events = []
previous = signal.signal(signal.SIGALRM, lambda n, frame: events.append(n))
rest = (c.c_long * 2)()
signal.setitimer(signal.ITIMER_REAL, .04, .04)
try:
    call(230, -6, 0, (c.c_long * 2)(10, 0), rest, error=errno.EINTR)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
    signal.signal(signal.SIGALRM, previous)
assert events and rest[0] >= 9 and 0 <= rest[1] < 10**9, rest[:]
"""


INTERVALS = r"""
import ctypes as c, errno, os, signal, sys, threading

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
Value = c.c_long * 4
seen = []
signal.signal(signal.SIGALRM, lambda sig, frame: seen.append(sig))
signal.siginterrupt(signal.SIGALRM, True)


def change(which, new, old=None, error=0):
    c.set_errno(0)
    result = lib.syscall(38, which, new, old)
    assert (result, c.get_errno()) == (-int(bool(error)), error), (result, c.get_errno())


assert signal.alarm(30) == 0
bad = c.c_void_p(1)
change(0, bad, error=errno.EFAULT)
change(0, Value(0, 0, 2, 1000000), error=errno.EINVAL)
change(3, Value(), error=errno.EINVAL)
left, period = signal.getitimer(signal.ITIMER_REAL)
assert 15 < left <= 30 and not period
# Linux commits before the old-value copy, even on EFAULT.
change(0, Value(6, 1, 40, 0), bad, errno.EFAULT)
left, period = signal.getitimer(signal.ITIMER_REAL)
assert 30 < left <= 40 and abs(period - 6.000001) < 1e-7, (left, period)
child = os.fork()
if child == 0:
    os._exit(int(signal.getitimer(signal.ITIMER_REAL) != (0, 0)))
assert os.waitpid(child, 0) == (child, 0)
results = []
def worker():
    results.append(signal.alarm(0))
    results.append(signal.getitimer(signal.ITIMER_REAL))

job = threading.Thread(target=worker)
job.start()
job.join()
assert 25 < results[0] <= 40 and results[1] == (0, 0), results
for which in (0, 1, 2):
    change(which, Value(1, 0, 60, 0))
    before = Value()
    change(which, None, before)
    assert before[2] > 40 and before[0] >= 1, before[:]
    assert signal.getitimer(which) == (0, 0)

for _ in range(int(sys.argv[1])):
    # The initial expiration can occur between the entry and commit
    # of the disarm syscall. Linux must still execute that syscall.
    signal.setitimer(signal.ITIMER_REAL, .00001, .005)
    signal.setitimer(signal.ITIMER_REAL, 0)
    assert signal.getitimer(signal.ITIMER_REAL) == (0, 0)
assert set(seen) <= {signal.SIGALRM}
"""


INTERVAL_ROLLBACK = r"""
import ctypes as c, errno
lib = c.CDLL(None, use_errno=True)
signal.signal(signal.SIGALRM, lambda sig, frame: None)
assert signal.alarm(60) == 0
bad = c.c_void_p(1)
assert lib.syscall(38, 0, bad, None) == -1 and c.get_errno() == errno.EFAULT
barrier()
assert 30 < signal.alarm(0) <= 60
assert signal.getitimer(0) == (0, 0)
os.write(1, b'old interval preserved\n')
"""


COUNTER = r"""
import ctypes as c, struct, sys
lib = c.CDLL(None)
event = struct.pack("Qiii", 0, 0, 1, 0).ljust(64, b"\0")
timer = c.c_int(-1)
# A long-running service can recycle many IDs while keeping only
# one timer active. The table limit applies to simultaneous records.
for _ in range(130):
    assert lib.syscall(222, 1, event, c.byref(timer)) == 0
    assert lib.syscall(226, timer) == 0
assert lib.syscall(222, 1, event, c.byref(timer)) == 0
before = (c.c_long * 4)()
new = (c.c_long * 4)(0, 0, 100, 0)
idle = c.c_int(-1)
assert lib.syscall(222, 1, c.c_void_p(), c.byref(idle)) == 0
off = (c.c_long * 4)(1, 0, 0, 0)
for _ in range(int(sys.argv[1])):
    assert lib.syscall(223, idle, 1, off, before) == 0 and not any(before)
    assert lib.syscall(223, timer, 0, new, 0) == 0
    assert lib.syscall(224, timer, before) == 0 and 0 < before[2] <= 100
    assert lib.syscall(225, timer) == 0
assert lib.syscall(226, idle) == 0
assert lib.syscall(223, timer, 0, new, 0) == 0
assert lib.syscall(223, timer, 0, (c.c_long * 4)(), 0) == 0
assert lib.syscall(224, timer, before) == 0
disarmed(before, 100)
assert lib.syscall(223, timer, 0, new, before) == 0
disarmed(before, 100)
assert lib.syscall(226, timer) == 0
"""


POLICY = r"""
import ctypes as c, errno, struct
lib = c.CDLL(None, use_errno=True)
event = struct.pack("Qiii", 0, 0, 1, 0).ljust(64, b"\0")
timer = c.c_int(-1)
spec = (c.c_long * 4)(0, 0, 100, 0)
assert lib.syscall(222, 1, event, c.byref(timer)) == 0
assert lib.syscall(223, timer, 0, spec, 0) == 0
for nr in (37, 38, 224, 225, 226):
    assert lib.syscall(nr, timer, spec) == -1 and c.get_errno() == errno.EACCES
before = (c.c_long * 4)()
assert lib.syscall(223, timer, 0, spec, before) == 0 and before[2] > 0
"""


RESTORED = r"""
import ctypes as c, struct
lib = c.CDLL(None)
event = struct.pack("Qiii", 0, 0, 1, 0).ljust(64, b"\0")
Spec = c.c_long * 4

def arm(seconds):
    timer = c.c_int(-1)
    assert lib.syscall(222, 1, event, c.byref(timer)) == 0
    assert lib.syscall(223, timer, 0, Spec(7, 19, seconds, 0), 0) == 0
    return timer.value

def check(timer, seconds):
    spec = Spec()
    assert lib.syscall(223, timer, 0, Spec(), spec) == 0
    assert spec[0:2] == [7, 19] and seconds-15 <= spec[2] <= seconds, spec[:]
    assert lib.syscall(224, timer, spec) == 0
    disarmed(spec, seconds)
    assert lib.syscall(225, timer) == 0
    assert lib.syscall(226, timer) == 0

parent = arm(90)
stopped = arm(180)
assert lib.syscall(223, stopped, 0, Spec(), 0) == 0
child = os.fork()
if not child:
    mine = arm(60)
    assert mine == parent
    barrier()
    check(mine, 60)
    check(arm(80), 80)
    os._exit(23)
assert os.waitpid(child, 0) == (child, 23 << 8)
check(parent, 90)
before = Spec()
assert lib.syscall(224, stopped, before) == 0
disarmed(before, 180)
assert lib.syscall(223, stopped, 0, Spec(0, 0, 90, 0), before) == 0
disarmed(before, 180)
assert lib.syscall(226, stopped) == 0
check(arm(100), 100)
os.write(1, b"restored timer groups\n")
"""



RESTORED_SIGNALS = r"""
# The pending timer has already expired at replay. The other one-shot
# stays armed. Both report zero overruns until the guest changes them.
pending = arm(10, False)
event = struct.pack("Qiii", 0x54ab, 12, 0, 0).ljust(64, b"\0")
active = c.c_int(-1)
assert lib.syscall(222, 1, event, c.byref(active)) == 0
Spec = c.c_long * 4
assert lib.syscall(223, active, 0, Spec(0, 0, 60, 0), 0) == 0
barrier()
for _ in range(48):
    spec = Spec(1, 2, 3, 4)
    assert lib.syscall(224, pending, spec) == 0 and not any(spec)
    assert lib.syscall(225, pending) == 0
    assert lib.syscall(225, active) == 0
spec = Spec()
assert lib.syscall(224, active, spec) == 0 and 30 < spec[2] <= 60, spec[:]
verify(10, pending)
# A native timer_settime invalidates the sealed one-shot knowledge.
assert lib.syscall(223, active, 0, Spec(0, 1000000, 0, 1), 0) == 0
time.sleep(.045)
mask = c.c_ulong(1 << 11)
info = c.create_string_buffer(128)
assert lib.syscall(128, c.byref(mask), info, (c.c_long * 2)(1, 0), 8) == 12, c.get_errno()
sig, error, code, timer, over, value = struct.unpack_from("iii4xiiQ", info.raw)
assert (sig, error, code, timer, value) == (12, 0, -2, active.value, 0x54ab)
assert over > 0 and lib.syscall(225, active) == over
assert lib.syscall(226, active) == 0
os.write(1, b"signal timers\n")
"""
