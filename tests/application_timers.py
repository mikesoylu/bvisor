"""Process-local POSIX timer deadlines, ownership and signal delivery."""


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
for bad_clock in (2, 3, 8, 9):
    call(222, bad_clock, none, c.byref(c.c_int()), error=errno.EPERM)
for clock in (0, 1, 7):
    timer = create(clock)
    assert state(timer) == (0, 0)
    call(225, timer)
    call(224, timer, 0, error=errno.EFAULT)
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

# An actual signal timer must deliver the kernel's SI_TIMER payload.
sig = signal.SIGUSR1
signal.pthread_sigmask(signal.SIG_BLOCK, [sig])
event = struct.pack("Qiii", 123, sig, 0, 0).ljust(64, b"\0")
loud = create(1, event)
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
for _ in range(int(sys.argv[1])):
    assert lib.syscall(223, timer, 0, new, 0) == 0
    assert lib.syscall(224, timer, before) == 0 and 0 < before[2] <= 100
    assert lib.syscall(225, timer) == 0
assert lib.syscall(223, timer, 0, new, 0) == 0
assert lib.syscall(223, timer, 0, (c.c_long * 4)(), 0) == 0
assert lib.syscall(224, timer, before) == 0 and before[:] == [0] * 4
assert lib.syscall(223, timer, 0, new, before) == 0 and before[:] == [0] * 4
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
for nr in (224, 225, 226):
    assert lib.syscall(nr, timer, spec) == -1 and c.get_errno() == errno.EACCES
before = (c.c_long * 4)()
assert lib.syscall(223, timer, 0, spec, before) == 0 and before[2] > 0
"""
