"""Absolute wall-clock deadlines, interrupted callers and competing waits."""
import ctypes as c
import errno
import signal
import sys
import threading
import time

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
pair = c.c_long * 2
marker = 0x52425053
restricted = "filtered" in sys.argv
clocks = (0, 1, 7)


def absolute(clock, stamp, error=0, word=0x0123456789ABCDEF):
    request = pair(*divmod(stamp, 10**9))
    rest = pair(-4, -5)
    result = lib.syscall(230, clock, 1, request, rest, 99, c.c_ulong(word))
    code = c.get_errno() if result == -1 else result
    assert code == error, (clock, word, code, error)
    assert rest[:] == [-4, -5], rest[:]
    if not error:
        assert time.clock_gettime_ns(clock) >= stamp


# Supplying the selector in the user's unused register cannot create a
# pending wait. An OCI rule on that word must see the original value.
absolute(1, time.monotonic_ns() + 15_000_000, errno.EACCES if restricted else 0, marker)
for clock in clocks:
    absolute(clock, time.clock_gettime_ns(clock) + 30_000_000)

seen = []
signal.signal(signal.SIGALRM, lambda n, frame: seen.append(n))
for restart in (True, False):
    signal.siginterrupt(signal.SIGALRM, not restart)
    for clock in clocks:
        end = time.clock_gettime_ns(clock) + 1_000_000_000
        signal.setitimer(signal.ITIMER_REAL, .045)
        try:
            absolute(clock, end, errno.EINTR)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        assert seen == [signal.SIGALRM], seen
        seen.clear()

# The earliest alarm can change on insertion and on retirement.
done = []


def sleeper(clock, delay):
    absolute(clock, time.clock_gettime_ns(clock) + delay * 1_000_000)
    done.append((clock, delay))


workers = []
expected = [(clock, delay) for delay in (260, 80, 170) for clock in clocks]
for args in expected:
    thread = threading.Thread(target=sleeper, args=args)
    thread.start()
    workers.append(thread)
for thread in workers:
    thread.join(2)
assert sorted(done) == sorted(expected), done
# Interrupt the earliest wait. The next sleeper must survive both its
# removal and a possible wake at the cancelled deadline. Inherit a
# blocked alarm in the worker so only the main thread can receive it.
done.clear()
old = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGALRM])
try:
    later = threading.Thread(target=sleeper, args=(1, 530))
    later.start()
finally:
    signal.pthread_sigmask(signal.SIG_SETMASK, old)
end = time.monotonic_ns() + 340_000_000
signal.setitimer(signal.ITIMER_REAL, .055)
try:
    absolute(1, end, errno.EINTR)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)
later.join(2)
assert seen == [signal.SIGALRM] and done == [(1, 530)], (seen, done)
print("absolute clock waits passed")
