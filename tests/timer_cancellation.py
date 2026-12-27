"""An idle process timer can be cleared without entering Linux."""
import ctypes as c
import errno
import os
import signal
import sys
import threading

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
Value = c.c_long * 4
zero = Value()


def setting(which, new=None, old=None, error=0):
    c.set_errno(0)
    res = lib.syscall(38, c.c_ulong(2**32 + which), new, old)
    assert (res, c.get_errno()) == (-int(bool(error)), error), (res, c.get_errno())


def clear():
    assert lib.syscall(37, c.c_ulong(2**32)) == 0
    for which in range(3):
        old = Value(11, 12, 13, 14)
        setting(which, None, old)
        assert old[:] == [0]*4
        setting(which, zero)
        # Linux imports the complete value before the old-value copy.
        overlap = (c.c_long * 6)(0, 0, 0, 0, 7, 9)
        setting(which, overlap, c.byref(overlap, 16))
        assert overlap[:] == [0]*6


for _ in range(int(sys.argv[1])):
    clear()

bad = c.c_void_p(1)
setting(0, zero, bad, errno.EFAULT)
setting(3, bad, bad, errno.EFAULT)
setting(3, zero, bad, errno.EINVAL)
setting(1, Value(0, 1000000, 0, 0), bad, errno.EINVAL)
setting(2, Value(0, 0, -1, 0), error=errno.EINVAL)
assert signal.alarm(60) == 0
child = os.fork()
if not child:
    clear()
    os._exit(0)
assert os.waitpid(child, 0)[1] == 0

# Unlike a fork, a worker has the process's active alarm.
remaining = []
job = threading.Thread(target=lambda: remaining.append(signal.alarm(0)))
job.start()
job.join()
assert len(remaining) == 1 and 30 < remaining[0] <= 60, remaining
for which in range(3):
    setting(which, Value(1, 0, 60, 0))
    old = Value()
    setting(which, zero, old)
    assert old[2] > 30 and old[0] >= 1, old[:]
    assert signal.getitimer(which) == (0, 0)
print("interval cancellation passed")
