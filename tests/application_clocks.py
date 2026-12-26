"""Legacy time ABI and explicit clock calls against the guest vDSO."""
import ctypes as c
import errno
import json
import sys
import time


lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
pair = c.c_long * 2


def error(number, *args, code=errno.EFAULT):
    assert lib.syscall(number, *args) == -1 and c.get_errno() == code, (number, c.get_errno())


low = int(time.time())
seconds = c.c_long()
assert lib.syscall(201, c.byref(seconds)) == seconds.value
assert low <= seconds.value <= lib.syscall(201, None) <= int(time.time())
error(201, 1)
assert lib.syscall(96, 0, 0) == 0
tv = pair()
tz = (c.c_int * 3)(-1, -1, -1)
assert lib.syscall(96, tv, tz) == 0 and tz[2] == -1
assert low <= tv[0] <= int(time.time()) and 0 <= tv[1] < 1000000
if "traced" in sys.argv:
    assert list(tz) == [0, 0, -1]
tv[0] = -1
error(96, tv, 1)
assert tv[0] >= low
tz[0] = -1
error(96, 1, tz)
assert tz[0] == -1
if "traced" in sys.argv:
    assert lib.syscall(96, tv, tv) == 0
    assert tv[0] == 0 and 0 <= tv[1] < 1000000

clocks = {}
for clock in (0, 1, 4, 5, 6, 7, 11):
    if clock == 11 and "filtered" in sys.argv:
        error(228, clock, tv, code=errno.EACCES)
        continue
    before = time.clock_gettime_ns(clock)
    assert lib.syscall(228, c.c_ulong(0x100000000 | clock), tv) == 0
    after = time.clock_gettime_ns(clock)
    value = tv[0] * 1000000000 + tv[1]
    assert before <= value <= after, (clock, before, value, after)
    assert 0 <= tv[1] < 1000000000
    clocks[clock] = value
    assert lib.syscall(229, clock, tv) == 0
    assert tv[0] * 1000000000 + tv[1] == round(time.clock_getres(clock) * 1000000000)
    assert lib.syscall(229, clock, 0) == 0
    error(228, clock, 0)
    error(229, clock, 1)
print(json.dumps(clocks))
