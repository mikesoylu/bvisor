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


# Linux time(2) samples ktime_get_real_seconds(). Around a second
# boundary the high-resolution clock can have advanced one tick earlier.
# https://github.com/torvalds/linux/blob/v6.12/kernel/time/time.c#L58
def coarse_seconds():
    return time.clock_gettime_ns(5) // 10**9  # CLOCK_REALTIME_COARSE


start = coarse_seconds()
seconds = c.c_long()
assert lib.syscall(201, c.byref(seconds)) == seconds.value
again = lib.syscall(201, None)
end = coarse_seconds()
assert start <= seconds.value <= again <= end, (start, seconds.value, again, end)
error(201, 1)
low = int(time.time())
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
for clock in (8, 9):
    if lib.syscall(228, clock, tv) < 0:
        # Linux requires an alarm-capable RTC even to read this clock.
        assert c.get_errno() == errno.EINVAL
        error(229, clock, None, code=errno.EINVAL)
        continue
    clocks[clock] = tv[0] * 1000000000 + tv[1]
    assert lib.syscall(229, clock, tv) == 0 and tv[0] == 0 and tv[1] > 0
    error(228, clock, 1)
    error(229, clock, 1)
for clock in (10, 12, 0x7fffffff):
    for nr in (228, 229):
        error(nr, clock, None, code=errno.EINVAL)


def cpu_time(clock):
    value = pair()
    assert lib.syscall(228, clock, value) == 0
    return value[0] * 1000000000 + value[1]


def cpu_checks():
    for clock, dynamic in ((2, -6), (3, -2)):
        assert cpu_time(dynamic) <= cpu_time(clock) <= cpu_time(dynamic)
        result, expected = pair(), pair()
        assert lib.syscall(229, clock, result) == lib.syscall(229, dynamic, expected) == 0
        assert list(result) == list(expected)
        assert lib.syscall(229, clock, None) == 0
        error(228, clock, 1)
        error(229, clock, 1)
    assert lib.syscall(230, 2, 0, pair(0, 0), None) == 0
    error(230, 2, 0, pair(0, 1000000000), None, code=errno.EINVAL)
    return True


import concurrent.futures
cpu_checks()
with concurrent.futures.ThreadPoolExecutor(1) as pool:
    assert pool.submit(cpu_checks).result()
print(json.dumps(clocks))
