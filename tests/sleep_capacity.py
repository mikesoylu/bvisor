"""A stopped relative sleep retains its deadline under clock queue pressure."""
import ctypes as c
import mmap
import os
import signal
import threading
import time

lib = c.CDLL(None, use_errno=True)
pair = c.c_long * 2
page = mmap.mmap(-1, 4096)
duration = pair.from_buffer(page)
duration[:] = 0, 650_000_000
read, write = os.pipe()
child = os.fork()
if child == 0:
    os.close(read)
    os.write(write, b"x")
    start = time.monotonic()
    rc = lib.syscall(35, duration, 0, 0, 0, 0, 0)
    assert rc == 0 and time.monotonic() - start >= .62, (rc, c.get_errno())
    os._exit(0)
os.close(write)
assert os.read(read, 1) == b"x"
os.close(read)
time.sleep(.08)
os.kill(child, signal.SIGSTOP)
assert os.WIFSTOPPED(os.waitpid(child, os.WUNTRACED)[1])
duration[:] = -1, 0

# The remaining monotonic slots fill with relative CLOCK_REALTIME
# requests, which use the same elapsed clock as nanosleep.
threading.stack_size(256 * 1024)
barrier = threading.Barrier(129, timeout=5)


def sleeper():
    interval = pair(30, 0)
    barrier.wait()
    lib.syscall(230, 0, 0, interval, 0, 0, 0)
    os._exit(31)


try:
    for _ in range(128):
        threading.Thread(target=sleeper, daemon=True).start()
    barrier.wait()
    # Wait on boottime so that the coordinator cannot consume a
    # monotonic slot before the last worker has entered its wait.
    now = time.clock_gettime_ns(7)
    stop = pair(*divmod(now + 120_000_000, 10**9))
    assert lib.syscall(230, 7, 1, stop, 0, 0, 0) == 0
finally:
    os.kill(child, signal.SIGCONT)
assert os.waitpid(child, 0) == (child, 0)
os.write(1, b"sleep capacity passed\n")
os._exit(0)
