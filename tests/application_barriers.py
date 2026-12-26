"""membarrier uses registrations for the current address space."""
import ctypes
import errno
import os
import sys
import threading

libc = ctypes.CDLL(None, use_errno=True)


def call(op=0, flags=0, cpu=0):
    value = libc.syscall(324, ctypes.c_ulong(op), ctypes.c_ulong(flags), cpu)
    return -ctypes.get_errno() if value == -1 else value


if len(sys.argv) > 1 and sys.argv[1] == "filtered":
    assert call() == -errno.EACCES
    assert call(16) == -errno.EACCES
    print("filtered")
    sys.exit(0)

commands = call()
assert commands & 24 == 24, commands
assert call(0, 1) == -errno.EINVAL
assert call(16, 1) == -errno.EINVAL
for invalid in (3, 5, 12, 24, 1024, 0xFFFFFFFF):
    assert call(invalid) == -errno.EINVAL
assert call(8) == -errno.EPERM
if commands & 512:
    assert call(512) == 0

if len(sys.argv) > 1 and sys.argv[1] == "new":
    sys.exit(0)

assert call(16) == 0
for _ in range(64):
    assert call(1 << 32, 1 << 32) == commands
    assert call((1 << 32) | 16) == 0
    assert call(8) == 0

# A thread shares registrations. A barrier during its lifetime must
# still synchronize with that thread even after a redundant register.
ready = threading.Event()
done = threading.Event()
results = []


def worker():
    results.extend([call(16), call(8)])
    if commands & 64:
        results.append(call(64))
    ready.set()
    assert done.wait(10)


thread = threading.Thread(target=worker)
thread.start()
assert ready.wait(10)
try:
    assert results and not any(results), results
    assert call(8) == 0
    if commands & 32:
        assert call(32) == 0
finally:
    done.set()
    thread.join()

for register in (4, 64, 256):
    if commands & register:
        assert call(register) == 0
        assert call(register) == 0
if commands & 512:
    assert call(512) == commands & 340
assert call(128, 2) == -errno.EINVAL

pid = os.fork()
if pid == 0:
    if call(8) != 0 or call(16) != 0:
        os._exit(42)
    os.execv(sys.executable, [sys.executable, "-ISB", "-c", sys.argv[1], "new"])
assert os.waitpid(pid, 0) == (pid, 0)
assert call(8) == 0
print("memory barriers passed")
