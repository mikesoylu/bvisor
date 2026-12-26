"""Separate address-space sharing from open-description sharing."""
import ctypes as c
import mmap
import os
import threading

lib = c.CDLL(None, use_errno=True)
page = mmap.PAGESIZE
area = mmap.mmap(-1, 3 * page, flags=mmap.MAP_PRIVATE)
start = c.addressof(c.c_char.from_buffer(area))
assert lib.mprotect(c.c_void_p(start + page), page, 0) == 0
fd = os.memfd_create("spaces")
alias = os.dup(fd)
data = bytes(range(256)) * 5
assert os.pwrite(fd, data, 0) == len(data)


def check():
    old = os.lseek(fd, 0, os.SEEK_CUR)
    for i in range(16):
        a, b = bytearray(5), bytearray(7)
        assert os.readv(alias, [a, b]) == 12
        pos = old + i * 12
        assert a + b == data[pos:pos + 12]
        assert os.lseek(fd, 0, os.SEEK_CUR) == pos + 12
        # One msync must cover three separate mappings.
        assert lib.msync(c.c_void_p(start), 3 * page, 4) == 0


reader, writer = os.pipe()
pid = os.fork()
if not pid:
    os.close(writer)
    assert os.read(reader, 1) == b""
    assert os.lseek(alias, 0, os.SEEK_CUR) == 192
    check()
    os._exit(0)
os.close(reader)
check()
os.close(writer)
assert os.waitpid(pid, 0) == (pid, 0)
check()

# SIGCHLD makes this appear as a fork event to a tracer, but the
# separate process shares the address space until it exits.
stack = c.create_string_buffer(1 << 18)
child = lib.clone(lib.pause, c.c_void_p((c.addressof(stack) + len(stack)) & -16), 0x111, None)
assert child > 0, c.get_errno()
try:
    check()
finally:
    os.kill(child, 9)
    assert os.waitpid(child, 0) == (child, 9)
check()

# The same two calls are unsafe to emulate while a sibling can replace
# the ranges. Keep the sibling alive until both have completed.
gate = threading.Event()
thread = threading.Thread(target=gate.wait)
thread.start()
try:
    check()
finally:
    gate.set()
    thread.join()
os.close(fd)
os.close(alias)
area.close()
print("address spaces passed")
