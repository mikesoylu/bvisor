"""An alternate stack belongs to the calling thread across clone and fork."""
import ctypes as c
import os
import threading


class Stack(c.Structure):
    _fields_ = [("base", c.c_void_p), ("flags", c.c_uint), ("size", c.c_size_t)]

    def fields(self):
        return self.base, self.flags, self.size


lib = c.CDLL(None, use_errno=True)
first, second = (c.create_string_buffer(128 * 1024) for _ in range(2))
parent = Stack(c.addressof(first), 0, len(first))
other = Stack(c.addressof(second), 0, len(second))
disabled = (None, 2, 0)


def install(stack):
    assert lib.sigaltstack(c.byref(stack), None) == 0, c.get_errno()


def query():
    value = Stack(1, 7, 91)
    assert lib.sigaltstack(None, c.byref(value)) == 0, c.get_errno()
    return value.fields()


changed = threading.Event()
release = threading.Event()
results = []


def worker():
    try:
        for _ in range(32):
            results.append(query())
        install(other)
        changed.set()
        assert release.wait(5)
        results.append(query())
    finally:
        changed.set()


install(parent)
thread = threading.Thread(target=worker)
thread.start()
try:
    assert changed.wait(5)
    for _ in range(16):
        assert query() == parent.fields()
finally:
    release.set()
    thread.join()
assert results == [disabled] * 32 + [other.fields()], results

# With just one query per child, learning on the first read is too late.
for _ in range(8):
    pid = os.fork()
    if not pid:
        assert query() == parent.fields()
        install(other)
        os._exit(0)
    assert os.waitpid(pid, 0) == (pid, 0)
assert query() == parent.fields()
install(Stack(parent.base, 2, parent.size))
assert query() == disabled
