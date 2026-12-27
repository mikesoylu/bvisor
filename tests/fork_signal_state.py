"""Two fork relatives with the same virtual addresses, distinct signal state."""
import ctypes as c
import errno
import os
import signal
import sys

lib = c.CDLL(None, use_errno=True)
rounds = int(sys.argv[1])
number = signal.SIGUSR2
memory = c.create_string_buffer(131072)
state = (c.c_uint64 * 4)()
stack = (c.c_uint64 * 3)()


def install(index):
    action = (c.c_uint64 * 4)(index, 0x10000000, 0, 1 << (index + 2))
    alt = (c.c_uint64 * 3)(c.addressof(memory) + index * 65536, 0, 65536)
    assert lib.syscall(13, number, action, None, 8) == 0
    assert lib.syscall(131, alt, None) == 0
    return list(action), list(alt)


def check(expected):
    for _ in range(1 + rounds):
        assert lib.syscall(13, number, None, state, 8) == 0
        assert lib.syscall(131, None, stack) == 0
        assert (list(state), list(stack)) == expected, (list(state), list(stack), expected)


def recover():
    # A setter can take effect before copyout faults. Re-learn only
    # the native result from a later query into private memory.
    action = (c.c_uint64 * 4)(1, 0, 0, 0x400)
    assert lib.syscall(13, number, action, c.c_void_p(1), 8) == -1
    assert c.get_errno() == errno.EFAULT
    alt = (c.c_uint64 * 3)(0, 2, 0)
    assert lib.syscall(131, alt, c.c_void_p(1)) == -1
    assert c.get_errno() == errno.EFAULT
    check((list(action), list(alt)))


before = install(0)
start, writer = os.pipe()
ready, reply = os.pipe()
child = os.fork()
if child == 0:
    os.close(writer)
    os.close(ready)
    own = install(1)
    os.write(reply, b"x")
    assert os.read(start, 1) == b"x"
    check(own)
    recover()
    os.write(reply, b"y")
    os._exit(0)

os.close(reply)
os.close(start)
assert os.read(ready, 1) == b"x"
parent = install(0)
assert parent == before
os.write(writer, b"x")
check(parent)
assert os.read(ready, 1) == b"y"
assert os.waitpid(child, 0) == (child, 0)
check(parent)
