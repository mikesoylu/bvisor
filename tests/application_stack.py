"""Check sigaltstack queries in the guest, in a handler and after signal return."""

import ctypes as c
import errno
import os
import signal
import sys


class Stack(c.Structure):
    _fields_ = [("base", c.c_void_p), ("flags", c.c_uint), ("size", c.c_size_t)]

    def fields(self):
        return self.base, self.flags, self.size


class Action(c.Structure):
    _fields_ = [("handler", c.c_void_p), ("mask", c.c_ulong * 16), ("flags", c.c_uint),
                ("restorer", c.c_void_p)]


class Context(c.Structure):
    # ucontext_t on Linux/amd64 begins with uc_flags, uc_link and uc_stack.
    _fields_ = [("flags", c.c_ulong), ("link", c.c_void_p), ("stack", Stack)]


lib = c.CDLL(None, use_errno=True)
first, second = (c.create_string_buffer(128 * 1024) for _ in range(2))
a = Stack(c.addressof(first), 0, len(first))
b = Stack(c.addressof(second), 0, len(second))
disable, autodisarm = 2, 1 << 31
onstack, siginfo = 0x08000000, 4
seen = []
active_updates = []


def query():
    value = Stack()
    result = lib.sigaltstack(None, c.byref(value))
    return result, value.fields()


@c.CFUNCTYPE(None, c.c_int, c.c_void_p, c.POINTER(Context))
def handler(number, info, context):
    seen.append(query())
    if seen[-1][1][1] == 1:
        old = Stack(123, 456, 789)
        rc = lib.sigaltstack(c.byref(a), c.byref(old))
        active_updates.append((rc, c.get_errno(), old.fields()))
    # Returning from a real handler may install a new stack, even with
    # no intervening sigaltstack syscall in the traced thread.
    context.contents.stack = b


def run(repeats):
    action = Action(c.cast(handler, c.c_void_p), flags=onstack | siginfo)
    original = Action()
    assert lib.sigaction(signal.SIGUSR1, c.byref(action), c.byref(original)) == 0
    assert lib.sigaltstack(c.byref(a), None) == 0
    assert lib.sigaltstack(None, None) == 0
    assert lib.sigaltstack(None, 1) == -1 and c.get_errno() == errno.EFAULT
    for _ in range(repeats + 1):
        assert query() == (0, a.fields())
        alias = Stack(*a.fields())
        assert lib.sigaltstack(c.byref(alias), c.byref(alias)) == 0
        assert alias.fields() == a.fields()
    assert lib.sigaltstack(c.byref(a), 1) == -1 and c.get_errno() == errno.EFAULT
    assert query() == (0, a.fields())
    os.kill(os.getpid(), signal.SIGUSR1)
    assert seen == [(0, (a.base, 1, a.size))], seen
    assert active_updates == [(-1, errno.EPERM, (123, 456, 789))], active_updates
    assert query() == (0, a.fields()), query()
    action.flags = siginfo
    assert lib.sigaction(signal.SIGUSR1, c.byref(action), None) == 0
    os.kill(os.getpid(), signal.SIGUSR1)
    assert seen[-1] == (0, a.fields()), seen
    for _ in range(repeats + 1):
        assert query() == (0, b.fields()), query()
        old = Stack()
        assert lib.sigaltstack(c.byref(b), c.byref(old)) == 0
        assert old.fields() == b.fields()
    action.flags |= onstack
    assert lib.sigaction(signal.SIGUSR1, c.byref(action), None) == 0
    both = Stack(*a.fields())
    assert lib.sigaltstack(c.byref(both), c.byref(both)) == 0
    assert both.fields() == b.fields()
    assert query() == (0, a.fields())
    assert lib.sigaltstack(c.byref(b), 1) == -1 and c.get_errno() == errno.EFAULT
    assert query() == (0, b.fields())
    auto = Stack(a.base, autodisarm, a.size)
    assert lib.sigaltstack(c.byref(auto), None) == 0
    assert query() == (0, auto.fields())
    os.kill(os.getpid(), signal.SIGUSR1)
    assert seen[-1] == (0, (None, disable, 0)), seen
    assert query() == (0, b.fields())
    assert lib.sigaltstack(c.byref(Stack(None, disable, 0)), None) == 0
    for _ in range(repeats + 1):
        assert query() == (0, (None, disable, 0))
        alias = Stack(b.base, disable, 7)
        assert lib.sigaltstack(c.byref(alias), c.byref(alias)) == 0
        assert alias.fields() == (None, disable, 0)
    assert lib.sigaction(signal.SIGUSR1, c.byref(original), None) == 0


def checkpoint_change(barrier):
    action = Action(c.cast(handler, c.c_void_p), flags=siginfo)
    original = Action()
    assert lib.sigaction(signal.SIGUSR1, c.byref(action), c.byref(original)) == 0
    assert lib.sigaltstack(c.byref(a), None) == 0
    os.kill(os.getpid(), signal.SIGUSR1)
    assert seen == [(0, a.fields())]
    assert lib.sigaction(signal.SIGUSR1, c.byref(original), None) == 0
    barrier()
    assert query() == (0, b.fields())
    barrier()
    assert query() == (0, b.fields())
    os.write(1, b"returned stack restored\n")


if len(sys.argv) > 1:
    run(int(sys.argv[1]))
