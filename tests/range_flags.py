"""close_range on sparse private and copied file tables."""
import ctypes as c
import errno
import fcntl
import os
import random
import socket

lib = c.CDLL(None, use_errno=True)


def close_range(first, last, flags, error=0):
    result = lib.syscall(436, c.c_uint(first), c.c_uint(last), flags)
    if error:
        assert result == -1 and c.get_errno() == error, (result, c.get_errno())
    else:
        assert result == 0, (result, c.get_errno())


# Include both installation-only slots and independent weak identities.
mask = (c.c_ulong * 16)()
e = lib.epoll_create1(0)
s = lib.signalfd(-1, c.byref(mask), 0)
assert e >= 0 and s >= 0
slots = [fcntl.fcntl(x, fcntl.F_DUPFD, n)
         for x, n in zip([e, s, e, s, e], [20, 23, 28, 31, 37])]
assert slots == [20, 23, 28, 31, 37], slots
counter = os.eventfd(5, 0)
os.dup2(counter, 25)
slots.insert(2, 25)


def verify(bits, count=1):
    for _ in range(count):
        got = [fcntl.fcntl(fd, fcntl.F_GETFD) for fd in slots]
        assert got == bits, (got, bits)


close_range(23, 31, 4)
verify([0, 1, 1, 1, 1, 0], 12)
close_range(28, 37, 4)
verify([0, 1, 1, 1, 1, 1], 12)
close_range(29, 32, 0)
slots.remove(31)
verify([0, 1, 1, 1, 1], 12)
assert fcntl.fcntl(s, fcntl.F_DUPFD, 31) == 31
slots.insert(4, 31)
verify([0, 1, 1, 1, 0, 1], 12)
close_range(31, 30, 4, errno.EINVAL)
close_range(31, 31, 12, errno.EINVAL)
verify([0, 1, 1, 1, 0, 1])
assert os.eventfd_read(25) == 5
assert fcntl.fcntl(e, fcntl.F_GETFD) == 0
assert fcntl.fcntl(s, fcntl.F_GETFD) == 0

# Mix watched sockets and counters with installation-only records.
# A replacement can change both the object class and the slot flag.
with socket.socketpair()[0] as stream:
    rng = random.Random(0x0C10)
    sources = [e, s, counter, stream.fileno()]
    for fd in sources:
        for _ in range(4):
            assert fcntl.fcntl(fd, fcntl.F_GETFD) == int(fd == stream.fileno())
    model = {}
    for step in range(256):
        action = rng.randrange(6)
        fd = rng.randrange(40, 56)
        bit = rng.randrange(2)
        if action < 3 or not model:
            source = rng.choice(sources + [n for n in model if n != fd])
            assert os.dup2(source, fd, inheritable=not bit) == fd
            model[fd] = bit
        elif action == 3:
            target = rng.choice(list(model))
            assert fcntl.fcntl(target, fcntl.F_SETFD, bit) == 0
            model[target] = bit
        else:
            last = rng.randrange(fd, 56)
            close_range(fd, last, 4 if bit else 0)
            for n in range(fd, last+1):
                if n in model:
                    if bit:
                        model[n] = 1
                    else:
                        del model[n]
        for n, flag in model.items():
            assert fcntl.fcntl(n, fcntl.F_GETFD) == flag, (step, n, flag)
    close_range(40, 55, 0)

child = os.fork()
if not child:
    close_range(20, 0xffffffff, 6)
    verify([1] * 6)
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
verify([0, 1, 1, 1, 0, 1])
print("range flags passed")
