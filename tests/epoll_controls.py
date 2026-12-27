"""First wait after epoll_ctl, plus descriptor aliases and watch retirement."""
import ctypes as c
import errno
import os
import select
import struct

lib = c.CDLL(None, use_errno=True)
tag = 0x975310ef00000000


def new():
    ep = lib.epoll_create1(os.O_CLOEXEC)
    assert ep >= 0, c.get_errno()
    return ep


def update(ep, number, key, op=1, mask=select.EPOLLIN, error=0):
    data = struct.pack("=IQ", mask, tag | key) if op != 2 else None
    c.set_errno(0)
    assert lib.epoll_ctl(ep, op, number, data) == -int(bool(error)) and c.get_errno() == error, c.get_errno()


def wait(ep, *keys, timeout=100):
    result = c.create_string_buffer(12 * 16)
    n = lib.epoll_wait(ep, result, 16, timeout if keys else 0)
    events = sorted(struct.iter_unpack("=IQ", result.raw[:12 * max(n, 0)]))
    assert n == len(keys) and events == [(select.EPOLLIN, tag | key) for key in sorted(keys)], (n, events, keys)


def counter():
    return os.eventfd(1, os.EFD_NONBLOCK)


target = counter()
pipe, writer = os.pipe()
os.write(writer, b"x")
for i in range(12):
    ep = new()
    update(ep, target, i)
    wait(ep, i)
    update(ep, target, i + 32, 3)
    wait(ep, i + 32)
    update(ep, target, 0, 2)
    wait(ep)
    update(ep, pipe, i + 64)
    update(ep, target, i + 96)
    wait(ep, i + 64, i + 96, timeout=0)
    os.close(ep)

ep = new()
group = [counter() for _ in range(9)]
for i, fd in enumerate(group):
    update(ep, fd, i)
    wait(ep, *range(i + 1))
update(ep, group[0], 777, error=errno.EEXIST)
wait(ep, *range(9))
os.close(ep)

ep = new()
update(ep, target, 55)
alias = os.dup(ep)
update(alias, target, 66, 3)
wait(ep, 66)
update(alias, target, 77, 3, select.EPOLLIN | select.EPOLLONESHOT)
wait(ep, 77)
wait(ep)
update(ep, target, 88, 3)
wait(alias, 88)
os.close(alias)
os.close(ep)

# Reusing the target number leaves the first registration alive when
# another file descriptor still names its original open description.
ep = new()
update(ep, target, 1)
keep = os.dup(target)
os.dup2(group[0], target)
update(ep, target, 2)
wait(ep, 1, 2)
os.close(keep)
wait(ep, 2)
update(ep, target, 3, 3, select.EPOLLIN | select.EPOLLET)
wait(ep, 3)
wait(ep)
os.close(ep)

# A replacement of the epoll slot itself also revokes the old list.
ep = new()
update(ep, target, 99)
second = new()
update(second, writer, 5)
os.dup2(second, ep)
wait(ep)
print("epoll controls passed")
