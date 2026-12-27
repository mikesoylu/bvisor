"""Several epoll instances, matching targets and distinct 64-bit event data."""
import ctypes as c
import os
import select
import struct

lib = c.CDLL(None, use_errno=True)
tag = 0xdeadbeef00000000
target = os.eventfd(1, os.EFD_NONBLOCK)
owners = [lib.epoll_create1(os.O_CLOEXEC) for _ in range(4)]
assert min(owners) >= 0 and len(set(owners)) == 4


def register(ep, key, op=1):
    event = struct.pack("=IQ", select.EPOLLIN, tag | key)
    assert lib.epoll_ctl(ep, op, target, event) == 0


def wait(ep, key, nr=232, *, probe=False):
    event = c.create_string_buffer(12)
    timeout = (c.c_long * 2)(0, 250_000_000) if nr == 441 else (0 if probe else 250)
    n = lib.syscall(nr, ep, event, 1, timeout, None, 8)
    assert n == 1 and struct.unpack("=IQ", event) == (1, tag | key), (nr, ep, key, n, event.raw)


for i, ep in enumerate(owners):
    register(ep, i)
# Integer zero-timeout probes use the listener even when the
# first-stop optimization is available. Exercise both sampling paths.
for _ in range(15):
    for i, ep in enumerate(owners):
        wait(ep, i, probe=True)
for nr in (232, 281, 441) * 5:
    for i, ep in enumerate(owners):
        wait(ep, i, nr)

# Evict the oldest tracked set without closing the guest descriptor.
fifth = lib.epoll_create(1)
assert fifth >= 0
register(fifth, 4)
owners.append(fifth)
for i, ep in enumerate(owners):
    wait(ep, i)

alias = os.dup(owners[2])
register(alias, 22, 3)
for nr in (232, 281, 441):
    for ep, key in zip(owners, [0, 1, 22, 3, 4]):
        wait(ep, key, nr)
os.dup2(owners[4], owners[2])
wait(owners[2], 4)
wait(alias, 22)
register(owners[2], 44, 3)
wait(owners[4], 44)
wait(owners[2], 44)
wait(alias, 22)

# Lose one original slot while retaining a live alias of that set.
backup = os.dup(owners[3])
os.close(owners[3])
replacement = lib.epoll_create1(0)
assert replacement == owners[3]
register(replacement, 33)
wait(backup, 3)
wait(replacement, 33)
for ep in owners + [backup, alias]:
    os.close(ep)
assert os.eventfd_read(target) == 1
os.close(target)

# Weak registrations must let the last writer go away immediately.
reader, writer = os.pipe2(os.O_NONBLOCK)
sets = [select.epoll() for _ in range(4)]
for ep in sets:
    ep.register(writer, select.EPOLLOUT)
for ep in sets:
    assert ep.poll(0) == [(writer, select.EPOLLOUT)]
os.close(writer)
assert os.read(reader, 1) == b""
for ep in sets:
    assert ep.poll(0) == []
    ep.close()
os.close(reader)
print("Independent epoll tables passed")
