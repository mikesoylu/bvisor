"""Single-node Linux NUMA ABI exercised in the guest."""
import ctypes as c
import errno
import mmap
import os
from pathlib import Path
import signal
import sys

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
mask = (c.c_ulong * 3)(1, 0, 0)
p = mmap.PAGESIZE
buf = mmap.mmap(-1, 4 * p, flags=mmap.MAP_PRIVATE)
address = c.addressof(c.c_char.from_buffer(buf))


def call(nr, *args, error=0):
    c.set_errno(0)
    result = lib.syscall(nr, *args)
    assert (result, c.get_errno()) == (-int(bool(error)), error), (nr, args, result, c.get_errno())


def get(addr=0, flags=0):
    mode = c.c_int(-1)
    received = (c.c_ulong * 4)(0xdead, 0xdead, 0xdead, 0xdead)
    call(239, c.byref(mode), received, 192, c.c_void_p(addr), flags)
    assert received[1:] == [0, 0, 0xdead], list(received)
    return mode.value, received[0]


def bind(offset, size, mode, nodes, flags=0, error=0):
    call(237, c.c_void_p(address + offset), size, mode, nodes, 192, flags, error=error)


def checkpoint():
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    call(238, 3, mask, 192)
    bind(p, p, 2, mask)
    session = lib.syscall(250, 1, b"saved ring")
    assert session > 0
    call(250, 5, session, 0x3f3f0000)
    os.write(1, b"ready\n")
    assert os.read(0, 1) == b"r"
    assert lib.syscall(250, 0, -3, 0) == session
    text = c.create_string_buffer(128)
    assert lib.syscall(250, 6, session, text, 128) > 0
    assert text.value == b"keyring;0;0;3f3f0000;saved ring"
    assert get() == (3, 1)
    assert get(address + p, 2) == (2, 1)
    assert get(address, 2) == (0, 0)
    os.write(1, b"restored\n")


def topology():
    node = Path("/sys/devices/system/node")
    for name in ("online", "possible", "has_cpu", "has_memory", "has_normal_memory"):
        assert (node / name).read_text().strip() == "0"
    assert (node / "node0/distance").read_text().strip() == "10"
    assert (node / "node0/cpulist").read_text() == (node.parent / "cpu/online").read_text()
    bitmap = int((node / "node0/cpumap").read_text().strip().replace(",", ""), 16)
    assert bitmap == sum(1 << i for i in os.sched_getaffinity(0))
    cpu, selected = c.c_int(), c.c_int(-1)
    call(309, c.byref(cpu), c.byref(selected), None)
    assert (1 << cpu.value) & bitmap and selected.value == 0


def test_policy():
    import concurrent.futures
    assert get() == (0, 0)
    assert get(flags=4) == (-1, 1)
    call(239, None, None, 0, None, 0)
    for flags in (1, 5, 6, 7, 8):
        call(239, None, None, 0, None, flags, error=errno.EINVAL)
    call(239, None, None, 0, c.c_void_p(address), 0, error=errno.EINVAL)
    call(239, None, None, 0, None, 2, error=errno.EFAULT)
    call(239, c.c_void_p(1), None, 0, None, 0, error=errno.EFAULT)
    call(239, None, c.c_void_p(1), 64, None, 0, error=errno.EFAULT)
    for n in (0, 32770):
        call(239, None, mask, n, None, 0, error=errno.EINVAL)
        call(238, 2, mask, n, error=errno.EINVAL)
    for mode in (1, 2, 3, 0x4002, 0x8003):
        call(238, mode, mask, 192)
        assert get() == (mode, 1)
    assert get(flags=1)[0] == 0
    call(238, 1, None, 0)
    assert get() == (4, 0)
    for mode in (2, 3, 0x4001):
        call(238, mode, None, 0, error=errno.EINVAL)
    for mode in (0, 4, 99, 0xc003):
        call(238, mode, mask, 192, error=errno.EINVAL)
    call(238, 2, c.c_void_p(1), 64, error=errno.EFAULT)
    call(238, 2, (c.c_ulong * 3)(1, 0, 1), 192, error=errno.EINVAL)
    assert get() == (4, 0)
    call(238, 0, None, 0)
    assert get() == (0, 0)
    bind(0, 4 * p, 2, mask, flags=3)
    bind(p, p + 1, 3, mask)
    assert [get(address + i * p + 5, 2)[0] for i in range(4)] == [2, 3, 3, 2]
    bind(0, p, 1, mask, flags=4, error=errno.EPERM)
    bind(0, p, 1, mask, flags=8, error=errno.EINVAL)
    bind(1, p, 1, mask, error=errno.EINVAL)
    assert get(address, 2) == (2, 1)
    assert get(address, 3)[0] == 0
    bind(p, p, 0, None)
    assert get(address + p, 2) == (0, 0)

    def worker():
        call(238, 1, mask, 192)
        assert get() == (1, 1)
        assert get(address + 2 * p, 2) == (3, 1)
        bind(0, p, 1, mask)

    with concurrent.futures.ThreadPoolExecutor(1) as pool:
        pool.submit(worker).result(timeout=4)
    assert get() == (0, 0)
    assert get(address, 2) == (1, 1)
    bind(0, 4 * p, 0, None)
    assert get(address, 2) == (0, 0)
    buf.close()
    call(239, None, None, 0, c.c_void_p(address), 2, error=errno.EFAULT)
    bind(0, p, 1, mask, error=errno.EFAULT)


if sys.argv[1:] == ["checkpoint"]:
    checkpoint()
else:
    topology()
    test_policy()
