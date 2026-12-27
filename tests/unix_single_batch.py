"""Single-entry sendmmsg identity, output fields and error ordering."""
import ctypes as c
import errno
import mmap
import os
import select
import socket
import struct
import sys
import threading


mode = sys.argv[1] if len(sys.argv) > 1 else "direct"
lib = c.CDLL(None, use_errno=True)
lib.sendmmsg.argtypes = [c.c_int, c.c_void_p, c.c_uint, c.c_int]
now = socket.MSG_NOSIGNAL | socket.MSG_DONTWAIT
unchanged = 0xAAAABBBBCCCCDDDD


def check(rx, expected):
    data, controls, flags, _ = rx.recvmsg(32, socket.CMSG_SPACE(12), now)
    assert data == b"batch" and not flags & socket.MSG_CTRUNC
    sender = struct.pack("iII", expected, os.getuid(), os.getgid())
    assert controls == [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, sender)], controls


def exercise(shared=False):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM, socket.SOCK_SEQPACKET):
        tx, rx = socket.socketpair(type=kind)
        with tx, rx:
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            part = c.create_string_buffer(b"batch")
            at = c.addressof(part)
            vec = (c.c_ulong * 4)(at, 3, at + 3, 2)
            header = (c.c_ulong * 8)(0, 0, c.addressof(vec), 2, 0, 0, 0, unchanged)
            for flags in (0, socket.MSG_NOSIGNAL, socket.MSG_DONTWAIT, now):
                header[7] = unchanged
                n = lib.sendmmsg(tx.fileno(), header, 1, flags)
                if mode == "deny":
                    assert n == -1 and c.get_errno() == errno.EACCES
                    assert header[7] == unchanged and not select.select([rx], [], [], 0)[0]
                    continue
                assert n == 1 and header[7] == 0xAAAABBBB00000005, (n, c.get_errno(), hex(header[7]))
                copied = shared and flags == socket.MSG_NOSIGNAL and os.uname().release.endswith("-bvisor")
                check(rx, os.getpid() if mode == "direct" and not copied else 0)
            if mode != "direct":
                continue
            # A noncontiguous private iovec may be submitted by the
            # caller. A MAP_SHARED list stays on the copy path.
            chunks = c.create_string_buffer(b"bat......ch")
            start = c.addressof(chunks)
            parts = (c.c_ulong * 4)(start, 3, start + 9, 2)
            with mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_SHARED) as page:
                page[:32] = bytes(parts)
                other = c.addressof(c.c_char.from_buffer(page))
                for pos in (c.addressof(parts), other):
                    header[2] = pos
                    header[7] = unchanged
                    assert lib.sendmmsg(tx.fileno(), header, 1, now) == 1
                    assert header[7] == 0xAAAABBBB00000005
                    check(rx, 0 if shared or pos == other else os.getpid())
            header[2] = c.addressof(vec)
            header[7] = unchanged
            assert lib.sendmmsg(-1, header, 1, now) == -1 and c.get_errno() == errno.EBADF
            assert header[7] == unchanged
            assert lib.sendmmsg(tx.fileno(), header, 0, now) == 0 and header[7] == unchanged
            assert not select.select([rx], [], [], 0)[0]
            # The kernel transmits before attempting the msg_len store.
            with mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as page:
                page[:64] = bytes(header)
                address = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
                assert lib.mprotect(address, mmap.PAGESIZE, mmap.PROT_READ) == 0
                assert lib.sendmmsg(tx.fileno(), address, 1, now) == -1 and c.get_errno() == errno.EFAULT
                assert page[:64] == bytes(header)
                check(rx, os.getpid())
                assert not select.select([rx], [], [], 0)[0]


exercise()
child = os.fork()
if child == 0:
    exercise()
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
ready = threading.Event()
helper = threading.Thread(target=ready.wait)
helper.start()
try:
    exercise(shared=True)
finally:
    ready.set()
    helper.join()
print("Unix single batch checks passed")
