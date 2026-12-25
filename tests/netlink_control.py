"""Exercise the same amd64 recvmsg layout on Linux and in the runtime."""
import ctypes as c
import os
import socket
import struct

sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_NONBLOCK, 0)
for opt in (3, 4, 5):
    sock.setsockopt(270, opt, 1)
sock.setsockopt(1, socket.SO_PASSCRED, 1)
request = struct.pack("=IHHIIBBHiII", 32, 18, 1, 37, 0, 0, 0, 0, 1, 0, 0)
assert sock.sendto(request, (0, 0)) == len(request)
if "barrier" in globals():
    barrier()
for opt in (3, 4, 5):
    assert sock.getsockopt(270, opt) == 1
assert sock.getsockopt(1, socket.SO_PASSCRED) == 1

# Python hides msg_controllen and the alignment bytes. Check the raw
# structure and a sentinel after the buffer, with a short payload iovec.
libc = c.CDLL(None, use_errno=True)
payload = c.create_string_buffer(8)
iov = c.create_string_buffer(struct.pack("=QQ", c.addressof(payload), len(payload)))
for creds in (1, 0):
    sock.setsockopt(1, socket.SO_PASSCRED, creds)
    for n in range(65):
        control = c.create_string_buffer(b"!" * 72)
        header = c.create_string_buffer(struct.pack("=QQQQQQQ", 0, 0, c.addressof(iov), 1,
                                                    c.addressof(control), n, 0))
        assert libc.recvmsg(sock.fileno(), header, socket.MSG_PEEK) == 8, c.get_errno()
        size, flags = struct.unpack_from("=QI", header.raw, 40)
        assert struct.unpack_from("=H", payload.raw, 4)[0] == 16
        expected = bytearray(b"!" * 72)
        if n >= 16:
            end = min(n, 20)
            expected[:end] = struct.pack("=QIII", end, 270, 3, 0)[:end]
        if creds and n >= 40:
            end = min(n, 52)
            expected[24:end] = struct.pack("=QIIIII", end - 24, 1, 2, 0, 0, 0)[:end-24]
        assert control.raw[:72] == expected, (creds, n, control.raw)
        used = min(n, 56 if creds and n >= 40 else 24) if n >= 16 else 0
        assert size == used, (n, size, used)
        truncated = n < (52 if creds else 20)
        assert flags == socket.MSG_TRUNC | (socket.MSG_CTRUNC if truncated else 0), (n, flags)
assert sock.recvmsg(16384, 24)[1:] == ([(270, 3, bytes(4))], 0, (0, 0))
os.write(1, b"ancillary restored\n")
