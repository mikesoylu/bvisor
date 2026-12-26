"""Run inside a sandbox, or directly on Linux for comparison."""

import ctypes as c
import errno
import mmap
import os
import socket
import struct
import threading
import time


lib = c.CDLL(None, use_errno=True)


def check_error(result, error):
    assert result == -1 and c.get_errno() == error, (result, c.get_errno(), error)


def check_name(endpoint, raw, peer=False):
    query = lib.getpeername if peer else lib.getsockname
    fd = endpoint.fileno()
    for capacity in (0, 1, 2, len(raw) - 1, len(raw), 128):
        data = c.create_string_buffer(b"Z" * 128, 128)
        size = c.c_uint(capacity)
        assert query(fd, data if capacity else None, c.byref(size)) == 0
        assert size.value == len(raw), (size.value, raw)
        want = raw[:capacity]
        assert data.raw == want.ljust(128, b"Z")
    check_error(query(fd, data, None), errno.EFAULT)
    size = c.c_uint(0xFFFFFFFF)
    check_error(query(fd, data, c.byref(size)), errno.EINVAL)
    size.value = 128
    check_error(query(fd, None, c.byref(size)), errno.EFAULT)


def check_option(endpoint, option, want):
    for capacity in (0, 1, len(want), 32):
        data = c.create_string_buffer(b"Z" * 32, 32)
        size = c.c_uint(capacity)
        assert lib.getsockopt(endpoint.fileno(), socket.SOL_SOCKET, option,
                              data, c.byref(size)) == 0
        used = min(capacity, len(want))
        assert size.value == used and data.raw == want[:used].ljust(32, b"Z")


def check_output_pages(endpoint, raw):
    # A short output can use the existing leader pin. The same calls
    # must work from a different thread and across a page boundary.
    page = mmap.PAGESIZE
    with mmap.mmap(-1, page * 2) as buf:
        base = c.addressof(c.c_char.from_buffer(buf))
        fd = endpoint.fileno()
        n = c.c_uint(len(raw))
        for offset in (page - len(raw), page - 1):
            dest = c.c_void_p(base + offset)
            assert lib.getsockname(fd, dest, c.byref(n)) == 0
            assert n.value == len(raw) and buf[offset:offset + n.value] == raw
        results = []

        def query():
            results.append(lib.getsockname(fd, dest, c.byref(n)))
            results.append(endpoint.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE))

        thread = threading.Thread(target=query)
        thread.start()
        thread.join()
        assert results == [0, endpoint.type]
        end = c.c_void_p(base + page)
        assert lib.mprotect(end, page, mmap.PROT_READ) == 0
        try:
            for ptr in (dest, end):
                n.value = len(raw)
                check_error(lib.getsockname(fd, ptr, c.byref(n)), errno.EFAULT)
                n.value = 4
                check_error(lib.getsockopt(fd, socket.SOL_SOCKET, socket.SO_TYPE,
                                            ptr, c.byref(n)), errno.EFAULT)
        finally:
            assert lib.mprotect(end, page, mmap.PROT_READ | mmap.PROT_WRITE) == 0


def check_datagrams(left, right):
    src, dst = left.getsockname(), right.getsockname()
    # Neither a short payload nor MSG_PEEK should damage the source address.
    left.sendto(b"peek", dst)
    assert right.recvfrom(2, socket.MSG_PEEK) == (b"pe", src)
    assert right.recvfrom(9) == (b"peek", src)
    left.sendto(b"", dst)
    assert right.recvfrom(1) == (b"", src)
    left.sendto(b"truncate", dst)
    data = bytearray(b"Z" * 5)
    assert right.recvfrom_into(data, 2, socket.MSG_TRUNC) == (8, src)
    assert data == b"trZZZ"
    try:
        right.recvfrom(1, socket.MSG_DONTWAIT)
        assert False
    except BlockingIOError:
        pass
    timeout = struct.pack("ll", 0, 40000)
    right.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, timeout)
    check_option(right, socket.SO_RCVTIMEO, timeout)
    before = time.monotonic()
    try:
        right.recvfrom(1)
        assert False
    except BlockingIOError:
        assert time.monotonic() - before >= 0.02
    right.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 1, 0))

    def send_later():
        time.sleep(0.015)
        left.sendto(b"wake", dst)

    task = threading.Thread(target=send_later)
    task.start()
    assert right.recvfrom(4) == (b"wake", src)
    task.join()


def check_messages(left, right):
    src, dst = left.getsockname(), right.getsockname()
    left.sendto(b"scatter", dst)
    one, two = bytearray(2), bytearray(3)
    n, control, flags, peer = right.recvmsg_into(
        [one, two], 128, socket.MSG_PEEK | socket.MSG_CMSG_CLOEXEC)
    assert n == 5 and one + two == b"scatt" and peer == src
    assert flags == socket.MSG_TRUNC | socket.MSG_CMSG_CLOEXEC and not control
    assert right.recvmsg(16) == (b"scatter", [], 0, src)
    # Linux amd64 mmsghdr with four bytes of padding after msg_len.
    names = [c.create_string_buffer(32) for _ in range(3)]
    payloads = [c.create_string_buffer(4) for _ in range(3)]
    vectors = [c.create_string_buffer(struct.pack("QQ", c.addressof(p), 4)) for p in payloads]
    batch = c.create_string_buffer(3 * 64)
    for i in range(3):
        struct.pack_into("=8Q", batch, i * 64, c.addressof(names[i]), 32,
                         c.addressof(vectors[i]), 1, 0, 0, 0, 0)
    left.sendto(b"first", dst)
    left.sendto(b"end", dst)
    # MSG_WAITFORONE makes the third empty receive nonblocking.
    assert lib.recvmmsg(right.fileno(), batch, 3, 0x10000, None) == 2
    for i, (data, flags) in enumerate([(b"firs", socket.MSG_TRUNC), (b"end", 0)]):
        entry = struct.unpack_from("=8Q", batch, i * 64)
        assert entry[1] == (16 if left.family == socket.AF_INET else 28)
        assert entry[6:] == (flags, len(data))
        assert names[i].raw[2:4] == struct.pack("!H", src[1])
        assert payloads[i].raw[:len(data)] == data
    assert not any(payloads[2].raw)


with open("/dev/null", "rb") as regular:
    check_error(lib.getsockname(regular.fileno(), None, None), errno.ENOTSOCK)
    check_error(lib.getpeername(-1, None, None), errno.EBADF)

with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as left, \
        socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as right:
    check_name(left, b"\x01\x00")
    check_error(lib.getpeername(left.fileno(), None, None), errno.ENOTCONN)
    binary_name = b"\0" + os.urandom(106) + b"\0"
    right.bind(binary_name)
    left.bind(b"\0a\0" + os.urandom(8))
    left.connect(binary_name)
    with left.dup() as alias:
        check_name(alias, b"\x01\x00" + binary_name, peer=True)
        check_option(alias, socket.SO_TYPE, struct.pack("i", socket.SOCK_DGRAM))
    check_name(right, b"\x01\x00" + binary_name)
    check_output_pages(right, b"\x01\x00" + binary_name)
    check_datagrams(left, right)

for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    with socket.socket(family, socket.SOCK_DGRAM) as left, \
            socket.socket(family, socket.SOCK_DGRAM) as right:
        left.bind((host, 0))
        right.bind((host, 0))
        check_datagrams(left, right)
        check_messages(left, right)
    with socket.socket(family) as server:
        server.bind((host, 0))
        server.listen()
        check_option(server, socket.SO_ACCEPTCONN, struct.pack("i", 1))
        target = server.getsockname()
        raw = struct.pack("H", family) + struct.pack("!H", target[1])
        if family == socket.AF_INET:
            raw += socket.inet_aton(host) + bytes(8)
        else:
            raw += bytes(4) + socket.inet_pton(family, host) + bytes(4)
        check_name(server, raw)
        with socket.socket(family) as client:
            client.connect(target)
            with server.accept()[0] as accepted:
                check_name(client, raw, peer=True)
                check_name(accepted, raw)
                check_output_pages(accepted, raw)
                client.sendall(b"stream")
                assert accepted.recvfrom(8) == (b"stream", None)
                client.sendall(b"split")
                a, b = bytearray(2), bytearray(3)
                assert accepted.recvmsg_into([a, b], 0, socket.MSG_WAITALL) == (5, [], 0, None)
                assert a + b == b"split"

print("endpoint semantics passed")
