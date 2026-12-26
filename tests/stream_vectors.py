"""TCP readv on high, low and duplicated endpoints with disjoint destinations."""
import ctypes as ct
import errno
import os
import socket
import struct
import time


def exercise(writer, reader):
    with reader.dup() as alias:
        for blocking in (True, False):
            reader.setblocking(blocking)
            for width in (1, 1025, 16384):
                payload = bytes(i % 251 for i in range(width))
                writer.sendall(payload)
                assert os.read(alias.fileno(), 0) == b''
                assert os.read(alias.fileno(), 65536) == payload
            for width in (1, 65, 1024):
                payload = bytes(i % 251 for i in range(width))
                out = bytearray([254] * (width * 2))
                parts = [memoryview(out)[i:i+1] for i in range(2*width-2, -1, -2)]
                writer.sendall(payload)
                assert os.readv(alias.fileno(), parts) == width
                assert out[::2][::-1] == payload and out[1::2] == bytes([254]) * width
        try:
            os.readv(alias.fileno(), [bytearray(1)])
            raise AssertionError('empty nonblocking receive')
        except BlockingIOError:
            pass
        alias.setblocking(True)

        # A read-only VMA in the destination set must keep the native
        # fault boundary. The byte remains available to the next call.
        lib = ct.CDLL(None, use_errno=True)
        lib.mmap.restype = ct.c_void_p
        page = lib.mmap(None, 4096, 1, 0x22, -1, 0)
        assert page != ct.c_void_p(-1).value
        try:
            vector = (ct.c_ulong * 2)(page, 1)
            writer.sendall(b'x')
            assert lib.readv(alias.fileno(), vector, 1) == -1 and ct.get_errno() == errno.EFAULT
            assert lib.read(alias.fileno(), ct.c_void_p(page), 1) == -1 and ct.get_errno() == errno.EFAULT
            assert ct.c_ubyte.from_address(page).value == 0
            assert reader.recv(1, socket.MSG_DONTWAIT) == b'x'
        finally:
            assert lib.munmap(ct.c_void_p(page), 4096) == 0

        # A short receive into a larger unaligned 64 KiB output buffer
        # must leave both the prefix and all bytes past the result intact.
        area = lib.mmap(None, 73728, 3, 0x22, -1, 0)
        assert area != ct.c_void_p(-1).value
        try:
            address = area + 4095
            ct.memset(ct.c_void_p(area), 0xA7, 73728)
            data = bytes(i % 251 for i in range(32769))
            writer.sendall(data)
            assert lib.read(alias.fileno(), ct.c_void_p(address), 65536) == len(data)
            assert ct.string_at(address, len(data)) == data
            assert ct.c_ubyte.from_address(address - 1).value == 0xA7
            assert ct.string_at(address + len(data), 65536 - len(data)) == bytes([0xA7]) * (65536 - len(data))
        finally:
            assert lib.munmap(ct.c_void_p(area), 73728) == 0

        # An empty blocking receive and a short prefix still observe
        # SO_RCVTIMEO on the shared open description.
        alias.setsockopt(1, socket.SO_RCVTIMEO, struct.pack('ll', 0, 70000))
        start = time.monotonic()
        try:
            os.readv(reader.fileno(), [bytearray(1), bytearray(3)])
            raise AssertionError('missing receive timeout')
        except BlockingIOError:
            assert .035 < time.monotonic() - start < 2
        alias.setsockopt(1, socket.SO_RCVLOWAT, 4)
        writer.sendall(b'xy')
        start = time.monotonic()
        out = bytearray(b'----')
        assert os.readv(reader.fileno(), [memoryview(out)[:1], memoryview(out)[1:]]) == 2
        assert out == b'xy--' and .035 < time.monotonic() - start < 2
        writer.sendall(b'ab')
        start = time.monotonic()
        assert os.read(alias.fileno(), 4) == b'ab' and .035 < time.monotonic() - start < 2
        alias.setsockopt(1, socket.SO_RCVLOWAT, 1)
        alias.setsockopt(1, socket.SO_RCVTIMEO, bytes(16))


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            exercise(client, peer)
            exercise(peer, client)
            peer.shutdown(socket.SHUT_WR)
            assert not os.read(client.fileno(), 1)

left, right = socket.socketpair()
with left, right:
    left.sendall(b'local')
    data = bytearray(5)
    assert os.readv(right.fileno(), [data]) == 5 and data == b'local'
print('TCP vector reads passed')
