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

        # An overlapping second vector replaces only the shared suffix.
        # The result is shorter than the total capacity.
        writer.sendall(b'abcdefgh')
        out = bytearray(b'!' * 16)
        views = [memoryview(out)[2:6], bytearray(), memoryview(out)[4:]]
        assert os.readv(alias.fileno(), views) == 8
        assert out == b'!!abefgh!!!!!!!!'

        # A page split can take a valid 1024-entry array over the host
        # scatter limit. It still consumes the payload exactly once.
        area = lib.mmap(None, 8192, 3, 0x22, -1, 0)
        assert area != ct.c_void_p(-1).value
        try:
            vectors = (ct.c_ulong * 2048)()
            vectors[0:2] = area + 4095, 2
            for i in range(1, 1024):
                vectors[2*i:2*i+2] = area + (1023 - i), 1
            payload = bytes(i % 251 for i in range(1025))
            writer.sendall(payload)
            assert lib.readv(alias.fileno(), vectors, 1024) == 1025
            assert ct.string_at(area + 4095, 2) == payload[:2]
            assert ct.string_at(area, 1023)[::-1] == payload[2:]
        finally:
            assert lib.munmap(ct.c_void_p(area), 8192) == 0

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
        # Both the configured minimum and the shorter user request
        # can be the effective target. Exercise low and high aliases.
        for fd in (reader.fileno(), alias.fileno()):
            for width in (2, 4):
                for i in range(4):
                    payload = bytes([i + 1]) * width
                    writer.sendall(payload)
                    assert os.read(fd, 2 if width == 2 else 32) == payload
                    writer.sendall(payload)
                    out = bytearray(b'?' * 32)
                    end = 2 if width == 2 else 32
                    views = [memoryview(out)[:1], bytearray(), memoryview(out)[1:end]]
                    assert os.readv(fd, views) == width
                    assert out[:width] == payload and out[width:] == b'?' * (32 - width)
        writer.sendall(b'xy')
        start = time.monotonic()
        out = bytearray(b'----')
        assert os.readv(reader.fileno(), [memoryview(out)[:1], memoryview(out)[1:]]) == 2
        assert out == b'xy--' and .035 < time.monotonic() - start < 2
        writer.sendall(b'ab')
        start = time.monotonic()
        assert os.read(alias.fileno(), 4) == b'ab' and .035 < time.monotonic() - start < 2
        # A ready low-water prefix need not satisfy WAITALL. A timeout
        # returns the original prefix, and DONTWAIT never waits for more.
        writer.sendall(b'four')
        start = time.monotonic()
        assert reader.recv(8, socket.MSG_WAITALL) == b'four'
        assert .035 < time.monotonic() - start < 2
        writer.sendall(b'x')
        assert reader.recv(8, socket.MSG_WAITALL | socket.MSG_DONTWAIT) == b'x'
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
