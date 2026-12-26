"""Exercise Linux address-only binds through TCP and UDP socket aliases."""
import ctypes
import struct
import socket


def deferred(sock, source):
    with sock.dup() as alias:
        alias.setsockopt(socket.IPPROTO_IP, 24, 1)  # IP_BIND_ADDRESS_NO_PORT
        assert sock.getsockopt(socket.IPPROTO_IP, 24) == 1
        alias.bind((source, 0))
    assert sock.getsockname()[:2] == (source, 0)


def limit(sock):
    with open("/proc/sys/net/ipv4/ip_local_port_range") as table:
        low, high = map(int, table.read().split())
    start = low + (high - low) // 3
    stop = min(start + 255, high)
    bounds = struct.pack("=HH", start, stop)
    with sock.dup() as alias:
        alias.setsockopt(socket.IPPROTO_IP, 51, bounds)  # IP_LOCAL_PORT_RANGE
        assert sock.getsockopt(socket.IPPROTO_IP, 51, 4) == bounds
    return start, stop


def streams(family, host, source):
    with socket.socket(family) as listener, socket.socket(family) as writer:
        deferred(listener, host)
        lo, hi = limit(listener)
        listener.listen()
        assert lo <= listener.getsockname()[1] <= hi
        deferred(writer, source)
        lo, hi = limit(writer)
        writer.connect(listener.getsockname())
        with listener.accept()[0] as reader:
            assert lo <= writer.getsockname()[1] <= hi
            assert writer.getsockname()[0] == source
            assert reader.getpeername() == writer.getsockname()
            assert reader.getsockopt(socket.IPPROTO_IP, 24) == 1
            writer.sendall(b"hello")
            assert reader.recv(5) == b"hello"


def datagrams(family, host, source):
    with socket.socket(family, socket.SOCK_DGRAM) as sender, socket.socket(family, socket.SOCK_DGRAM) as reader:
        reader.bind((host, 0))
        lo, hi = limit(sender)
        deferred(sender, source)
        sender.setsockopt(socket.IPPROTO_IP, 24, 0)
        assert sender.getsockname()[:2] == (source, 0)
        for connected in (False, True):
            if connected:
                sender.connect(reader.getsockname())
                assert sender.getsockname()[1] != 0
                sender.send(b"hello")
            else:
                sender.sendto(b"hello", reader.getsockname())
            data, addr = reader.recvfrom(64)
            assert data == b"hello" and addr[0] == source and addr == sender.getsockname()
            assert lo <= addr[1] <= hi
            # Disconnect via AF_UNSPEC. Only the address is retained.
            raw = ctypes.create_string_buffer(16)
            assert ctypes.CDLL(None).connect(sender.fileno(), raw, len(raw)) == 0
            assert sender.getsockname()[:2] == (source, 0)
        sender.setsockopt(socket.IPPROTO_IP, 51, 0)
        assert sender.getsockopt(socket.IPPROTO_IP, 51) == 0


for family, host, source in ((socket.AF_INET, "127.0.0.1", "127.0.0.2"), (socket.AF_INET6, "::1", "::1")):
    streams(family, host, source)
    datagrams(family, host, source)
print("Deferred binding passed")
