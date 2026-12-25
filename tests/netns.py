"""Namespace references on a route socket with no assigned peer IDs."""
import errno
import os
import socket
import struct


def attr(kind, value):
    return struct.pack("=HHI", 8, kind, value)


def request(attrs, dump=False):
    return struct.pack("=IHHIII", 20 + len(attrs), 90, 0x301 if dump else 1, 78, 0, 0) + attrs


def answer(packet, error=0, dump=False):
    reply = sock.recv(4096)
    port = sock.getsockname()[0]
    if not dump and not error:
        assert reply == struct.pack("=IHHIII", 28, 88, 0, 78, port, 0) + attr(1, 0xffffffff), reply
    elif dump:
        assert reply == struct.pack("=IHHIIi", 20, 3, 2, 78, port, -error), reply
    else:
        n, kind, flags, seq, pid, code = struct.unpack_from("=IHHIIi", reply)
        assert (n, kind, flags, seq, pid, code) == (20 + ((len(packet) + 3) & ~3), 2, 0, 78, port, -error), reply
        assert reply[20:n] == packet + bytes(-len(packet) % 4)


def query(attrs, error=0, *, dump=False):
    packet = request(attrs, dump)
    assert sock.send(packet) == len(packet)
    answer(packet, error, dump)


with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
    sock.settimeout(3)
    sock.bind((0, 0))
    if "barrier" in globals():
        sock.setsockopt(270, 12, 1)
        fd = os.open("/proc/self/ns/net", os.O_RDONLY)
        packet = request(attr(3, fd))
        assert sock.send(packet) == len(packet)
        os.close(fd)
        barrier()
        answer(packet)
        query(attr(2, os.getpid()))
        print("namespace restored")
    else:
        fd = os.open("/proc/self/ns/net", os.O_RDONLY)
        other = os.open("/proc/self/ns/pid", os.O_RDONLY)
        path = os.open("/proc/self/ns/net", os.O_PATH)
        for strict in (0, 1):
            sock.setsockopt(270, 12, strict)
            invalid = errno.EINVAL if strict else 0
            query(b"", dump=True)
            query(attr(1, 0), invalid, dump=True)
            query(attr(4, 4), invalid, dump=True)
            query(b"", errno.EINVAL)
            query(attr(3, fd))
            query(attr(2, os.getpid()))
            query(attr(2, 0), errno.ESRCH)
            query(attr(2, 0x7fffffff), errno.ESRCH)
            query(attr(1, 0), errno.ENOENT)
            query(attr(3, fd) + attr(4, 9), errno.EINVAL)
            query(attr(3, fd) + attr(5, 2), invalid)
            query(attr(3, fd) + b"x", invalid)
            query(attr(3, other), errno.EINVAL)
            query(attr(3, sock.fileno()), errno.EINVAL)
            query(attr(3, 0x7fffffff), errno.EBADF)
            query(attr(3, path), errno.EBADF)
            query(attr(3, other) + attr(2, os.getpid()))
            query(attr(3, other) + attr(3, fd))
            query(attr(3, fd) + attr(2, 0), errno.ESRCH)
            query(struct.pack("=HHI", 6, 3, 0), errno.ERANGE)
        alias = os.dup(fd)
        os.close(fd)
        query(attr(3, fd), errno.EBADF)
        query(attr(3, alias))
        os.dup2(other, alias)
        query(attr(3, alias), errno.EINVAL)
        for handle in (other, path, alias):
            os.close(handle)
        child = os.fork()
        if not child:
            query(attr(2, os.getppid()))
            query(attr(2, os.getpid()))
            os._exit(0)
        assert os.waitpid(child, 0) == (child, 0)
        query(attr(2, child), errno.ESRCH)
