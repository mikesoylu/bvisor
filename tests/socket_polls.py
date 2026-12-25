"""Operations common to Linux and a bvisor guest with --iouring enabled."""
import errno
import os
import select
import socket
import sys

# The integration fixture supplies both helpers in its single-file guest.
if "Ring" not in globals():
    from aio import addr, block, call, exchange, get, setup, submit
    from uring import Ring


def socket_watches(checkpoint=None):
    ctx = setup(16)
    ring = Ring(16)
    watches = []
    try:
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_SEQPACKET):
            watches.append(socket.socketpair(type=kind))
        if "host" not in sys.argv:
            for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
                a, b = [socket.socket(family, socket.SOCK_DGRAM) for _ in range(2)]
                a.bind((host, 0))
                b.connect(a.getsockname())
                a.connect(b.getsockname())
                watches.append((a, b))
                with socket.socket(family) as listener:
                    listener.bind((host, 0))
                    listener.listen()
                    client = socket.socket(family)
                    client.connect(listener.getsockname())
                    server, _ = listener.accept()
                    watches.append((server, client))
        requests = []
        for i, (reader, writer) in enumerate(watches):
            exchange(ctx, block(reader.fileno(), 5, select.POLLOUT), select.POLLOUT)
            # Keep only a duplicate. Reusing the number should not change
            # either watch, including across a checkpoint.
            duplicate = reader.dup()
            fd = reader.fileno()
            req = block(fd, 5, select.POLLIN, tag=i)
            requests.append(req)
            assert submit(ctx, req) == 1
            ring.push(6, i, fd, op_flags=select.POLLIN)
            assert ring.submit(1) == 1
            reader.close()
            watches[i] = duplicate, writer
        assert not get(ctx, 0)
        if checkpoint is not None:
            checkpoint()
        for i, (reader, writer) in enumerate(watches):
            data = b'' if reader.type == socket.SOCK_DGRAM else b'message'
            assert writer.send(data) == len(data)
            key = select.POLLIN | select.POLLPRI | select.POLLRDNORM | select.POLLRDBAND
            assert get(ctx, 1) == [(i, addr(requests[i]), key, 0)]
            assert ring.submit(0, 1) == 0 and ring.pop() == (i, select.POLLIN, 0)
            # Immediate polling uses just the requested mask.
            exchange(ctx, block(reader.fileno(), 5, select.POLLIN), select.POLLIN)
            assert reader.recv(32) == data
        reader, writer = watches[0]
        req = block(reader.fileno(), 5, select.POLLIN, tag=91)
        assert submit(ctx, req) == 1
        writer.shutdown(socket.SHUT_WR)
        assert get(ctx, 1) == [(91, addr(req), select.POLLIN, 0)]
        assert reader.recv(1) == b''
        if "host" in sys.argv:
            with socket.socket() as stream, socket.socket(type=socket.SOCK_DGRAM) as datagram:
                for sock in (stream, datagram):
                    submit(ctx, block(sock.fileno(), 5, select.POLLIN), error=errno.EOPNOTSUPP)
                    ring.push(6, 55, sock.fileno(), op_flags=select.POLLIN)
                    assert ring.submit(1, 1) == 1 and ring.pop() == (55, -errno.EOPNOTSUPP, 0)
    finally:
        call(207, ctx)
        ring.close()
        for reader, writer in watches:
            reader.close()
            writer.close()


if __name__ == "__main__":
    socket_watches(globals().get("barrier"))
    os.write(1, b"socket watches\n")
