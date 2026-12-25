"""Single submit-and-wait UDP receives, including descriptor reuse."""
import ctypes as c
import errno
import mmap
import os
import socket
import struct
import sys
import threading
import time

if "Ring" not in globals():
    from uring import CQE32, SQE128, Ring, addr, syscall


def delayed_receives(guest):
    q = Ring(8, CQE32 | SQE128)
    counter = os.eventfd(0, os.EFD_NONBLOCK)
    handle = c.c_int(counter)
    listener = socket.socket(2, 2)
    listener.bind(("127.0.0.1", 0))
    sender = socket.socket(2, 2)
    sender.connect(listener.getsockname())
    buf = c.create_string_buffer(40)
    address = c.create_string_buffer(16)
    table = (c.c_ulong * 4)(addr(buf), 2, addr(buf) + 5, 5)
    hdr = c.create_string_buffer(struct.pack("=QI4xQQQQI4x", addr(address), 16, addr(table), 2, 0, 0, 0))

    def arm(op, tag, fd, **options):
        replies = []
        q.push(op, tag, fd, buf=addr(buf) if op == 27 else addr(hdr), length=9 if op == 27 else 1, **options)
        thread = threading.Thread(target=lambda: replies.append(q.submit(1, 1)), daemon=True)
        thread.start()
        deadline = time.monotonic() + 2
        while q.read(q.sq[0]) != q.read(q.sq[1]) and time.monotonic() < deadline:
            time.sleep(.001)
        assert q.read(q.sq[0]) == q.read(q.sq[1])
        time.sleep(.01)
        assert thread.is_alive() and q.read(q.cq[0]) == q.read(q.cq[1])
        return thread, replies

    def done(pair, tag, value, flags=0):
        thread, replies = pair
        thread.join(2)
        assert replies == [1], replies
        result = q.pop()
        assert result == (tag, value, flags), (result, tag, value, flags)

    try:
        syscall(427, q.fd, 4, addr(handle), 1)
        duplicate = listener.dup()
        number = duplicate.fileno()
        pending = arm(27, 81, number, ioprio=1)
        duplicate.close()
        os.dup2(sender.fileno(), number)
        try:
            sender.send(b"preserved")
            done(pending, 81, 9)
            assert buf.raw[:9] == b"preserved" and os.eventfd_read(counter) == 1
        finally:
            os.close(number)
        syscall(427, q.fd, 5, 0, 0)
        syscall(427, q.fd, 7, addr(handle), 1)  # EVENTFD_ASYNC
        # Both the SQE and the iovec table were captured at submission.
        pending = arm(10, 82, listener.fileno(), ioprio=1)
        table[0] = 1
        table[2] = 1
        q.entries[:] = bytes(len(q.entries))
        sender.send(b"0123456789")
        done(pending, 82, 7)
        try:
            os.eventfd_read(counter)
        except BlockingIOError:
            pass
        else:
            raise AssertionError("unexpected workqueue signal")
        syscall(427, q.fd, 5, 0, 0)
        assert buf.raw[:2] == b"01" and buf.raw[5:10] == b"23456"
        assert struct.unpack_from("=I", hdr, 48) == (socket.MSG_TRUNC,)
        assert struct.unpack_from("!H", address, 2)[0] == sender.getsockname()[1]

        def cancel(fd, flags, op, error=None):
            args = c.create_string_buffer(struct.pack("=QiIqqB31x", 83, fd, flags, -1, -1, op))
            return syscall(427, q.fd, 24, addr(args), 1, error=error)

        pending = arm(27, 83, listener.fileno())
        cancel(-1, 32, 6, errno.ENOENT)
        cancel(sender.fileno(), 2, 0, errno.ENOENT)
        assert pending[0].is_alive()
        with listener.dup() as alias:
            assert cancel(alias.fileno(), 2 | 16 | 32, 27) == 0
        done(pending, 83, -errno.ECANCELED)
        assert cancel(-1, 4, 0) == 0
        # An asynchronous tag cancellation posts two CQEs.
        pending = arm(27, 84, listener.fileno())
        q.push(14, 85, buf=84)
        assert q.submit(1, 2) == 1
        pending[0].join(2)
        assert pending[1] == [1]
        assert sorted([q.pop(), q.pop()]) == [(84, -errno.ECANCELED, 0), (85, 0, 0)]
        # After an early wake no stale guest pointer can receive a packet.
        if guest:
            old = buf.raw
            pending = arm(27, 86, listener.fileno())
            q.push(0, 87)
            assert q.submit(1) == 1
            done(pending, 87, 0)
            sender.send(b"intact")
            assert q.submit(0, 1) == 0 and q.pop() == (86, -errno.ECANCELED, 0)
            assert listener.recv(16) == b"intact" and buf.raw == old

        # Legacy and incremental groups release a selection on EAGAIN.
        # No buffer is consumed before the packet is copied.
        group = 904
        q.push(31, 90, 1, buf=addr(buf), length=7, offset=7, buf_index=group)
        assert q.submit(1, 1) == 1 and q.pop() == (90, 0, 0)
        pending = arm(27, 91, listener.fileno(), flags=32, buf_index=group, op_flags=socket.MSG_TRUNC)
        sender.send(b"legacy buffer")
        done(pending, 91, 13, (7 << 16) | 1)
        assert buf.raw[:7] == b"legacy "
        with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as mem:
            base = addr(c.c_char.from_buffer(mem))
            args = c.create_string_buffer(struct.pack("=QIHH24x", base, 4, group, 2))
            struct.pack_into("=QIHH", mem, 0, addr(buf), 8, 9, 1)
            syscall(427, q.fd, 22, addr(args), 1)
            # Use one iovec to limit the incoming message.
            struct.pack_into("=Q", hdr, 24, 1)
            table[1] = 4
            pending = arm(10, 92, listener.fileno(), flags=32, buf_index=group)
            assert struct.unpack_from("=QI", mem) == (addr(buf), 8)
            sender.send(b"data!")
            done(pending, 92, 4, (9 << 16) | 17)
            assert struct.unpack_from("=QI", mem) == (addr(buf) + 4, 4)
            pending = arm(27, 93, listener.fileno(), flags=32, buf_index=group)
            assert cancel(-1, 4, 0) == 1
            done(pending, 93, -errno.ECANCELED)
            assert struct.unpack_from("=QI", mem) == (addr(buf) + 4, 4)
            pending = arm(27, 94, listener.fileno(), flags=32, buf_index=group)
            sender.send(b"tail")
            done(pending, 94, 4, (9 << 16) | 1)
            assert buf.raw[:8] == b"datatail"
            clear = c.create_string_buffer(struct.pack("=QIHH24x", 0, 0, group, 0))
            syscall(427, q.fd, 23, addr(clear), 1)

        def linked(tag, ns, send=None, minimum=2):
            ts = (c.c_long * 2)(ns // 10**9, ns % 10**9)
            previous = buf.raw
            q.push(27, tag, listener.fileno(), buf=addr(buf), length=9, flags=4, ioprio=int(tag != 103))
            q.push(15, tag + 1, buf=addr(ts), length=1)
            if send is not None:
                trigger = threading.Timer(.04, sender.send, args=(send,))
                trigger.start()
            assert q.submit(2, minimum) == 2
            if minimum == 1:
                assert q.submit(0, 2) == 0
            result = sorted([q.pop(), q.pop()])
            if send is None:
                assert result == [(tag, -errno.ECANCELED, 0), (tag + 1, -errno.ETIME, 0)], result
                assert buf.raw == previous
            else:
                trigger.join(2)
                assert result == [(tag, len(send), 0), (tag + 1, -errno.ECANCELED, 0)], result
                assert buf.raw[:len(send)] == send
        linked(101, 20_000_000)
        linked(103, 1_000_000_000, b"ok", minimum=1)
        linked(105, 1_000_000_000, b"second")

        # Read shutdown wakes the blocking operation with EOF. Linux
        # continues to distinguish explicit nonblocking calls.
        listener.connect(sender.getsockname())
        table[0] = addr(buf)
        struct.pack_into("=QI", hdr, 40, 4, 2)
        pending = arm(10, 107, listener.fileno())
        listener.shutdown(socket.SHUT_RD)
        done(pending, 107, 0)
        assert struct.unpack_from("=I", hdr, 8) == (0,)
        assert struct.unpack_from("=QI", hdr, 40) == (0, 0)
        for flag, want in [(0, 0), (socket.MSG_DONTWAIT, -errno.EAGAIN)]:
            q.push(27, 108, listener.fileno(), buf=addr(buf), length=9, op_flags=flag)
            assert q.submit(1, 1) == 1 and q.pop() == (108, want, 0)
        sender.send(b"queued")
        q.push(27, 109, listener.fileno(), buf=addr(buf), length=9)
        assert q.submit(1, 1) == 1 and q.pop() == (109, 6, 0)
        assert buf.raw[:6] == b"queued"
    finally:
        listener.close()
        sender.close()
        os.close(counter)
        q.close()


if __name__ == "__main__":
    delayed_receives(sys.argv[1:] == ["guest"])
    os.write(1, b"udp wait\n")
