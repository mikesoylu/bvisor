"""Compare io_uring MSG_RING with native Linux and resume a queued transfer."""
import ctypes as c
import errno
import os
import sys
import threading
import time

if "Ring" not in globals():
    from uring import CQE32, DISABLED, NO_SQARRAY, SQE128, Ring, addr, syscall, word


def ring_messages(guest):
    sender, target = Ring(8, SQE128), Ring(8, CQE32 | NO_SQARRAY)
    disabled = Ring(2, DISABLED)
    mem = os.memfd_create("message")
    alias = os.dup(target.fd)
    ready = os.eventfd(0, os.EFD_NONBLOCK)
    tag = 0x123456789abcdef0

    def send(result=0, fd=alias, **fields):
        sender.push(40, 91, fd, tag, **fields)
        assert sender.submit(1, 1) == 1
        got = sender.pop()
        assert got == (91, result, 0), (fields, got, result)

    try:
        send(-errno.EBADF, -1)
        send(-errno.EBADFD, mem)
        send(-errno.EBADFD, disabled.fd)
        send(-errno.EINVAL, op_flags=4)
        send(-errno.EINVAL, buf_index=1)
        send(-errno.EINVAL, buf=2)
        send(-errno.EINVAL, addr3=1)
        send(-errno.EINVAL, file_index=1)
        send(-errno.EINVAL, op_flags=1)
        send(-errno.EINVAL, buf=1, length=1)
        send(-errno.EINVAL, sender.fd, buf=1, file_index=1)
        send(-errno.EBADF, buf=1, file_index=1)
        sender.push(40, 90, sender.fd, tag, length=123)
        assert sender.submit(1, 2) == 1
        assert sender.pop() == (tag, 123, 0) and sender.pop() == (90, 0, 0)
        token = c.c_int(ready)
        syscall(427, target.fd, 4, addr(token), 1)
        send(length=0xffffffeb, op_flags=2, file_index=0x12340000)
        assert os.eventfd_read(ready) == 1
        assert target.pop() == (tag, -21, 0x12340000)
        # A blocking enter on another thread wakes as soon as its
        # completion arrives, including when the sender skips its own.
        replies = []
        thread = threading.Thread(target=lambda: replies.append(target.submit(0, 1)))
        thread.start()
        time.sleep(0.01)
        sender.push(40, 41, target.fd, tag + 1, length=42, flags=64)
        assert sender.submit(1) == 1
        thread.join(2)
        assert replies == [0] and target.pop() == (tag + 1, 42, 0)
        assert sender.read(sender.cq[0]) == sender.read(sender.cq[1])
        assert os.eventfd_read(ready) == 1
        syscall(427, target.fd, 5, 0, 0)

        # A preparation error must cancel the previous link. A bad
        # destination only breaks a soft link during execution.
        sender.push(40, 61, alias, tag, flags=4)
        sender.push(40, 62, alias, tag, op_flags=4)
        assert sender.submit(2, 2) == 2
        assert sorted([sender.pop(), sender.pop()]) == [(61, -errno.ECANCELED, 0), (62, -errno.EINVAL, 0)]
        assert target.read(target.cq[0]) == target.read(target.cq[1])
        for link, rc in ((4, -errno.ECANCELED), (8, 0)):
            sender.push(40, 63, mem, tag, flags=link)
            sender.push(0, 64)
            assert sender.submit(2, 2) == 2
            assert sender.pop() == (63, -errno.EBADFD, 0) and sender.pop() == (64, rc, 0)
        if guest:
            for i in range(target.capacity):
                send(length=i)
            send(-errno.EOVERFLOW)
            assert target.read(target.cq[4]) == 1
            for i in range(target.capacity):
                assert target.pop() == (tag, i, 0)
            send(length=33)
            assert target.pop() == (tag, 33, 0)
    finally:
        os.close(alias)
        os.close(ready)
        os.close(mem)
        disabled.close()
        sender.close()
        target.close()


def message_files(guest, checkpoint=None):
    sender, target = Ring(8, 0), Ring(4, CQE32)
    first = os.memfd_create("payload")
    other = os.memfd_create("previous")

    def send(result=0, slot=1, src=1, options=0):
        sender.push(40, 91, target.fd, 991, buf=1, addr3=src, file_index=slot, op_flags=options)
        assert sender.submit(1, 1) == 1
        got = sender.pop()
        assert got == (91, result, 0), (got, result, slot)

    def read(slot):
        out = c.create_string_buffer(16)
        target.push(22, 33, slot, 0, addr(out), 16, flags=1)
        assert target.submit(1, 1) == 1
        assert target.pop() == (33, 7, 0) and out.value == b'payload'

    try:
        os.write(first, b'payload')
        os.write(other, b'not sent')
        items = (c.c_int * 2)(-1, first)
        syscall(427, sender.fd, 2, addr(items), 2)
        send(-errno.ENXIO)
        send(-errno.ENFILE, slot=0xffffffff)
        entries = (c.c_int * 4)(other, -1, -1, -1)
        tags = (word * 4)(431, 0, 0, 0)
        reg = (word * 4)(4, 0, addr(entries), addr(tags))
        syscall(427, target.fd, 13, addr(reg), 32)
        interval = (word * 2)(2 | 1 << 32, 0)
        syscall(427, target.fd, 25, addr(interval), 0)
        send(-errno.EBADF, src=0)
        send(-errno.EBADF, src=2)
        send(-errno.EINVAL, slot=0)
        send(-errno.EINVAL, slot=5)
        send(slot=1, options=1)
        assert target.submit(0, 1) == 0 and target.pop() == (431, 0, 0)
        assert target.read(target.cq[0]) == target.read(target.cq[1])
        read(0)
        send(2, slot=0xffffffff)
        send(-errno.ENFILE, slot=0xffffffff)
        if checkpoint is not None:
            checkpoint()
        assert target.pop() == (991, 2, 0)
        send(slot=2)
        assert target.pop() == (991, 0, 0)
        if guest:
            for i in range(target.capacity):
                sender.push(40, 50, target.fd, i)
                assert sender.submit(1, 1) == 1 and sender.pop() == (50, 0, 0)
            # The slot is installed even if the message CQE does not fit.
            send(-errno.EOVERFLOW, slot=4)
            assert [target.pop() for _ in range(target.capacity)] == [(i, 0, 0) for i in range(target.capacity)]
        syscall(427, sender.fd, 3, 0, 0)
        os.close(first)
        first = -1
        for slot in range(4 if guest else 3):
            read(slot)
        target.push(54, 881, 2, flags=1)
        assert target.submit(1, 1) == 1
        tag, installed, flags = target.pop()
        assert (tag, flags) == (881, 0) and installed >= 0
        assert os.lseek(installed, 0, os.SEEK_CUR) == 7
        os.close(installed)
    finally:
        if first >= 0:
            os.close(first)
        os.close(other)
        sender.close()
        target.close()


if __name__ == "__main__":
    guest = "guest" in sys.argv or "barrier" in globals()
    if "barrier" not in globals():
        ring_messages(guest)
    message_files(guest, globals().get("barrier"))
    os.write(1, b"ring messages\n")
