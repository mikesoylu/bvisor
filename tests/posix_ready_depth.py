"""Wait on queue aliases without other wake sources, including bit 63."""
import ctypes as c
import os
import select
import struct

lib = c.CDLL(None, use_errno=True)
name = f"/queue-wake-{os.getpid()}".encode()
queue = lib.mq_open(name, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600, (c.c_long * 8)(0, 2, 8))
assert queue >= 0 and lib.mq_unlink(name) == 0
alias = os.dup(queue)
none = struct.pack("=Qii48x", 0, 0, 1)
data = c.create_string_buffer(8)


def post(body):
    assert lib.mq_send(queue, body, len(body), 0) == 0, c.get_errno()


def take(body):
    assert lib.mq_receive(alias, data, 8, None) == len(body)
    assert data.raw[:len(body)] == body


for phase in ("space", "unregister", "message"):
    writing = phase != "message"
    if writing:
        post(b"a")
        post(b"b")
    assert lib.syscall(244, alias, none) == 0
    event = select.POLLOUT if writing else select.POLLIN
    children = []
    for style in ("poll", "select", "epoll"):
        pid = os.fork()
        if pid:
            children.append(pid)
            continue
        if style == "poll":
            entries = (c.c_ulong * 64)(*[0xffffffff] * 64)
            entries[0], entries[63] = queue | event << 32, alias | event << 32
            count = lib.syscall(7, entries, 64, 15000)
            assert count == 2 and entries[0] >> 48 == entries[63] >> 48 == event, (count, c.get_errno())
        elif style == "select":
            group = [queue, alias]
            args = ([], group) if writing else (group, [])
            assert select.select(*args, [], 15) == (*args, [])
        else:
            with select.epoll() as poller:
                for fd in (queue, alias):
                    poller.register(fd, event)
                assert dict(poller.poll(15)) == {queue: event, alias: event}
        os._exit(0)
    barrier()
    if phase == "unregister":
        assert lib.syscall(244, alias, None) == 0
        barrier()
    if writing:
        take(b"a")
    else:
        post(b"c")
    for child in children:
        assert os.waitpid(child, 0) == (child, 0)
    if writing:
        take(b"b")
    else:
        take(b"c")
    assert lib.syscall(244, alias, None) == 0
os.close(alias)
os.close(queue)
print("queue depth wakeups passed", flush=True)
