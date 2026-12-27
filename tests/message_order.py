"""System V queue order across typed removal, slot reuse and IPC_STAT."""
import ctypes as c
import errno
import random
import struct

lib = c.CDLL(None, use_errno=True)
lib.msgrcv.argtypes = [c.c_int, c.c_void_p, c.c_size_t, c.c_long, c.c_int]
now, noerror, exclude, copy = 2048, 4096, 8192, 16384
queue = lib.msgget(0, 0o600)
assert queue >= 0
messages = []
sequence = 0


def send(kind, width=4):
    global sequence
    sequence += 1
    payload = sequence.to_bytes(4, "little")[:width]
    assert lib.msgsnd(queue, struct.pack("q", kind) + payload, len(payload), now) == 0
    messages.append((kind, payload))


def read(selector=0, flags=0, size=4):
    if flags & copy:
        index = selector if 0 <= selector < len(messages) else None
    elif selector < 0:
        choices = [(kind, i) for i, (kind, _) in enumerate(messages) if kind <= -selector]
        index = min(choices)[1] if choices else None
    else:
        index = next((i for i, (kind, _) in enumerate(messages)
                      if selector == 0 or (kind != selector if flags & exclude else kind == selector)), None)
    out = c.create_string_buffer(8 + size)
    n = lib.msgrcv(queue, out, size, selector, now | flags)
    if index is None:
        assert n == -1 and c.get_errno() == errno.ENOMSG, (selector, flags, n, c.get_errno())
        return
    kind, body = messages[index]
    if len(body) > size and not flags & noerror:
        assert n == -1 and c.get_errno() == errno.E2BIG
        return
    assert n == min(size, len(body)) and out.raw[:8+n] == struct.pack("q", kind) + body[:n], (
        selector, flags, index, kind, body, n, out.raw, c.get_errno())
    if not flags & copy:
        messages.pop(index)


def check():
    info = c.create_string_buffer(120)
    assert lib.msgctl(queue, 2, info) == 0
    assert struct.unpack_from("QQ", info.raw, 72) == (sum(len(b) for _, b in messages), len(messages))
    for pos in {0, 1, len(messages) // 2, len(messages) - 1, len(messages)}:
        if pos >= 0:
            read(pos, copy)


try:
    rng = random.Random(130)
    for kind in range(1, 130):
        send(kind)
    check()
    for kind in (65, 1, 129, 117, 2):
        read(kind)
    for kind in (5, 2, 1, 1, 4):
        send(kind)
    read(-3)
    read(3, exclude)
    read(5, size=2)
    read(5, noerror, size=1)
    check()
    for step in range(600):
        if len(messages) < 96 or (len(messages) < 180 and rng.randrange(2)):
            send(rng.randint(1, 32), rng.randint(0, 4))
        else:
            selector = rng.choice([0, rng.randint(1, 33), -rng.randint(1, 33), -(1 << 63)])
            read(selector, exclude if selector > 0 and rng.randrange(2) else 0)
        if step % 75 == 0:
            check()
    while messages:
        read()
    check()
    for kind in range(256):
        send(kind + 1, 0)
        read()
    check()
finally:
    assert lib.msgctl(queue, 0, 0) == 0
print("message order passed")
