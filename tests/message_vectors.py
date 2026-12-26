"""Native and virtual IP messages share the Linux iovec limit."""
import ctypes as ct
import errno
import socket

lib = ct.CDLL(None, use_errno=True)


def exercise(sender, receiver, stream):
    for count in (65, 1024):
        source = [bytes([i % 253]) for i in range(count)]
        expected = b''.join(source)
        output = bytearray([254]) * (2*count)
        targets = [memoryview(output)[2*i:2*i+1] for i in range(count)]
        assert sender.sendmsg(source, [], socket.MSG_NOSIGNAL) == count
        assert receiver.recvmsg_into(targets, 0, socket.MSG_WAITALL)[0] == count
        assert output[::2] == expected and all(i == 254 for i in output[1::2])
    # Use a raw header so a userspace library cannot reject it earlier.
    invalid = (ct.c_ulong * 7)(0, 0, 0, 1025, 0, 0, 0)
    assert lib.sendmsg(sender.fileno(), invalid, 0) == -1 and ct.get_errno() == errno.EMSGSIZE
    assert sender.send(b'x') == 1
    assert lib.recvmsg(receiver.fileno(), invalid, 0) == -1 and ct.get_errno() == errno.EMSGSIZE
    assert receiver.recv(8) == b'x'
    if stream:
        return
    pieces = (ct.c_ubyte * 1024)(*(i%253 for i in range(1024)))
    output = (ct.c_ubyte * 1024)()
    batch1, batch2 = (ct.c_ulong * 16)(), (ct.c_ulong * 16)()
    arrays = []
    for buf, batch in ((pieces, batch1), (output, batch2)):
        vec = (ct.c_ulong * 2048)()
        arrays.append(vec)
        for i in range(1024):
            vec[2*i], vec[2*i+1] = ct.addressof(buf) + i, 1
        for i, width in enumerate((65, 1024)):
            batch[8*i+2], batch[8*i+3] = ct.addressof(vec), width
    assert lib.sendmmsg(sender.fileno(), batch1, 2, 0) == 2
    assert (batch1[7], batch1[15]) == (65, 1024)
    assert lib.recvmmsg(receiver.fileno(), batch2, 2, 0, None) == 2
    assert (batch2[7], batch2[15]) == (65, 1024)
    assert bytes(pieces) == bytes(output)


for family, host in ((socket.AF_INET, '127.0.0.1'), (socket.AF_INET6, '::1')):
    with socket.socket(family) as listener, socket.socket(family) as client:
        listener.bind((host, 0))
        listener.listen()
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            exercise(client, peer, True)
    with socket.socket(family, socket.SOCK_DGRAM) as left, socket.socket(family, socket.SOCK_DGRAM) as right:
        right.bind((host, 0))
        left.connect(right.getsockname())
        exercise(left, right, False)
print("IP message vectors passed")
