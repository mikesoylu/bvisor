"""Source address and port selection across UDP disconnection."""
import ctypes
import socket

libc = ctypes.CDLL(None, use_errno=True)
groups = []
for family, loop, any_ip in ((2, "127.0.0.1", "0.0.0.0"), (10, "::1", "::")):
    server = socket.socket(family, socket.SOCK_DGRAM)
    server.bind((loop, 0))
    for source, fixed in ((None, False), (any_ip, False), (loop, False),
                          (any_ip, True), (loop, True)):
        sender = socket.socket(family, socket.SOCK_DGRAM)
        port = 0
        if fixed:
            with socket.socket(family, socket.SOCK_DGRAM) as probe:
                probe.bind((source, 0))
                port = probe.getsockname()[1]
        if source:
            sender.bind((source, port))
        sender.connect(server.getsockname())
        current = sender.getsockname()
        assert current[0] == loop and current[1] > 0
        groups.append((server, sender, sender.dup(), current, (source or any_ip, port)))

if "barrier" in globals():
    barrier()
    barrier()

for server, sender, alias, current, original in groups:
    assert sender.getsockname() == current
    assert alias.getpeername() == server.getsockname()
    assert libc.connect(alias.fileno(), bytes(16), 16) == 0
    assert sender.getsockname()[:2] == original, (sender.getsockname(), original, current)
    if not original[1]:
        with socket.socket(sender.family, socket.SOCK_DGRAM) as probe:
            probe.bind(current)
    sender.connect(server.getsockname())
    assert alias.send(b"x") == 1
    assert server.recvfrom(8) == (b"x", alias.getsockname())

print("UDP disconnect passed")
