"""SO_REUSEPORT distributes new flows and keeps datagrams together."""
from contextlib import ExitStack
import select
import socket


def ready(servers):
    active, _, _ = select.select(servers, [], [], 2)
    assert len(active) == 1, active
    return active[0]


def group(family, host, kind):
    stream = kind == socket.SOCK_STREAM
    with ExitStack() as stack:
        unrelated = stack.enter_context(socket.socket(family, kind))
        address = (host, 0)
        servers = []
        for _ in range(3):
            member = stack.enter_context(socket.socket(family, kind))
            member.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            member.bind(address)
            if stream:
                member.listen()
            address = member.getsockname()
            servers.append(member)
        selected = set()
        for _ in range(48):
            with socket.socket(family, kind) as client:
                client.connect(address)
                client.sendall(b"first")
                member = ready(servers)
                selected.add(member)
                if stream:
                    accepted, peer = member.accept()
                    with accepted:
                        assert peer == client.getsockname()
                        assert accepted.recv(5, socket.MSG_WAITALL) == b"first"
                else:
                    assert member.recvfrom(32) == (b"first", client.getsockname())
                    # Closing an unrelated descriptor can move the
                    # last member of the table into the vacant slot.
                    unrelated.close()
                    client.sendall(b"second")
                    assert ready(servers) is member
                    assert member.recvfrom(32) == (b"second", client.getsockname())
        assert len(selected) > 1, (family, kind, selected)


for family, host in ((socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")):
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        group(family, host, kind)

print("Reuseport checks passed")
