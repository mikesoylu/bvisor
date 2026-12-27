"""Compare TCP and UDP sockets with private Linux loopback or runsc."""

import argparse
import inspect
import json
from pathlib import Path
import statistics
import subprocess
import tempfile

from compare import fixture


def observe_guest(samples, include_differences=False):
    import ctypes
    import errno
    import fcntl
    import json
    import os
    import select
    import socket
    import struct
    import time

    seen = {}
    timings = {}

    def observe(key, fn):
        try:
            seen[key] = fn()
        except OSError as exc:
            seen[key] = errno.errorcode.get(exc.errno, str(exc.errno))

    def options(s):
        return [s.getsockopt(socket.SOL_SOCKET, key)
                for key in (socket.SO_DOMAIN, socket.SO_TYPE, socket.SO_PROTOCOL)]

    def socket_status(name, sock):
        fd = sock.fileno()
        alias = os.dup(fd)
        mask = os.O_APPEND | os.O_NONBLOCK
        try:
            def flags():
                return fcntl.fcntl(fd, fcntl.F_GETFL) & mask

            def change():
                fcntl.fcntl(alias, fcntl.F_SETFL, mask)
                return flags()

            def clear():
                fcntl.ioctl(alias, 0x5421, struct.pack("i", 0))
                return flags()

            observe(name + " status alias", change)
            observe(name + " status clear", clear)
            observe(name + " status fault", lambda: fcntl.ioctl(alias, 0x5421, 1))
            observe(name + " status retained", flags)
        finally:
            os.close(alias)
            fcntl.fcntl(fd, fcntl.F_SETFL, 0)

    def queued(sock, op):
        return struct.unpack("=i", fcntl.ioctl(sock, op, bytes(4)))[0]

    def output_counts(name, sock):
        observe(name + " output queue", lambda: queued(sock, 0x5411))
        observe(name + " unsent queue", lambda: queued(sock, 0x894B))

    def pending_packet(family, ip):
        with socket.socket(family, 2) as source, socket.socket(family, 2) as sink:
            sink.bind((ip, 0))
            source.sendto(b"first", socket.MSG_MORE, sink.getsockname())
            with source.dup() as alias:
                return queued(alias, 0x5411) >= 5

    def unread(sock):
        size = ctypes.c_int()
        lib = ctypes.CDLL(None, use_errno=True)
        if lib.ioctl(sock.fileno(), 0x541B, ctypes.byref(size)) < 0:
            code = ctypes.get_errno()
            return errno.errorcode.get(code, str(code))
        return size.value

    def wide_messages(name, sender, receiver, flags):
        source = [bytes([i % 251]) for i in range(1024)]
        target = bytearray([254]) * 2048
        outputs = [memoryview(target)[i:i+1] for i in range(2046, -1, -2)]
        sent = sender.sendmsg(source)
        read = receiver.recvmsg_into(outputs, 0, flags)[0]
        seen[name + " full message vectors"] = (sent, read, target[::2][::-1] == b"".join(source),
                                                all(value == 254 for value in target[1::2]))
        observe(name + " oversized vector list", lambda: sender.sendmsg([b""] * 1025))

    def bench(name, sender, receiver, size, stream):
        if not samples:
            return
        # One producer and one consumer in a single task. Include send,
        # receive and byte comparison. Exclude setup and the warmup run.
        payload = b"x" * size
        loops = 512 if size <= 4096 else 256
        elapsed = []
        flags = socket.MSG_WAITALL if stream else 0
        for step in range(samples + 1):
            start = time.perf_counter_ns()
            for _ in range(loops):
                sender.sendall(payload)
                if receiver.recv(size, flags) != payload:
                    raise ValueError("payload mismatch")
            if step:
                elapsed.append((time.perf_counter_ns() - start) / (loops * 1000))
        timings[f"{name} {size:5d} B"] = elapsed

    def bench_readv(sender, receiver, size, count):
        if not samples:
            return
        payload = bytes(range(256)) * (size // 256)
        output = bytearray(size)
        parts = [memoryview(output)[i:i + size // count] for i in range(0, size, size // count)]
        elapsed = []
        for step in range(samples + 1):
            start = time.perf_counter_ns()
            for _ in range(128):
                sender.sendall(payload)
                if os.readv(receiver.fileno(), parts) != size or output != payload:
                    raise ValueError("short TCP readv or payload mismatch")
            if step:
                elapsed.append((time.perf_counter_ns() - start) / 128000)
        timings[f"readv {size // 1024}K/{count}"] = elapsed

    def bench_queries(sender, receiver):
        if not samples:
            return
        loops = 192
        payload = b"peek"
        sender.sendall(payload)
        for label, query, expected in (
            ("peer name", receiver.getpeername, sender.getsockname()),
            ("socket type", lambda: receiver.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE),
             socket.SOCK_STREAM),
            ("recvmsg peek", lambda: receiver.recvmsg(len(payload), 0, socket.MSG_PEEK)[0], payload),
        ):
            elapsed = []
            for step in range(samples + 1):
                start = time.perf_counter_ns()
                for _ in range(loops):
                    if query() != expected:
                        raise ValueError(f"{label} mismatch")
                if step:
                    elapsed.append((time.perf_counter_ns() - start) / (loops * 1000))
            timings[label] = elapsed
        if receiver.recv(len(payload), socket.MSG_WAITALL) != payload:
            raise ValueError("peek consumed data")

    def bench_select(peer):
        if not samples:
            return
        # An empty stream and ready files give the same answer on
        # Linux, runsc and runb. Keep the below-threshold prefix in
        # the correctness probes, where a premature wake is visible.
        files = [os.memfd_create("select")]
        low = peer.getsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT)
        try:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
            while len(files) < 15:
                files.append(os.dup(files[0]))
            for size in (2, 16):
                expected = files[:size - 1]
                readers = [peer, *expected]
                elapsed = []
                for step in range(samples + 1):
                    start = time.perf_counter_ns()
                    for _ in range(192):
                        if select.select(readers, [], [], 0)[0] != expected:
                            raise ValueError("mixed select returned the wrong readers")
                    if step:
                        elapsed.append((time.perf_counter_ns() - start) / 192_000)
                timings[f"select {size}"] = elapsed
        finally:
            peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, low)
            for fd in files:
                os.close(fd)

    def bench_epoll(sender, receiver):
        if not samples:
            return
        # A small event loop with a real bounded write, an epoll wake
        # and a read. Exercise both probe and blocking wait variants.
        payload = bytes(range(128))
        loops = 256
        with select.epoll() as events:
            events.register(receiver, select.EPOLLIN)
            for timeout, label in ((-1, "TCP wait"), (0, "TCP probe")):
                elapsed = []
                for step in range(samples + 1):
                    start = time.perf_counter_ns()
                    for _ in range(loops):
                        sender.sendall(payload)
                        ready = events.poll(timeout, 1) or events.poll(1, 1)
                        if ready != [(receiver.fileno(), select.EPOLLIN)]:
                            raise ValueError("missing TCP readiness")
                        if receiver.recv(len(payload), socket.MSG_WAITALL) != payload:
                            raise ValueError("event-loop payload mismatch")
                    if step:
                        elapsed.append((time.perf_counter_ns() - start) / (loops * 1000))
                timings[label] = elapsed

    def batch_headers(buffer, count, length):
        messages = ctypes.create_string_buffer(count * 64)
        vectors = ctypes.create_string_buffer(count * 16)
        for i in range(count):
            struct.pack_into("=2Q", vectors, i * 16, ctypes.addressof(buffer) + i * length, length)
            struct.pack_into("=8Q", messages, i * 64, 0, 0, ctypes.addressof(vectors) + i * 16, 1, 0, 0, 0, 0)
        return messages, vectors

    def batch_results(name, writer, reader):
        lib = ctypes.CDLL(None, use_errno=True)
        payload = ctypes.create_string_buffer(b"aaaaBBBBccccDDDD", 16)
        output = ctypes.create_string_buffer(12)
        send, send_vectors = batch_headers(payload, 4, 4)
        receive, read_vectors = batch_headers(output, 6, 2)
        with writer.dup() as alias:
            count = lib.sendmmsg(alias.fileno(), send, 4, socket.MSG_DONTWAIT)
        lengths = [struct.unpack_from("=I", send, i * 64 + 56)[0] for i in range(count)]
        seen[name + " sent batch"] = [count, lengths]
        flags = socket.MSG_DONTWAIT | socket.MSG_TRUNC
        delivered = lib.recvmmsg(reader.fileno(), receive, 6, flags, None)
        seen[name + " short batch"] = [delivered, output.raw.hex()]
        seen[name + " batch completion"] = [struct.unpack_from("=I4xI", receive, i * 64 + 48)
                                             for i in range(delivered)]
        seen[name + " batch trailing error"] = reader.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        n = lib.recvmmsg(reader.fileno(), receive, 6, socket.MSG_DONTWAIT, None)
        seen[name + " empty batch"] = [n, ctypes.get_errno() if n < 0 else 0]

    def stamp_buffers(headers, count):
        sources = ctypes.create_string_buffer(count * 32)
        controls = ctypes.create_string_buffer(count * 32)
        for i in range(count):
            struct.pack_into("=QI", headers, i * 64, ctypes.addressof(sources) + i * 32, 32)
            struct.pack_into("=QQ", headers, i * 64 + 32, ctypes.addressof(controls) + i * 32, 32)
        return sources, controls

    def stamp_results(writer, headers, count, sources, controls):
        family = writer.family
        sender, port = writer.getsockname()[:2]
        raw = struct.pack("=H", family) + struct.pack("!H", port)
        raw += (bytes(4) if family == socket.AF_INET6 else b"") + socket.inet_pton(family, sender)
        stamps = [struct.unpack_from("=QIIqq", controls, i * 32) for i in range(count)]
        return {
            "sources": [sources.raw[i * 32:i * 32 + len(raw)] == raw for i in range(count)],
            "source lengths": [struct.unpack_from("=I", headers, i * 64 + 8)[0] for i in range(count)],
            "status": [struct.unpack_from("=QI4xI", headers, i * 64 + 40) for i in range(count)],
            "timestamps": [stamp[:3] == (32, 1, 29) and stamp[3] > 0 and 0 <= stamp[4] < 10**6
                           for stamp in stamps],
        }

    def batch_metadata(name, writer, reader):
        lib = ctypes.CDLL(None, use_errno=True)
        data = ctypes.create_string_buffer(12)
        headers, vectors = batch_headers(data, 3, 4)
        targets = stamp_buffers(headers, 3)
        for i in range(3):
            writer.send(bytes([i + 1]) * 4)
        count = lib.recvmmsg(reader.fileno(), headers, 3, socket.MSG_DONTWAIT, None)
        seen[name + " stamped batch"] = [count, data.raw.hex()]
        for field, value in stamp_results(writer, headers, count, *targets).items():
            seen[name + " batch " + field] = value

    def udp(name, family, ip):
        with socket.socket(family, socket.SOCK_DGRAM) as reader, \
                socket.socket(family, socket.SOCK_DGRAM) as writer:
            reader.bind((ip, 0))
            if include_differences:
                socket_status(name, reader)
                output_counts(name + " idle", reader)
                observe(name + " pending output queue", lambda: pending_packet(family, ip))
            observe(name + " socket", lambda: options(reader))
            observe(name + " unconnected", reader.getpeername)
            writer.connect(reader.getsockname())
            src = writer.getsockname()
            reader.connect(src)
            seen[name + " address"] = (writer.getpeername() == reader.getsockname()
                                       and reader.getpeername() == src and src[0] == ip and src[1] != 0)
            seen[name + " writev"] = os.writev(writer.fileno(), [b"first", b"-second"])
            with reader.dup() as other:
                if not select.select([other], [], [], 1)[0]:
                    raise ValueError("missing UDP payload")
                seen[name + " first datagram size"] = unread(other)
                seen[name + " peek"] = other.recvfrom(3, socket.MSG_PEEK) == (b"fir", src)
                data, extra, flags, address = reader.recvmsg(5)
                seen[name + " truncation"] = [data.decode(), extra, flags, address == src]
            vectors = [bytes([i]) * (i % 7) for i in range(100)]
            seen[name + " vector count"] = writer.sendmsg(vectors)
            seen[name + " vector order"] = reader.recv(4096) == b"".join(vectors)
            wide_messages(name, writer, reader, 0)
            observe(name + " datagram size", lambda: writer.sendmsg([bytes(60000), bytes(6000)]))
            writer.send(b"")
            seen[name + " empty datagram"] = reader.recv(1).hex()
            observe(name + " empty queue", lambda: reader.recv(1, socket.MSG_DONTWAIT).hex())
            batch_results(name, writer, reader)
            reader.setsockopt(socket.SOL_SOCKET, 29, 1)  # SO_TIMESTAMP on amd64
            seen[name + " timestamp option"] = reader.getsockopt(socket.SOL_SOCKET, 29)
            batch_metadata(name, writer, reader)
            writer.send(b"stamp")
            peek = reader.recvmsg(16, 64, socket.MSG_PEEK)
            got = reader.recvmsg(16, 64)
            stamps = [struct.unpack("=qq", data) for level, kind, data in got[1]
                      if level == socket.SOL_SOCKET and kind == 29 and len(data) == 16]
            seen[name + " timestamp record"] = (got == peek and got[0] == b"stamp" and len(stamps) == 1
                                                and stamps[0][0] > 0 and 0 <= stamps[0][1] < 1_000_000)
            reader.setsockopt(socket.SOL_SOCKET, 29, 0)
            if family == socket.AF_INET:
                for size in (128, 4096, 32768):
                    bench("UDP", writer, reader, size, False)

        with socket.socket(family, 2) as sender, socket.socket(family, 2) as receiver:
            receiver.bind((ip, 0))
            target = receiver.getsockname()
            payload = bytes(range(128))
            vector = [payload[i:i+2] for i in range(0, 128, 2)]
            sent = sender.sendmsg(vector, [], 0, target)
            seen[name + " named 64 vectors"] = (sent, receiver.recv(128) == payload)
            if family == socket.AF_INET and samples:
                elapsed = []
                for step in range(samples + 1):
                    start = time.perf_counter_ns()
                    for _ in range(256):
                        sent = sender.sendmsg(vector, [], 0, target)
                        if sent != len(payload) or receiver.recv(128) != payload:
                            raise ValueError("incorrect datagram gather")
                    if step:
                        elapsed.append((time.perf_counter_ns() - start) / (256 * 1000))
                timings["UDP 64 iovec"] = elapsed
            sender.connect(target)
            receiver.close()
            with select.epoll() as events:
                events.register(sender, select.EPOLLIN)
                sender.send(b"closed")
                seen[name + " refusal events"] = [m for _, m in events.poll(1)]
                if include_differences:
                    file_poll(name + " refusal", sender)
                seen[name + " refusal error"] = sender.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                seen[name + " consumed"] = [m for _, m in events.poll(0)]

    def file_poll(label, sock):
        # An always-readable file wakes the call. Socket readiness
        # still depends on the IP state, even with a positive timeout.
        fd = os.memfd_create("ready")
        try:
            for nr in (7, 271):
                rows = (ctypes.c_uint64 * 2)(fd | (1 << 32), sock.fileno() | (1 << 32))
                timeout = (ctypes.c_long * 2)(0, 500_000_000)
                rc = ctypes.CDLL(None).syscall(nr, rows, 2, timeout if nr == 271 else 0, 0, 8)
                seen[f"{label} file poll {nr}"] = [rc, rows[0] >> 48, rows[1] >> 48]
        finally:
            os.close(fd)

    def mask_waits(name, peer):
        lib = ctypes.CDLL(None, use_errno=True)
        sigset = (ctypes.c_ulong * 16)()
        if lib.sigprocmask(0, None, sigset):
            raise ValueError("cannot read signal mask")
        fd = peer.fileno()
        for label, mask in (("null", None), ("same", sigset)):
            bits = (ctypes.c_ulong * 16)()
            bits[fd // 64] = 1 << (fd % 64)
            timeout = (ctypes.c_long * 2)()
            count = lib.pselect(fd + 1, bits, None, None, timeout, mask)
            seen[name + " mask pselect " + label] = [count, any(bits)]
        timeout = (ctypes.c_long * 2)()
        row = ctypes.c_uint64(fd | (1 << 32))
        ready = lib.ppoll(ctypes.byref(row), 1, timeout, sigset)
        seen[name + " mask ppoll"] = [ready, row.value >> 48]
        with select.epoll() as group:
            group.register(peer, select.EPOLLIN)
            for nr in (281, 441):
                event = (ctypes.c_ubyte * 12)()
                rc = lib.syscall(nr, group.fileno(), event, 1, timeout if nr == 441 else 0, sigset, ctypes.c_size_t(8))
                seen[f"{name} mask epoll {nr}"] = [rc, event[0]]

    def epoll_rotation(name, peer):
        # A short TCP prefix must stay hidden even if more counters are
        # ready than fit in the caller's result array. Compare complete
        # rotations without assuming any initial registration order.
        targets = [os.eventfd(1) for _ in range(4)]
        try:
            with select.epoll() as watches:
                slot = os.dup(peer.fileno())
                watches.register(slot, select.EPOLLIN)
                os.close(slot)
                seen[name + " closed epoll target"] = not watches.poll(0)
                os.dup2(targets[0], slot)
                try:
                    seen[name + " reused epoll target"] = not watches.poll(0)
                    watches.register(slot, select.EPOLLIN)
                    seen[name + " repeated epoll target"] = watches.poll(0) == [(slot, select.EPOLLIN)]
                finally:
                    os.close(slot)
            with select.epoll() as group:
                for target in [peer, *targets]:
                    group.register(target, select.EPOLLIN)
                expected = sorted((fd, select.EPOLLIN) for fd in targets)
                for size in (1, 2):
                    batch = [row for _ in range(4 // size) for row in group.poll(0, size)]
                    seen[f"{name} epoll rotation {size}"] = sorted(batch) == expected
        finally:
            for target in targets:
                os.close(target)

    def mixed_sources(name, peer):
        # Keep the short TCP prefix queued for each timeout and wake.
        # The Linux reference has a private IPC namespace as well.
        lib = ctypes.CDLL(None, use_errno=True)

        def tested(label, fd, mask):
            if fd < 0:
                seen[name + " mixed " + label] = errno.errorcode.get(ctypes.get_errno())
                return
            try:
                group = select.poll()
                group.register(fd, mask)
                group.register(peer, select.POLLIN)
                seen[name + " mixed " + label] = [
                    ["peer" if n == peer.fileno() else "aux", m] for n, m in group.poll(5)]
            finally:
                os.close(fd)

        fd = os.memfd_create("mixed")
        try:
            sets = select.select([peer, fd], [fd], [peer, fd], 0)
            seen[name + " mixed select"] = [sets[0] == [fd], sets[1] == [fd], not sets[2]]
            seen[name + " mixed except"] = not any(select.select([peer], [], [fd], .005))
        finally:
            os.close(fd)
        tested("priority", os.memfd_create("priority"), select.POLLPRI)
        tested("program", os.open("/usr/bin/python3", os.O_RDONLY), select.POLLPRI)
        tested("null", os.open("/dev/null", os.O_RDONLY), select.POLLPRI)
        tested("watch", lib.inotify_init1(os.O_NONBLOCK), select.POLLIN)
        selector = ctypes.c_ulong(1 << 9)
        tested("signal", lib.syscall(289, -1, ctypes.byref(selector), 8, os.O_NONBLOCK), select.POLLIN)
        queue_name = b"/mixed-%d" % os.getpid()
        attr = (ctypes.c_long * 8)(0, 1, 4, 0)
        queue = lib.mq_open(queue_name, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NONBLOCK, 0o600, attr)
        if queue >= 0 and lib.mq_unlink(queue_name):
            raise ValueError("cannot unlink queue")
        tested("queue", queue, select.POLLIN)

    def mixed_wait(name, family, ip):
        # Native Linux keeps the short prefix out of the readable set
        # when the other descriptor is an anonymous pipe.
        with socket.socket(family) as listener, socket.socket(family) as client, select.epoll() as ep:
            listener.bind((ip, 0))
            listener.listen()
            client.connect(listener.getsockname())
            with listener.accept()[0] as peer:
                peer.setsockopt(1, socket.SO_RCVLOWAT, 4)
                peer.setsockopt(1, socket.SO_RCVTIMEO, struct.pack("ll", 1, 0))
                client.sendall(b"ab")
                if peer.recvmsg(2, 0, socket.MSG_PEEK | socket.MSG_WAITALL)[0] != b"ab":
                    raise ValueError("missing short prefix")
                reader, writer = os.pipe()
                edges = {}
                try:
                    for label, mode in (("edge", select.EPOLLET), ("one-shot", select.EPOLLONESHOT),
                                        ("edge one-shot", select.EPOLLET | select.EPOLLONESHOT)):
                        events = edges[label] = select.epoll()
                        events.register(peer, select.EPOLLIN | mode)
                        seen[f"{name} {label} short"] = not events.poll(0)
                    poll = select.poll()
                    for target in (reader, peer):
                        poll.register(target, select.POLLIN)
                        ep.register(target, select.EPOLLIN)
                    file_poll(name + " lowat", peer)
                    mixed_sources(name, peer)
                    epoll_rotation(name, peer)
                    mask_waits(name, peer)
                    seen[name + " lowat poll"] = not poll.poll(0)
                    seen[name + " lowat epoll"] = not ep.poll(0)
                    os.write(writer, b"w")
                    seen[name + " pipe wake poll"] = poll.poll(100) == [(reader, select.POLLIN)]
                    seen[name + " pipe wake epoll"] = ep.poll(.1) == [(reader, select.EPOLLIN)]
                    seen[name + " pipe wake select"] = select.select([reader, peer], [], [], .1)[0] == [reader]
                    os.read(reader, 1)
                    client.sendall(b"cd")
                    # A send can return before the peer receives the
                    # suffix. Wait for the full queue without consuming
                    # any readiness edge or the bytes under test.
                    deadline = time.monotonic() + 1
                    while unread(peer) != 4 and time.monotonic() < deadline:
                        time.sleep(.001)
                    data = peer.recvmsg(4, 0, socket.MSG_WAITALL | socket.MSG_PEEK)[0]
                    if data != b"abcd":
                        raise ValueError(f"missing complete record: {data!r}")
                    for label, events in edges.items():
                        seen[f"{name} {label} ready"] = events.poll(0) == [(peer.fileno(), select.EPOLLIN)]
                        seen[f"{name} {label} consumed"] = not events.poll(0)
                    file_poll(name + " complete", peer)
                    if peer.recvmsg(4, 0, socket.MSG_WAITALL)[0] != b"abcd":
                        raise ValueError("short prefix changed")
                finally:
                    for events in edges.values():
                        events.close()
                    os.close(reader)
                    os.close(writer)

    def tcp(name, family, ip):
        if include_differences:
            mixed_wait(name, family, ip)
        with socket.socket(family) as idle, socket.socket(family, 2) as udp, select.epoll() as events:
            events.register(idle, select.EPOLLIN)
            events.register(udp, select.EPOLLIN)
            seen[name + " idle hangup"] = [m for _, m in events.poll(0)]
            read, write, _ = select.select([idle, udp], [idle], [], 0)
            seen[name + " idle readable"] = read == [idle]
            if include_differences:
                file_poll(name + " idle", idle)
                output_counts(name + " idle", idle)
                seen[name + " idle writable"] = write == [idle]
        with socket.socket(family) as server, socket.socket(family) as client:
            server.bind((ip, 0))
            server.listen()
            client.connect(server.getsockname())
            with server.accept()[0] as peer:
                client.sendall(b"abcdefgh")
                if not select.select([peer], [], [], 1)[0]:
                    raise ValueError("missing TCP payload")
                seen[name + " unread stream bytes"] = unread(peer)
                data = bytearray(b"--------")
                observe(name + " truncate peek", lambda: peer.recv_into(
                    data, 4, socket.MSG_TRUNC | socket.MSG_PEEK | socket.MSG_DONTWAIT))
                seen[name + " truncate output"] = data.decode()
                observe(name + " error queue", lambda: peer.recv_into(
                    data, 8, socket.MSG_ERRQUEUE | socket.MSG_DONTWAIT))
                # Check queue isolation in both modes. Compare errno
                # only on request, since Linux and runsc differ here.
                if not include_differences:
                    seen.pop(name + " error queue")
                observe(name + " ordinary queue", lambda: peer.recv(8, socket.MSG_DONTWAIT).decode())
        with socket.socket(family) as offered, offered.dup() as alias:
            alias.setsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG, 1200)
            seen[name + " advertised segment setting"] = offered.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
        with socket.socket(family) as passive, socket.socket(family) as client:
            passive.setsockopt(socket.IPPROTO_TCP, socket.TCP_DEFER_ACCEPT, 2)
            passive.bind((ip, 0))
            passive.listen(2)
            client.connect(passive.getsockname())
            seen[name + " deferred before"] = not select.select([passive], [], [], .015)[0]
            client.sendall(b"first")
            ready = bool(select.select([passive], [], [], 1)[0])
            seen[name + " deferred after"] = ready
            if ready:
                with passive.accept()[0] as peer:
                    seen[name + " deferred inheritance"] = peer.getsockopt(socket.IPPROTO_TCP,
                                                                           socket.TCP_DEFER_ACCEPT)
                    seen[name + " deferred data"] = peer.recv(5, socket.MSG_WAITALL).decode()

        with socket.socket(family) as listener, socket.socket(family) as client:
            listener.bind((ip, 0))
            listener.setsockopt(socket.SOL_SOCKET, 29, 1)
            seen[name + " timestamp option"] = listener.getsockopt(socket.SOL_SOCKET, 29)
            listener.listen(2)
            if include_differences:
                output_counts(name + " listener", listener)
            seen[name + " unread before connect"] = unread(client)
            seen[name + " unread listener"] = unread(listener)
            observe(name + " socket", lambda: options(listener))
            observe(name + " listening", lambda: listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
            with socket.socket(family) as conflict:
                observe(name + " bind conflict", lambda: conflict.bind(listener.getsockname()))
            with select.epoll() as events:
                events.register(listener, select.EPOLLIN | select.EPOLLOUT)
                seen[name + " idle epoll"] = [mask for _, mask in events.poll(0)]
            seen[name + " passive writable"] = bool(select.select([], [listener], [], 0)[1])
            client.setblocking(False)
            code = client.connect_ex(listener.getsockname())
            seen[name + " nonblocking"] = errno.errorcode.get(code, code)
            seen[name + " writable"] = bool(select.select([], [client], [], 2)[1])
            seen[name + " error"] = client.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            client.setblocking(True)
            with select.epoll() as events:
                events.register(listener, select.EPOLLIN | select.EPOLLOUT)
                seen[name + " accept epoll"] = [mask for _, mask in events.poll(1)]
            peer, addr = listener.accept()
            with peer:
                if include_differences:
                    socket_status(name, peer)
                    output_counts(name + " accepted", peer)
                # Both runtimes expose the standard TCP_INFO prefix.
                # Compare invariants instead of choosing a fixed path MSS.
                rows = [s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 88) for s in (client, peer)]
                seen[name + " send segment"] = all(
                    struct.unpack_from("=I", raw, 16)[0] == s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG) > 0
                    for raw, s in zip(rows, (client, peer)))
                seen[name + " retransmission timeout"] = all(
                    struct.unpack_from("=I", raw, 8)[0] >= 200000 for raw in rows)
                seen[name + " initial congestion window"] = all(
                    struct.unpack_from("=I", raw, 76)[0] > struct.unpack_from("=I", raw, 80)[0] >= 10 for raw in rows)
                inherited = peer.getsockopt(socket.SOL_SOCKET, 29)
                if include_differences:
                    seen[name + " timestamp inheritance"] = inherited
                peer.setsockopt(socket.SOL_SOCKET, 29, 0)
                seen[name + " timestamp independence"] = (
                    peer.getsockopt(socket.SOL_SOCKET, 29), listener.getsockopt(socket.SOL_SOCKET, 29))
                peer.setsockopt(socket.SOL_SOCKET, 29, inherited)
                if include_differences:
                    peer.setsockopt(socket.SOL_SOCKET, 29, 1)
                    client.sendmsg([b"sta", b"mp"])
                    peek = peer.recvmsg(5, 64, socket.MSG_PEEK)
                    short = peer.recvmsg(5, 8, socket.MSG_PEEK)
                    with peer.dup() as alias:
                        read = alias.recvmsg(5, 64, socket.MSG_WAITALL)
                    records = [body for level, kind, body in peek[1] if (level, kind) == (1, 29)]
                    valid = len(records) == 1 and len(records[0]) == 16
                    if valid:
                        sec, usec = struct.unpack("=qq", records[0])
                        valid = sec > 0 and 0 <= usec < 10**6
                    seen[name + " timestamp record"] = valid and peek[0] == b"stamp"
                    seen[name + " timestamp peek"] = valid and read == peek
                    seen[name + " timestamp truncation"] = [short[0].decode(), short[2]]
                    for selector in (35, 63, 64, 37, 65):
                        key = name + " timestamp selector " + str(selector)
                        peer.setsockopt(1, 29, 0)
                        try:
                            peer.setsockopt(1, selector, 24 if selector in (37, 65) else 1)
                        except OSError as exc:
                            seen[key] = ["error", exc.errno]
                            continue
                        client.sendmsg([b"time"])
                        data, records, flags, _ = peer.recvmsg(4, 96, socket.MSG_WAITALL)
                        seen[key] = False
                        if (data == b"time" and not flags and len(records) == 1 and
                                records[0][:2] == (1, selector) and len(records[0][2]) >= 16):
                            sec, subsec = struct.unpack_from("=qq", records[0][2])
                            seen[key] = (sec > 0 and 0 <= subsec < (10**6 if selector == 63 else 10**9)
                                         and records[0][2][16:] == bytes(32 if selector in (37, 65) else 0))
                        peer.setsockopt(1, selector, 0)
                    peer.setsockopt(socket.SOL_SOCKET, 29, inherited)
                seen[name + " address"] = (peer.getpeername() == addr == client.getsockname()
                                           and client.getpeername() == peer.getsockname() == listener.getsockname())
                with peer.dup() as alias:
                    alias.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    seen[name + " alias"] = peer.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY)
                vector = [bytes([i]) * (i % 7) for i in range(100)]
                seen[name + " writev"] = os.writev(client.fileno(), vector)
                body = b"".join(vector)
                seen[name + " vector order"] = peer.recv(len(body), socket.MSG_WAITALL) == body
                wide_messages(name, client, peer, socket.MSG_WAITALL)
                if include_differences:
                    with peer.dup() as alias:
                        alias.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 4)
                        client.sendall(b"abcdefgh")
                        out = bytearray(b"!" * 16)
                        buffers = [memoryview(out)[2:6], bytearray(), memoryview(out)[4:]]
                        seen[name + " overlapping readv"] = [os.readv(peer.fileno(), buffers), out.hex()]
                        client.sendall(b"xy")
                        seen[name + " short read request"] = os.read(alias.fileno(), 2).hex()
                        client.sendall(b"A")
                        seen[name + " nonblocking WAITALL"] = peer.recv(8, socket.MSG_WAITALL | socket.MSG_DONTWAIT).hex()
                        client.sendall(b"prefix")
                        seen[name + " ready WAITALL"] = peer.recv(6, socket.MSG_WAITALL).hex()
                        alias.setsockopt(socket.SOL_SOCKET, socket.SO_RCVLOWAT, 1)
                seen[name + " sendmsg"] = client.sendmsg([b"one", b"two"])
                seen[name + " peek"] = peer.recv(3, socket.MSG_PEEK | socket.MSG_WAITALL).decode()
                seen[name + " waitall"] = peer.recv(6, socket.MSG_WAITALL).decode()
                if family == socket.AF_INET:
                    for size in (128, 4096, 32768):
                        bench("TCP", client, peer, size, True)
                    bench_readv(client, peer, 4096, 64)
                    bench_readv(client, peer, 32768, 16)
                    bench_epoll(client, peer)
                    bench_queries(client, peer)
                    bench_select(peer)
                client.shutdown(socket.SHUT_WR)
                peer.sendall(b"ok")
                seen[name + " half-close"] = [peer.recv(1).hex(), client.recv(2, socket.MSG_WAITALL).decode()]
                # The peer has observed EOF. Allow a delayed ACK to
                # move the sender out of the transient FIN_WAIT1 state.
                until = time.monotonic() + 1
                while True:
                    states = [s.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] for s in (client, peer)]
                    if states[0] != 4 or time.monotonic() >= until:
                        break
                    time.sleep(.005)
                seen[name + " half-close states"] = states

    def exchange(name, size, *, stream, fresh=False):
        # Use separate guest processes so the server must wake and run
        # before the client can validate each complete response.
        import signal
        import traceback

        loops = 48 if fresh else 128
        body = b"x" * size
        if stream:
            request = b"GET /data HTTP/1.1\r\nHost: localhost\r\n\r\n"
            response = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % size + body
        else:
            request = response = body
        kind = socket.SOCK_STREAM if stream else socket.SOCK_DGRAM
        with socket.socket(socket.AF_INET, kind) as server:
            server.bind(("127.0.0.1", 0))
            address = server.getsockname()
            if stream:
                server.listen()
            else:
                # Bound both ends even when a peer exits before replying.
                timeout = struct.pack("ll", 3, 0)
                server.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, timeout)
            child = os.fork()
            if not child:
                status = 1
                try:
                    signal.alarm(10 + 2 * samples)
                    peer = None
                    for _ in range((samples + 1) * loops):
                        if not stream:
                            data, source = server.recvfrom(size + 1)
                            if data != request or server.sendto(data, source) != size:
                                raise ValueError("bad echo request")
                            continue
                        if peer is None:
                            peer, _ = server.accept()
                        if peer.recv(len(request), socket.MSG_WAITALL) != request:
                            raise ValueError("bad HTTP request")
                        peer.sendall(response)
                        if fresh:
                            peer.close()
                            peer = None
                    status = 0
                except Exception:
                    traceback.print_exc()
                finally:
                    os._exit(status)
            server.close()
            elapsed = []
            client = None
            try:
                for step in range(samples + 1):
                    start = time.perf_counter_ns()
                    for _ in range(loops):
                        if client is None:
                            client = socket.socket(socket.AF_INET, kind)
                            client.connect(address)
                            if not stream:
                                client.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, timeout)
                        client.sendall(request)
                        data = client.recv(len(response), socket.MSG_WAITALL if stream else 0)
                        if data != response:
                            raise ValueError(f"{name} response mismatch")
                        if fresh:
                            client.close()
                            client = None
                    if step:
                        elapsed.append((time.perf_counter_ns() - start) / (loops * 1000))
            finally:
                if client is not None:
                    client.close()
            if os.waitpid(child, 0)[1] != 0:
                raise ValueError(f"{name} server failed")
            timings[name] = elapsed

    def bench_udp_batch(stamp=False):
        # Measure a complete connected sendmmsg/recvmmsg exchange. The
        # timing is per datagram, including copies and completion records.
        count = 16
        length = 1200
        loops = 48
        lib = ctypes.CDLL(None, use_errno=True)
        payload = b"".join(bytes([i + 1]) * length for i in range(count))
        data = ctypes.create_string_buffer(payload, len(payload))
        result = ctypes.create_string_buffer(len(payload))

        senders, send_vectors = batch_headers(data, count, length)
        readers, read_vectors = batch_headers(result, count, length)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tx, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rx:
            rx.bind(("127.0.0.1", 0))
            tx.connect(rx.getsockname())
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 524288)
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_RCVTIMEO, struct.pack("ll", 3, 0))
            if stamp:
                rx.setsockopt(socket.SOL_SOCKET, 29, 1)  # SO_TIMESTAMP
                targets = stamp_buffers(readers, count)
            elapsed = []
            for step in range(samples + 1):
                start = time.perf_counter_ns()
                for _ in range(loops):
                    n = lib.sendmmsg(tx.fileno(), senders, count, 0)
                    if n != count:
                        raise ValueError("short UDP batch", n, ctypes.get_errno())
                    done = 0
                    while done < count:
                        n = lib.recvmmsg(rx.fileno(), ctypes.byref(readers, done * 64), count - done, 0, None)
                        if n <= 0:
                            raise ValueError("incomplete UDP batch", n, ctypes.get_errno())
                        done += n
                    if result.raw != payload:
                        raise ValueError("UDP batch payload mismatch")
                if step:
                    elapsed.append((time.perf_counter_ns() - start) / (loops * count * 1000))
            if stamp:
                # Validate the last full receive outside the timing loop.
                records = stamp_results(tx, readers, count, *targets)
                if (not all(records["sources"]) or not all(records["timestamps"]) or
                        records["source lengths"] != [16] * count or records["status"] != [(32, 0, length)] * count):
                    raise ValueError("UDP batch metadata mismatch")
            timings["UDP stamp 16" if stamp else "UDP batch 16"] = elapsed

    if samples:
        bench_udp_batch()
        bench_udp_batch(stamp=True)
        exchange("GET reuse 4K", 4096, stream=True)
        exchange("GET fresh 4K", 4096, stream=True, fresh=True)
        exchange("UDP echo 128", 128, stream=False)
        exchange("UDP echo 4K", 4096, stream=False)

    for ipv, family, ip in ((4, socket.AF_INET, "127.0.0.1"), (6, socket.AF_INET6, "::1")):
        for protocol, exercise in (("UDP", udp), ("TCP", tcp)):
            name = f"{protocol} IPv{ipv}"
            observe(name + " completed", lambda: exercise(name, family, ip))
    print(json.dumps([seen, timings], sort_keys=True))


def linux_probe(nofile=1024, include_differences=True):
    """Use private IPC and loopback namespaces for the Linux baseline."""
    original = Path("/proc/self/ns/net").stat().st_ino
    program = f"""
import os, resource, subprocess
if os.stat("/proc/self/ns/net").st_ino == {original}:
    raise RuntimeError("expected a private network namespace")
subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
resource.setrlimit(resource.RLIMIT_NOFILE, ({nofile}, 1024))
{inspect.getsource(observe_guest)}
observe_guest(0, {include_differences})
"""
    result = subprocess.check_output(
        ["unshare", "--user", "--map-root-user", "--net", "--ipc", "--fork", "--kill-child=SIGKILL",
         "--", "/usr/bin/python3", "-ISB", "-c", program],
        stdin=subprocess.DEVNULL, text=True, timeout=25,
    )
    return json.loads(result)[0]


def probe(runtime, platform, samples, nofile, include_differences=False):
    with tempfile.TemporaryDirectory(prefix="rb-network-compare-") as directory:
        base = Path(directory)
        bundle, config = fixture(base)
        program = inspect.getsource(observe_guest) + f"\nobserve_guest({samples}, {include_differences})\n"
        config["process"]["args"] = ["/usr/bin/python3", "-ISB", "-c", program]
        config["process"]["rlimits"][0]["soft"] = nofile
        (bundle / "config.json").write_text(json.dumps(config))
        state = base / "state"
        state.mkdir(mode=0o700)
        args = [runtime, "--rootless", "--network=none", "--ignore-cgroups", f"--root={state}"]
        if platform:
            args.append(f"--platform={platform}")
        completed = subprocess.run(
            args + ["run", "--bundle", str(bundle), "network-probe"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True, timeout=20 + samples * 3, check=True,
        )
        return json.loads(completed.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    reference = parser.add_mutually_exclusive_group()
    reference.add_argument("--runsc", default="runsc")
    reference.add_argument("--linux", action="store_true", help="compare all observations in a fresh Linux network namespace")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"], help="runb backend")
    parser.add_argument("--nofile", type=int, choices=[128, 512, 1024], default=1024)
    parser.add_argument("--samples", type=int, default=0, help="benchmark repetitions, zero skips timing")
    parser.add_argument("--include-differences", action="store_true",
                        help="also compare TCP timestamp inheritance, idle TCP writes, TCP error queues and mixed low-water waits where Linux and runsc differ")
    parser.add_argument("--strict", action="store_true", help="fail on different observations")
    args = parser.parse_args()
    if args.samples < 0:
        parser.error("--samples must be nonnegative")
    if args.linux and args.samples:
        parser.error("timing samples require runsc")
    for runtime in ([args.runtime] if args.linux else [args.runtime, args.runsc]):
        print(subprocess.check_output([runtime, "--version"], text=True).splitlines()[0], flush=True)
    extra = args.linux or args.include_differences
    left, left_times = probe(args.runtime, args.platform, args.samples, args.nofile, extra)
    if args.linux:
        print("Linux", Path("/proc/sys/kernel/osrelease").read_text().strip(), flush=True)
        right, right_times = linux_probe(args.nofile), {}
    else:
        right, right_times = probe(args.runsc, None, args.samples, args.nofile, extra)
    names = sorted(left.keys() | right.keys())
    mismatches = 0
    for name in names:
        if name not in left or name not in right or left[name] != right[name]:
            mismatches += 1
            print("DIFFERENCE", name, left.get(name), "vs", right.get(name))
    print(f"{len(names) - mismatches}/{len(names)} matching observations")
    if args.samples:
        print(f"Median operation or round trip in μs across {args.samples} samples")
        print(f"{'payload':12} {'runb':>10} {'runsc':>10}")
        for name in sorted(left_times.keys() & right_times.keys()):
            print(f"{name:12} {statistics.median(left_times[name]):10.2f} {statistics.median(right_times[name]):10.2f}")
    if any(v is not None for results in (left, right) for k, v in results.items() if k.endswith(' completed')):
        raise SystemExit("at least one protocol failed before completion")
    if args.strict and mismatches:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
