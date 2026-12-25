"""Resume an asyncio signal handler, queued requests, TCP and an open transaction."""
import argparse
from pathlib import Path

from benchmark import add_filesystem_option, filesystem_flags
from integration import Runtime


GUEST = r"""
import asyncio, socket, sqlite3
loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)
db = sqlite3.connect(":memory:")
db.execute("create table records (i integer primary key, score integer not null)")
db.executemany("insert into records values (?, ?)", ((i, i*i) for i in range(100)))
left, right = socket.socketpair()
left.setblocking(False)
right.setblocking(False)
calls = []
accepted = asyncio.Event()
signalled = asyncio.Event()
loop.add_signal_handler(signal.SIGUSR1, signalled.set)

async def serve():
    # Stop with a suspended reader registered in epoll.
    request = await loop.sock_recv(right, 128)
    assert request == b'commit'
    assert db.in_transaction
    db.execute("insert into records values (100, 10000)")
    db.commit()
    total, = db.execute("select sum(score) from records").fetchone()
    assert total == sum(i*i for i in range(101))
    await loop.sock_sendall(right, str(total).encode())

async def query(reader, writer):
    try:
        accepted.set()
        assert await reader.readline() == b'score\n'
        value, = db.execute("select score from records where i=100").fetchone()
        writer.write(str(value).encode() + b'\n')
        await writer.drain()
    finally:
        writer.close()
        await writer.wait_closed()

async def run():
    listener = await asyncio.start_server(query, '127.0.0.1', 0)
    address = listener.sockets[0].getsockname()
    original, peer = await asyncio.open_connection(*address)
    await asyncio.wait_for(accepted.wait(), 2)
    server = loop.create_task(serve())
    await asyncio.sleep(0)
    assert not server.done()
    await loop.sock_sendall(left, b'commit')
    loop.call_soon_threadsafe(calls.append, 'pending')
    # The TCP server has already accepted the connection. Only a
    # prefix of its next request is in the kernel receive queue.
    peer.write(b'sco')
    barrier()
    assert not signalled.is_set()
    os.kill(os.getpid(), signal.SIGUSR1)
    await asyncio.wait_for(signalled.wait(), timeout=2)
    assert loop.remove_signal_handler(signal.SIGUSR1)
    result = await asyncio.wait_for(loop.sock_recv(left, 128), timeout=2)
    await server
    await asyncio.sleep(.002)
    assert calls == ['pending'] and not db.in_transaction
    async with listener:
        peer.write(b're\n')
        await peer.drain()
        assert await asyncio.wait_for(original.readline(), 2) == b'10000\n'
        peer.close()
        await peer.wait_closed()
        reader, writer = await asyncio.wait_for(asyncio.open_connection(*address), 2)
        writer.write(b'score\n')
        await writer.drain()
        assert await asyncio.wait_for(reader.readline(), 2) == b'10000\n'
        writer.close()
        await writer.wait_closed()
    os.write(1, result + b'\n')

loop.run_until_complete(run())
left.close()
right.close()
db.close()
loop.close()
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    add_filesystem_option(parser)
    args = parser.parse_args()
    for compression in ("none", "flate-best-speed"):
        t = Runtime()
        t.setUp()
        try:
            t.cmd = [str(Path(args.runtime).resolve()), "--root", str(t.root),
                     *filesystem_flags(args.proxy)]
            t.checkpoint_guest(GUEST)
            image = t.dir / "image"
            t.call("checkpoint", "--compression", compression, "--image-path", image, "source")
            t.call("delete", "-f", "source")
            # Replaying twice catches accidental mutations of the source image.
            for name in ("first", "second"):
                result = t.call("restore", "-b", t.bundle, "--image-path", image, name, stdin="r")
                t.assertEqual(result, "338350\n")
            print(args.proxy, compression, "asyncio, signal handler, TCP and SQLite resumed twice")
        finally:
            t.doCleanups()


if __name__ == "__main__":
    main()
