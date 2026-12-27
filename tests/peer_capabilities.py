"""Capabilities of an exited child stay queryable until reaping."""
import ctypes as c
import errno
import os

lib = c.CDLL(None, use_errno=True)
Header = c.c_uint * 2
Data = c.c_uint * 6


def caps(pid, missing=False):
    out = Data()
    rc = lib.capget(Header(0x20080522, pid), out)
    code = c.get_errno()
    if missing:
        assert rc == -1 and code == errno.ESRCH, (rc, code)
    else:
        assert rc == 0, (rc, code, pid)
    return tuple(out)


# Waiters may hold more zombies than fit in the status cache.
if os.getenv("EXERCISE_HISTORY") and any(caps(0)):
    original = caps(0)
    peers = []
    try:
        for i in range(265):
            peer = os.fork()
            if not peer:
                os._exit(0)
            peers.append(peer)
            info = os.waitid(os.P_PID, peer, os.WEXITED | os.WNOWAIT)
            assert info.si_status == 0
        for i, peer in enumerate(peers):
            current = caps(peer)
            assert current == original, (i, original, current)
    finally:
        for peer in peers:
            assert os.waitpid(peer, 0) == (peer, 0)

for mode in ('keep', 'permitted', 'drop'):
    rd, wr = os.pipe()
    child = os.fork()
    if not child:
        os.close(wr)
        assert os.read(rd, 1) == b"!"
        if mode != 'keep':
            keep = Data(*caps(0)) if mode == 'permitted' else Data()
            keep[0] = keep[3] = 0
            assert lib.capset(Header(0x20080522, 0), keep) == 0
        os._exit(0)
    os.close(rd)
    try:
        before = caps(child)
        assert before == caps(0)
        os.write(wr, b"!")
        info = os.waitid(os.P_PID, child, os.WEXITED | os.WNOWAIT)
        assert info.si_status == 0
        after = caps(child)
        expected = list(before)
        if mode == 'permitted':
            expected[0] = expected[3] = 0
        if mode == 'drop':
            expected = [0] * 6
        assert after == tuple(expected), (mode, before, after)
        assert caps(0) == before
    finally:
        os.close(wr)
        assert os.waitpid(child, 0) == (child, 0)
    caps(child, True)
print("peer capability queries passed")
