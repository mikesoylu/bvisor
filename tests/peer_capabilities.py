"""Capabilities of an exited child stay queryable until reaping."""
import ctypes as c
import errno
import os
import threading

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


def thread_targets():
    # A worker can drop a grant independently of its leader. Resolve
    # the caller's explicit TID both before and after that transition.
    tid = threading.get_native_id()
    leader = os.getpid()
    assert tid != leader
    before = caps(0)
    assert caps(tid) == caps(leader) == before
    assert lib.capset(Header(0x20080522, leader), Data()) == -1 and c.get_errno() == errno.EPERM
    assert lib.capset(Header(0x20080522, tid), Data()) == 0, c.get_errno()
    for _ in range(8):
        assert caps(tid) == caps(0) == tuple(Data())
        assert caps(leader) == before
    return True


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
leader_caps = caps(0)
checked = []
worker = threading.Thread(target=lambda: checked.append(thread_targets()))
worker.start()
worker.join()
assert checked == [True] and caps(0) == leader_caps
print("peer capability queries passed")
