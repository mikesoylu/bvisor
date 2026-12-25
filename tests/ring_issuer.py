"""Linux single issuer ownership at setup, enable, exec, exit and restore."""
import errno
import os
import sys
import threading

if "Ring" not in globals():
    from uring import DISABLED, PARAMS, Ring, addr, register_rules, syscall, word


SINGLE = 1 << 12


def probe(ring, error=None):
    data = PARAMS()
    syscall(427, ring.fd, 8, addr(data), 0, error=error)


def denied(ring):
    head = ring.read(ring.sq[0])
    assert ring.submit(0) == 0
    assert syscall(426, ring.fd, 0, 0, 1, 0, 8) == 0
    ring.submit(1, error=errno.EEXIST)
    ring.submit(1, minimum=1, error=errno.EEXIST)
    assert ring.read(ring.sq[0]) == head
    probe(ring, errno.EEXIST)
    syscall(427, ring.fd, 12, 0, 0, error=errno.EEXIST)


def enable(q):
    q.submit(0, error=errno.EBADFD)
    probe(q)
    syscall(427, q.fd, 12, 0, 0)


def replace(threaded):
    # The first ring was created by the original leader. The second was
    # created by the thread performing exec, which may take over its TID.
    first = Ring(2, SINGLE)

    def run():
        second = Ring(2, SINGLE)
        for q in (first, second):
            os.set_inheritable(q.fd, True)
        code = """
import ctypes as c, errno, sys
lib = c.CDLL(None, use_errno=True)
for i, fd in enumerate(sys.argv[2:]):
    c.set_errno(0)
    result = lib.syscall(426, int(fd), 1, 0, 0, 0, 8), c.get_errno()
    assert result == ((-1, errno.EEXIST) if i == 0 and sys.argv[1] == 'True' else (0, 0)), result
"""
        os.execv(sys.executable, [sys.executable, "-ISB", "-c", code, str(threaded),
                                  str(first.fd), str(second.fd)])

    if not threaded:
        run()
    t = threading.Thread(target=run)
    t.start()
    t.join()
    os._exit(1)


def check():
    leader = Ring(4, SINGLE)
    delayed = Ring(2, SINGLE | DISABLED)
    control = Ring(2)
    register_rules(delayed.fd, [(1, 0)])
    leader.push(0, 55)
    delayed.push(0, 56)
    results = []

    def work():
        denied(leader)
        update = (word * 2)(3, leader.fd)
        assert syscall(427, control.fd, 20, addr(update), 1) == 1
        syscall(426, 3, 1, 0, 16, 0, 8, error=errno.EEXIST)
        syscall(427, 3, (1 << 31) | 8, 0, 0, error=errno.EEXIST)
        enable(delayed)
        probe(delayed, errno.EACCES)
        assert delayed.submit(1) == 1
        results.append(delayed.pop())

    t = threading.Thread(target=work)
    t.start()
    t.join()
    assert results == [(56, 0, 0)]
    denied(delayed)
    assert leader.submit(1) == 1
    probe(leader)
    for threaded in (False, True):
        pid = os.fork()
        if not pid:
            denied(leader)
            assert leader.submit(0, minimum=1) == 0
            replace(threaded)
        assert os.waitpid(pid, 0) == (pid, 0)
    assert leader.pop() == (55, 0, 0)
    for q in (leader, delayed, control):
        q.close()


def checkpoint():
    leader, worker, unused, orphan = [Ring(4, SINGLE | f) for f in (0, DISABLED, DISABLED, DISABLED)]
    t = threading.Thread(target=enable, args=(orphan,))
    t.start()
    t.join()
    denied(orphan)
    ready, announce = os.pipe()
    wait, release = os.pipe()

    def other():
        enable(worker)
        denied(leader)
        worker.push(0, 12)
        os.write(announce, b"w")
        assert os.read(wait, 1) == b"r"
        denied(leader)
        denied(orphan)
        assert worker.submit(1) == 1 and worker.pop() == (12, 0, 0)
        os.write(1, b"worker ok\n")

    leader.push(0, 11)
    t = threading.Thread(target=other)
    t.start()
    assert os.read(ready, 1) == b"w"
    barrier()
    denied(worker)
    denied(orphan)
    assert leader.submit(1) == 1 and leader.pop() == (11, 0, 0)
    enable(unused)
    unused.push(0, 13)
    assert unused.submit(1) == 1 and unused.pop() == (13, 0, 0)
    os.write(release, b"r")
    t.join()
    denied(worker)
    for q in (leader, worker, unused, orphan):
        q.close()
    os.write(1, b"leader ok\n")


if "barrier" in globals():
    checkpoint()
elif sys.argv[1:] == ["notify"]:
    for flags in (SINGLE, SINGLE | DISABLED):
        data = PARAMS()
        data[2] = flags
        syscall(425, 2, addr(data), error=errno.EINVAL)
    print("unsupported")
else:
    check()
    print("single issuer")
