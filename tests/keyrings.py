"""Empty session ring ABI for a disposable bvisor or runsc guest."""
import ctypes as c
import errno
import os
import sys
import threading

lib = c.CDLL(None, use_errno=True)


def key(op, arg=-3, data=0, length=0, error=None):
    c.set_errno(0)
    result = lib.syscall(250, op, arg, data, length, 0)
    if error is None:
        assert result >= 0, (op, result, c.get_errno())
    else:
        assert (result, c.get_errno()) == (-1, error), (op, result, c.get_errno(), error)
    return result


def describe(ring=-3):
    size = key(6, ring)
    out = c.create_string_buffer(size)
    assert key(6, ring, out, size) == size
    assert out.raw[-1] == 0
    part = c.create_string_buffer(b".........")
    assert key(6, ring, part, 3) == size
    assert part.raw[:5] == b"key.."
    return out.value


def check():
    tag = f"keyring;{os.getuid()};{os.getgid()};".encode()
    start = key(0)
    assert 0 < start <= 0x7fffffff and key(0, start) == start
    assert describe() == tag + b"3f030000;_ses"
    key(6, start, c.c_void_p(1), 99, errno.EFAULT)
    key(0, -2, error=errno.ENOSYS)
    key(0, 0, error=errno.ENOSYS)
    key(11, -3, error=errno.ENOSYS)
    key(1, c.c_void_p(1), error=errno.EFAULT)
    key(1, b"x" * 4096, error=errno.ENAMETOOLONG)
    name = b"unit;fixture"
    serial = key(1, name)
    assert serial != start and key(0) == key(1, name) == serial
    assert describe(serial) == tag + b"3f130000;" + name
    key(0, start, error=errno.EACCES)
    assert key(5, serial, 0x3f3f0000) == 0
    assert describe() == tag + b"3f3f0000;" + name
    other = key(1, None)
    assert other not in (serial, start) and key(0) == other
    assert key(0, serial) == serial and key(1, name) == serial
    answer = []

    def change():
        answer.append(key(0))
        answer.append(key(1, None))

    t = threading.Thread(target=change)
    t.start()
    t.join()
    assert len(answer) == 2 and answer[0] == serial and answer[1] != serial
    assert key(0) == serial
    pid = os.fork()
    if not pid:
        os._exit(0 if key(0) == serial and key(1, None) != serial else 1)
    assert os.waitpid(pid, 0) == (pid, 0)
    assert key(0) == serial
    assert key(5, -3, 0) == 0
    key(0, error=errno.EACCES)
    key(5, -3, 0x3f3f0000, error=errno.EACCES)
    assert key(1, name) != serial
    if sys.argv[1:] == ["guest"]:
        assert key(1, b"raw-\xff") > 0 and describe().endswith(b"raw-\xff")
        key(5, -3, 0xffffffff, error=errno.EINVAL)
        # The only implemented API is the emulated session metadata.
        for nr in (248, 249):
            assert lib.syscall(nr, None, None, 0, 0, 0) == -1 and c.get_errno() == errno.EPERM
        sessions = set()
        for _ in range(200):
            c.set_errno(0)
            value = lib.syscall(250, 1, None)
            if value == -1:
                assert c.get_errno() == errno.EDQUOT
                break
            assert value > 0 and value not in sessions
            sessions.add(value)
        assert 180 < len(sessions) < 200


check()
