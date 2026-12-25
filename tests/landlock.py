"""Test stacked filesystem policy inside a guest with --landlock=enabled."""
import ctypes as c
import errno
import os
import sys

lib = c.CDLL(None, use_errno=True)
lib.syscall.restype = c.c_long
READ, WRITE, DIR = 4, 2, 8
ACCESS = READ | WRITE | DIR


def syscall(nr, *args, error=None):
    c.set_errno(0)
    rc = lib.syscall(nr, *args)
    if error is not None:
        assert (rc, c.get_errno()) == (-1, error), (nr, args, rc, c.get_errno())
    else:
        assert rc >= 0, (nr, args, c.get_errno())
    return rc


def layer(access):
    rules = syscall(444, (c.c_ulong * 3)(access, 0, 0), 24, 0)
    assert not os.get_inheritable(rules)
    return rules


def allow(rules, path, access):
    directory = os.open(path, os.O_PATH)
    try:
        rule = (c.c_ulong * 2)(access, directory)
        assert syscall(445, rules, 1, rule, 0) == 0
    finally:
        os.close(directory)


def apply(rules):
    assert syscall(446, rules, 0) == 0
    os.close(rules)


def denied(path, flags=os.O_RDONLY):
    try:
        os.open(path, flags)
    except OSError as e:
        assert e.errno == errno.EACCES, (path, e)
    else:
        raise AssertionError(path)


def check(guest):
    assert syscall(444, 0, 0, 1) == 3
    mask = c.c_ulong(READ)
    syscall(444, c.byref(mask), 8, 1, error=errno.EINVAL)
    syscall(444, c.byref(mask), 7, 0, error=errno.EINVAL)
    syscall(444, c.byref(mask), 4097, 0, error=errno.E2BIG)
    syscall(444, c.byref(c.c_ulong(0)), 8, 0, error=errno.ENOMSG)
    syscall(444, c.byref(c.c_ulong(0x8000)), 8, 0, error=errno.EINVAL)
    syscall(444, (c.c_ulong * 2)(READ, 1), 16, 0, error=errno.E2BIG)
    syscall(444, 0, 8, 0, error=errno.EFAULT)

    for name in ("allowed", "denied"):
        os.mkdir("/tmp/" + name)
        with open("/tmp/" + name + "/text", "wb") as out:
            out.write(b"sample")
    a = "/tmp/allowed/text"
    b = "/tmp/denied/text"
    file = os.open(b, os.O_RDONLY)
    program = sys.executable
    assert open(program, "rb").read(4) == b"\x7fELF"
    if guest:
        assert open("/proc/version").read().startswith("Linux")
        proc = os.open("/proc/sys", os.O_RDONLY | os.O_DIRECTORY)
        assert "kernel" in os.listdir(proc)
    rules = layer(ACCESS)
    syscall(445, rules, 0, 0, 0, error=errno.EINVAL)
    syscall(445, rules, 1, 0, 1, error=errno.EINVAL)
    syscall(446, rules, 1, error=errno.EINVAL)
    allow(rules, "/tmp/allowed", READ | DIR)
    apply(rules)
    assert os.read(file, 6) == b"sample"
    os.close(file)
    assert open(a, "rb").read() == b"sample"
    denied(a, os.O_WRONLY)
    denied(b)
    denied(program)
    if guest:
        try:
            os.open("/proc/version", os.O_RDONLY)
        except OSError as e:
            assert e.errno in (errno.ENOENT, errno.EACCES)
        else:
            raise AssertionError("supervisor supplied a file after restriction")
        for path, base in (("/proc/sys", None), ("kernel", proc), ("kernel/hostname", proc)):
            try:
                os.open(path, os.O_RDONLY, dir_fd=base)
            except OSError as e:
                assert e.errno in (errno.ENOENT, errno.EACCES)
            else:
                raise AssertionError("supervisor supplied a proc entry after restriction")
        os.close(proc)
        os.chdir("/tmp/denied")
        denied("text")
        os.chdir("/")
        pid = os.fork()
        if pid == 0:
            denied(b)
            denied(program)
            os._exit(0)
        assert os.waitpid(pid, 0) == (pid, 0)
    # A second layer can remove rights, including those granted above.
    # Permissions it grants cannot override the previous layer.
    rules = layer(READ)
    allow(rules, "/tmp/denied", READ)
    apply(rules)
    denied(a)
    denied(b)


def extended(abi):
    import fcntl
    import socket

    assert syscall(444, 0, 0, 1) == abi
    words = c.c_ulong * 3
    mask = 0x8000 if abi >= 5 else 0
    if abi < 5:
        syscall(444, words(0x8000, 0, 0), 24, 0, error=errno.EINVAL)
    if abi < 6:
        syscall(444, words(0, 0, 1), 24, 0, error=errno.E2BIG)
    syscall(444, words(0, 4, 0), 24, 0, error=errno.EINVAL)
    syscall(444, words(0, 0, 4), 24, 0, error=errno.EINVAL if abi >= 6 else errno.E2BIG)
    rules = syscall(444, words(mask, 3, 0), 24, 0)
    assert not os.get_inheritable(rules)
    rule = c.c_ulong * 2
    denied_port = socket.socket()
    denied_port.bind(("127.0.0.1", 0))
    denied_port.listen()
    good = socket.socket()
    good.bind(("127.0.0.1", 0))
    good.listen()
    syscall(445, rules, 2, rule(3, 65536), 0, error=errno.EINVAL)
    syscall(445, rules, 2, rule(2, good.getsockname()[1]), 0)
    syscall(445, rules, 2, rule(1, 0), 0)

    def expect(code, fn, *args):
        try:
            fn(*args)
        except OSError as exc:
            assert exc.errno == code, (exc, code)
        else:
            raise AssertionError((fn, args))

    old = os.open("/dev/ptmx", os.O_RDWR)
    assert len(fcntl.ioctl(old, 0x80045430, bytes(4))) == 4
    apply(rules)
    # Only new opens lose access to this device ioctl.
    with open("/dev/ptmx", "rb") as new:
        if mask:
            expect(errno.EACCES, fcntl.ioctl, new, 0x80045430, bytes(4))
        else:
            assert len(fcntl.ioctl(new, 0x80045430, bytes(4))) == 4
    assert len(fcntl.ioctl(old, 0x80045430, bytes(4))) == 4
    os.close(old)

    with socket.socket() as bad:
        expect(errno.EACCES, bad.connect, denied_port.getsockname())
    with socket.socket() as bad:
        expect(errno.EACCES, bad.bind, ("127.0.0.1", 12345))
    with socket.socket() as client:
        client.bind(("127.0.0.1", 0))
        client.connect(good.getsockname())
        peer, _ = good.accept()
        with peer:
            peer.sendall(b"ok")
            assert client.recv(2) == b"ok"
    denied_port.close()
    good.close()
    # NET_PORT handles only TCP.
    with socket.socket(type=socket.SOCK_DGRAM) as udp:
        udp.bind(("127.0.0.1", 12345))

    if abi == 6:
        outside = socket.socket(socket.AF_UNIX)
        outside.bind(b"\0outside")
        outside.listen()
        pid = os.fork()
        if pid == 0:
            os.kill(os.getppid(), 0)
            apply(syscall(444, words(0, 0, 3), 24, 0))
            expect(errno.EPERM, os.kill, os.getppid(), 0)
            os.kill(os.getpid(), 0)
            with socket.socket(socket.AF_UNIX) as child:
                expect(errno.EPERM, child.connect, outside.getsockname())
            with socket.socket(socket.AF_UNIX) as local, socket.socket(socket.AF_UNIX) as client:
                local.bind(b"\0inside")
                local.listen()
                client.connect(local.getsockname())
                local.accept()[0].close()
            os._exit(0)
        assert os.waitpid(pid, 0) == (pid, 0)
        outside.close()


if __name__ == "__main__":
    if sys.argv[1:] in (["4"], ["5"], ["6"]):
        extended(int(sys.argv[1]))
    else:
        check(sys.argv[1:] == ["guest"])
