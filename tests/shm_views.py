"""Shared memory owner and last-operator checks. No args runs a private Linux reference."""
import ctypes as c
import os
from pathlib import Path
import struct
import subprocess
import sys


lib = c.CDLL(None, use_errno=True)
lib.shmat.restype = c.c_void_p


def check(segment, creator, last, attached):
    buf = c.create_string_buffer(112)
    for command in (2, 13, 15):
        index = segment if command == 2 else segment & 32767
        assert lib.shmctl(index, command, buf) == (0 if command == 2 else segment)
        actual = struct.unpack_from("=IIQ", buf, 80)
        assert actual == (creator, last, attached), (command, actual, creator, last, attached)
    table = Path("/proc/sysvipc/shm").read_text().splitlines()[1:]
    row = next(row.split() for row in table if int(row.split()[1]) == segment)
    assert list(map(int, row[4:7])) == [creator, last, attached], row


def create():
    segment = lib.shmget(0, 4096, 0o600)
    assert segment >= 0
    own = os.getpid()
    check(segment, own, 0, 0)
    address = lib.shmat(segment, None, 0)
    assert address != c.c_void_p(-1).value
    check(segment, own, own, 1)
    for explicit in (False, True):
        child = os.fork()
        if child == 0:
            private = lib.shmget(0, 4096, 0o600)
            assert private >= 0
            try:
                check(private, os.getpid(), 0, 0)
            finally:
                assert lib.shmctl(private, 0, None) == 0
            if explicit:
                assert lib.shmdt(c.c_void_p(address)) == 0
            os._exit(0)
        assert os.waitpid(child, 0) == (child, 0)
        check(segment, own, child, 1)
    assert lib.shmdt(c.c_void_p(address)) == 0
    check(segment, own, own, 0)
    return segment


if len(sys.argv) == 1:
    before = os.stat("/proc/self/ns/ipc").st_ino
    subprocess.run(["unshare", "--user", "--map-root-user", "--ipc", "--pid", "--fork",
                    "--kill-child=SIGKILL", "--mount-proc", "--", sys.executable, "-ISB",
                    __file__, "reference", str(before)], check=True, timeout=12)
elif sys.argv[1] == "reference":
    assert os.stat("/proc/self/ns/ipc").st_ino != int(sys.argv[2]) and os.getpid() == 1
    parent = create()
    private = ["unshare", "--pid", "--fork", "--mount-proc", "--", sys.executable, "-ISB", __file__]
    nested = int(subprocess.check_output([*private, "create", str(parent)], text=True))
    buf = c.create_string_buffer(112)
    assert lib.shmctl(nested, 2, buf) == 0
    issuer = struct.unpack_from("=I", buf, 80)[0]
    assert issuer > 1
    check(nested, issuer, issuer, 0)
    subprocess.run([*private, "check", str(nested), "0"], check=True)
elif sys.argv[1] == "create":
    if len(sys.argv) == 3:
        check(int(sys.argv[2]), 0, 0, 0)
    print(create())
else:
    assert sys.argv[1] == "check"
    for i in range(2, len(sys.argv), 2):
        segment, pid = map(int, sys.argv[i:i+2])
        check(segment, pid, pid, 0)
