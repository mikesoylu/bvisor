"""Run without arguments for a Linux reference in new IPC and PID namespaces."""
import ctypes as c
import os
from pathlib import Path
import struct
import subprocess
import sys
import time


lib = c.CDLL(None, use_errno=True)
message = struct.pack("=q", 1) + b"x"
buf = c.create_string_buffer(120)


def check(send, receive, sem_pids):
    for command in (2, 11, 13):
        index = q if command == 2 else q & 32767
        assert lib.msgctl(index, command, buf) == (0 if command == 2 else q)
        seen = struct.unpack_from("=II", buf, 96)
        assert seen == (send, receive), (command, seen, send, receive)
    table = Path("/proc/sysvipc/msg").read_text().splitlines()[1:]
    row = next(row.split() for row in table if int(row.split()[1]) == q)
    assert list(map(int, row[5:7])) == [send, receive], row
    seen = [lib.semctl(sem, i, 11) for i in range(3)]
    assert seen == sem_pids, (seen, sem_pids)


def exchange():
    assert lib.msgsnd(q, message, 1, 2048) == 0
    assert lib.msgrcv(q, buf, 1, 0, 2048) == 1
    assert lib.semctl(sem, 0, 17, struct.pack("=HHH", 1, 1, 1)) == 0


def nested():
    assert os.getpid() == 1
    check(0, 0, [0, 0, 0])
    assert lib.semctl(sem, 0, 16, 3) == 0
    assert lib.msgsnd(q, message, 1, 2048) == 0
    check(1, 0, [1, 0, 0])
    ready_r, ready_w = os.pipe()
    done_r, done_w = os.pipe()
    child = os.fork()
    if not child:
        os.close(ready_r)
        os.close(done_w)
        assert lib.msgrcv(q, buf, 1, 0, 2048) == 1
        assert lib.semop(sem, struct.pack("=HhH", 1, 1, 4096), 1) == 0
        assert os.write(ready_w, b"r") == 1 and os.read(done_r, 1) == b"d"
        os._exit(0)
    os.close(ready_w)
    os.close(done_r)
    assert os.read(ready_r, 1) == b"r"
    check(1, child, [1, child, 0])
    assert lib.semop(sem, struct.pack("=HhH", 1, 1, 0), 1) == 0
    check(1, child, [1, 1, 0])
    assert os.write(done_w, b"d") == 1
    assert os.waitpid(child, 0) == (child, 0)
    until = time.monotonic() + 2
    while lib.semctl(sem, 1, 12) != 2:
        assert time.monotonic() < until
        time.sleep(.001)
    # The last SEM_UNDO release now owns GETPID, even after waitpid.
    check(1, child, [1, child, 0])
    exchange()
    check(1, 1, [1, 1, 1])
    os.close(ready_r)
    os.close(done_w)


if len(sys.argv) == 1:
    before = os.stat("/proc/self/ns/ipc").st_ino
    subprocess.run(["unshare", "--user", "--map-root-user", "--ipc", "--pid", "--fork",
                    "--kill-child=SIGKILL", "--mount-proc", "--", sys.executable, "-ISB",
                    __file__, "reference", str(before)], check=True, timeout=12)
elif sys.argv[1] == "reference":
    assert os.stat("/proc/self/ns/ipc").st_ino != int(sys.argv[2]) and os.getpid() == 1
    command = [sys.executable, "-ISB", __file__]
    ids = subprocess.check_output([*command, "seed"], text=True).split()
    q, sem = map(int, ids)
    private = ["unshare", "--pid", "--fork", "--mount-proc", "--", *command]
    subprocess.run([*private, "nested", *ids], check=True)
    assert lib.msgctl(q, 2, buf) == 0
    sender = struct.unpack_from("=I", buf, 96)[0]
    assert sender > 1
    check(sender, sender, [sender] * 3)
    subprocess.run([*private, "observe", *ids, "0"], check=True)
elif sys.argv[1] == "seed":
    q, sem = lib.msgget(0, 0o600), lib.semget(0, 3, 0o600)
    assert q >= 0 and sem >= 0
    exchange()
    check(os.getpid(), os.getpid(), [os.getpid()] * 3)
    print(q, sem)
else:
    q, sem = map(int, sys.argv[2:4])
    if sys.argv[1] == "nested":
        nested()
    else:
        assert sys.argv[1] == "observe"
        expected = int(sys.argv[4])
        check(expected, expected, [expected] * 3)
