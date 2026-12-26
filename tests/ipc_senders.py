"""Check System V IPC process bookkeeping from the guest PID namespace."""
import ctypes as c
import json
import os
import statistics
import struct
import sys
import threading
import time

lib = c.CDLL(None, use_errno=True)
queue = lib.msgget(0, 0o600)
sem = lib.semget(0, 2, 0o600)
assert queue >= 0 and sem >= 0
packet = struct.pack("=q", 1) + b"v"
out = c.create_string_buffer(120)
delta = struct.pack("=HhHHhH", 0, 1, 0, 0, -1, 0)


def exchange():
    assert lib.msgsnd(queue, packet, 1, 2048) == 0
    assert lib.msgrcv(queue, out, 1, 0, 2048) == 1 and out.raw[8] == ord("v")


def change():
    assert lib.semop(sem, delta, 2) == 0


def sender():
    assert lib.msgctl(queue, 2, out) == 0
    sent, received = struct.unpack_from("=II", out, 96)
    assert sent == received and sent > 0
    return sent


def check():
    exchange()
    pid = sender()
    assert lib.semctl(sem, 0, 16, 3) == 0 and lib.semctl(sem, 0, 11) == pid
    assert lib.semctl(sem, 0, 17, struct.pack("=HH", 1, 0)) == 0
    assert lib.semctl(sem, 1, 11) == pid
    change()
    assert lib.semctl(sem, 0, 11) == pid
    return pid


def exercise():
    own = check()
    observed = []
    sibling = threading.Thread(target=lambda: observed.append(check()))
    sibling.start()
    sibling.join()
    assert observed == [own]
    child = os.fork()
    if not child:
        try:
            peer = check()
            assert peer != own
        except BaseException:
            os._exit(1)
        os._exit(0)
    assert os.waitpid(child, 0) == (child, 0)
    peer = sender()
    assert peer != own and lib.semctl(sem, 0, 11) == peer
    assert lib.semtimedop(sem, delta, 2, None) == 0 and lib.semctl(sem, 0, 11) == own
    assert check() == own
    print(json.dumps([os.getpid(), own, child, peer]))


def measure(operation):
    operation()
    samples = []
    for _ in range(5):
        start = time.perf_counter_ns()
        for _ in range(256):
            operation()
        samples.append((time.perf_counter_ns() - start) / 256)
    return round(statistics.median(samples))


try:
    if "--timing" in sys.argv:
        print("semop (ns)", measure(change))
        print("send and receive (ns)", measure(exchange))
    else:
        exercise()
finally:
    assert lib.msgctl(queue, 0, None) == 0
    assert lib.semctl(sem, 0, 0) == 0
