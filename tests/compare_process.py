"""Compare process and signal behavior on Linux and in two rootless OCI guests."""

import argparse
import inspect
import json
from pathlib import Path
import subprocess
import tempfile

from application_delivery import observe_delivery
from application_waits import observe_children
from compare import fixture


def observe_guest():
    import ctypes as c
    import errno
    import json
    import os
    import select
    import signal
    import threading
    import time

    libc = c.CDLL(None, use_errno=True)
    libc.syscall.restype = c.c_long
    seen = {}
    me = os.getpid()

    def result(rc):
        return errno.errorcode.get(c.get_errno(), "unknown") if rc == -1 else rc

    def call(nr, *args):
        return result(libc.syscall(nr, *args))

    def siginfo(sig, sender):
        # libc maps SI_TKILL to SI_USER. Compare the guest ABI directly.
        mask = c.c_ulong(1 << (sig - 1))
        buf = (c.c_int * 32)()
        deadline = (c.c_long * 2)(0, 0)
        rc = call(128, c.byref(mask), buf, deadline, 8)
        if rc != sig:
            return rc
        return [buf[0], buf[2], buf[4] == sender, buf[5] == os.getuid(), buf[6]]

    def get_control(op):
        value = c.c_int(-1)
        rc = call(157, op, c.byref(value), 0, 0, 0)
        return rc or value.value

    sig = signal.SIGUSR1
    realtime = signal.SIGRTMAX
    bits = c.c_ulong(1 << (sig - 1))
    # All sends target this disposable process or its own, still-live
    # child in a new session. Leave the caller's signal state alone.
    signal.pthread_sigmask(signal.SIG_BLOCK, [sig, realtime])
    seen["leader PID and TID"] = [call(39) == me, call(186) == me]
    seen["leader job"] = [os.getpgrp() == os.getpgid(me), os.getsid(0) == os.getsid(me)]
    seen["thread pair absent"] = call(234, me, 0, 0)
    seen["signal range"] = call(62, me, 65)
    seen["unmaskable"] = [call(13, n, 0, 0, 8) for n in (0, 9, 19, 65)]
    seen["mask ABI"] = [call(14, 0, 0, 0, n) for n in (4, 8, 16)]
    seen["pending ABI"] = [call(127, c.byref(c.c_ulong()), n) for n in (1, 8, 16)]
    seen["wait empty"] = siginfo(sig, me)
    seen["subreaper set"] = call(157, 36, 1, 0, 0, 0)
    seen["subreaper get"] = get_control(37)
    # The initial task has a virtual setting under traced backends.
    # A guest descendant can also receive the selected signal.
    seen["initial parent death set"] = call(157, 1, sig, 0, 0, 0)
    seen["initial parent death get"] = get_control(2)

    def worker():
        tid = threading.get_native_id()
        seen["worker identities"] = [os.getpid() == me, tid != me, call(186) == tid]
        seen["worker controls"] = [get_control(37), get_control(2)]
        seen["worker signal"] = [call(234, me, tid, sig), siginfo(sig, me)]

    job = threading.Thread(target=worker)
    job.start()
    job.join()
    # Python can finish join before Linux has released the worker TID.
    # Start the fork cases only when the process has a single task.
    deadline = time.monotonic() + 2
    while str(job.native_id) in os.listdir("/proc/self/task"):
        if time.monotonic() >= deadline:
            raise RuntimeError("worker still listed after join")
        time.sleep(.001)
    seen["coalesced send"] = [call(62, me, sig) for _ in range(2)]
    seen["coalesced pending"] = sig in signal.sigpending()
    seen["coalesced receive"] = [siginfo(sig, me), siginfo(sig, me)]
    seen["real-time queue"] = [result(libc.sigqueue(me, realtime, n)) for n in (47, 11)]
    seen["real-time FIFO"] = [siginfo(realtime, me) for _ in range(3)]
    fd = call(289, -1, c.byref(bits), 8, os.O_NONBLOCK | os.O_CLOEXEC)
    seen["signalfd"] = 0 if isinstance(fd, int) else fd
    if isinstance(fd, int):
        seen["signalfd flags"] = [os.get_blocking(fd), os.get_inheritable(fd)]
        seen["signalfd send"] = call(62, me, sig)
        if select.select([fd], [], [], 0)[0]:
            record = (c.c_int * 32).from_buffer_copy(os.read(fd, 128))
            seen["signalfd receive"] = [record[0], record[3] == me, record[4] == os.getuid()]
        os.close(fd)

    rd, wr = os.pipe()
    go, release = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(rd)
        os.close(release)
        try:
            session = call(112)
            own = os.getpid()
            header = [session == own, os.getpgrp() == own, os.getppid() == me,
                      get_control(37), get_control(2), call(157, 1, sig, 0, 0, 0), get_control(2)]
            os.write(wr, json.dumps(header).encode())
            # Poll once after each completed send, including failed sends.
            while os.read(go, 1):
                os.write(wr, json.dumps(siginfo(sig, me)).encode())
            os._exit(23)
        except Exception:
            os._exit(1)
    os.close(wr)
    os.close(go)
    try:
        header = json.loads(os.read(rd, 1024))
        seen["fork and session"] = header[:3]
        seen["fork reset"] = header[3:5]
        seen["child parent death set"] = header[5]
        seen["child parent death get"] = header[6]
        seen["child session"] = [os.getpgid(child) == child, os.getsid(child) == child]
        seen["wait running"] = call(61, child, 0, os.WNOHANG, 0)
        seen["wait running by group"] = call(61, -child, 0, os.WNOHANG, 0)
        seen["invalid thread pair"] = call(234, me, child, 0)
        pidfd = call(434, child, 0)
        seen["pidfd open"] = 0 if isinstance(pidfd, int) else pidfd
        selectors = {"kill": (62, child), "tkill": (200, child), "tgkill": (234, child, child)}
        if header[0] and header[1]:
            selectors["killpg"] = (62, -child)
        for name, target in selectors.items():
            seen[name] = call(*target, sig)
            os.write(release, b"x")
            seen[name + " delivery"] = json.loads(os.read(rd, 1024))
        if isinstance(pidfd, int):
            seen["pidfd noninheritable"] = not os.get_inheritable(pidfd)
            seen["pidfd send"] = call(424, pidfd, sig, 0, 0)
            os.write(release, b"x")
            seen["pidfd delivery"] = json.loads(os.read(rd, 1024))
    finally:
        os.close(release)
        os.close(rd)
    info = (c.c_int * 32)()
    peek = call(247, os.P_PID, child, info, os.WEXITED | os.WNOWAIT, 0)
    seen["waitid observe"] = peek or [info[2], info[4] == child, info[6]]
    pid, status = os.waitpid(child, 0)
    seen["waitpid consume"] = [pid == child, os.waitstatus_to_exitcode(status)]
    seen["wait after reap"] = call(61, child, 0, os.WNOHANG, 0)
    if isinstance(pidfd, int):
        seen["pidfd after reap"] = [bool(select.select([pidfd], [], [], 0)[0]), call(424, pidfd, 0, 0, 0)]
        os.close(pidfd)
    # Keep the raw timer ID opaque. The libc ABI can also return a
    # pointer, and runtimes need not choose the same starting ID.
    event = (c.c_int * 16)()
    event[3] = 1  # SIGEV_NONE
    timer = c.c_int(-1)
    old = (c.c_long * 4)()
    spec = (c.c_long * 4)(0, 29, 60, 0)
    created = call(222, 1, event, c.byref(timer))
    seen["silent timer create"] = created
    if not created:
        seen["silent timer initial"] = call(224, timer, old) or old[:]
        seen["silent timer arm"] = call(223, timer, 0, spec, old) or old[:]
        seen["silent timer deadline"] = call(224, timer, old) or [
            old[0], old[1], 45 <= old[2] <= 60, 0 <= old[3] < 10**9]
        seen["silent timer overrun"] = call(225, timer)
        seen["silent timer fault"] = call(224, timer, 0)
        seen["silent timer disarm"] = call(223, timer, 0, (c.c_long * 4)(), 0)
        seen["silent timer disarmed state"] = call(224, timer, old) or [
            old[0], old[1], bool(old[2] or old[3])]
        seen["silent timer rearm old value"] = call(223, timer, 0, spec, old) or [
            old[0], old[1], bool(old[2] or old[3])]
        seen["silent timer delete"] = call(226, timer)
        seen["silent timer retired"] = [call(224, timer, old), call(225, timer), call(226, timer)]

    # Compare result codes for encoded CPU clocks. A zero duration
    # keeps the sleeps independent of scheduling and elapsed time.
    stamp = (c.c_long * 2)()
    for target, label in ((0, "self"), (me, "leader"), (0xffffff, "absent")):
        for counter, kind in ((2, "process"), (6, "thread")):
            clock = (~target << 3) | counter
            name = f"{label} {kind} CPU clock"
            seen[name + " read"] = call(228, clock, stamp)
            seen[name + " resolution"] = call(229, clock, stamp)
            seen[name + " sleep"] = call(230, clock, 0, (c.c_long * 2)(), 0)
    # Compare the syscall ABI without relying on scheduler precision.
    pair = c.c_long * 2
    seen["nanosleep empty"] = call(35, pair(), 1)
    seen["nanosleep fault"] = call(35, 1, 0)
    for label, sec, ns in (("seconds", -1, 0), ("fraction", 0, 10**9)):
        seen["nanosleep invalid " + label] = call(35, pair(sec, ns), 0)
        seen["clock sleep invalid " + label] = call(230, 1, 1, pair(sec, ns), 0)
    for value in (0, 1, 7, 11):
        seen[f"clock {value} sleep empty"] = call(230, value, 0, pair(), 1)
        seen[f"clock {value} sleep expired"] = call(230, value, 1, pair(0, 1), 1)
    for value in (1, 3, 4, 5, 6, 10, 100):
        seen[f"clock {value} sleep bad address"] = call(230, value, 0, 1, 0)

    # Isolate raw heap changes from the interpreter's allocator. The
    # child never shrinks below its original program break.
    def heap():
        return call(12, c.c_void_p())
    read_end, write_end = os.pipe()
    child = os.fork()
    if not child:
        os.close(read_end)
        old = heap()
        high = old + 65543
        grow = call(12, c.c_void_p(high))
        again = heap()
        refused = call(12, c.c_void_p(1))
        lower = high - 3
        shrink = call(12, c.c_void_p(lower))
        final = heap()
        os.write(write_end, bytes((grow == high, again == high, refused == high,
                                   shrink == lower, final == lower)))
        os._exit(0)
    os.close(write_end)
    data = os.read(read_end, 5)
    os.close(read_end)
    assert os.waitpid(child, 0) == (child, 0) and len(data) == 5
    for name, value in zip(("growth", "read", "refusal", "same page", "reread"), data):
        seen["program break " + name] = value

    import mmap
    with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE) as page:
        ptr = c.c_void_p(c.addressof(c.c_char.from_buffer(page)))
        for name, size, mode in (("none", 1, 0), ("read", 4096, 1), ("write", 4096, 3),
                                 ("semaphore", 4096, 11), ("unknown", 4096, 32),
                                 ("high", 4096, 1 << 32), ("empty", 0, 1 << 32),
                                 ("both directions", 0, 0x3000000), ("wrap", -1, 1 << 32)):
            seen["protection " + name] = call(10, ptr, c.c_ulong(size), c.c_ulong(mode))
        seen["protection alignment"] = call(10, c.c_void_p(ptr.value + 1), 0, 3)
    print(json.dumps(seen, sort_keys=True))


def signal_cost():
    """Measure stack and action queries, signal delivery and handler return."""
    import mmap
    import ctypes as c
    import json
    import os
    import signal
    import statistics
    import time

    seen = 0

    def count(signo, frame):
        nonlocal seen
        seen += 1

    signal.signal(signal.SIGUSR1, count)
    pid = os.getpid()
    lib = c.CDLL(None, use_errno=True)
    buf = c.create_string_buffer(65536)
    alt = (c.c_ulong * 3)(c.addressof(buf), 0, len(buf))
    out = (c.c_ulong * 3)()
    assert lib.sigaltstack(c.byref(alt), None) == 0

    def query():
        assert lib.sigaltstack(None, c.byref(out)) == 0

    def send():
        os.kill(pid, signal.SIGUSR1)

    def measure(fn):
        periods = []
        for _ in range(13):
            start = time.monotonic_ns()
            for _ in range(128):
                fn()
            periods.append((time.monotonic_ns() - start) / (1000 * 128))
        return round(statistics.median(periods), 2)

    before = measure(query)
    assert out[:] == alt[:]
    delivery = measure(send)
    assert seen == 13 * 128
    out[0] = 0
    after = measure(query)
    assert out[:] == alt[:]
    # A shared setter cannot by itself establish the record. Time
    # repeated private queries after the first successful copyout.
    action = c.c_ulong * 4
    shared = mmap.mmap(-1, mmap.PAGESIZE, flags=mmap.MAP_SHARED, prot=mmap.PROT_READ | mmap.PROT_WRITE)
    record = action.from_buffer(shared)
    record[0] = signal.SIG_IGN
    assert lib.syscall(13, signal.SIGUSR2, record, None, 8) == 0
    current = action()

    def disposition():
        assert lib.syscall(13, signal.SIGUSR2, None, current, 8) == 0

    disposition()
    assert current[0] == signal.SIG_IGN
    print(json.dumps({"stack query": before, "self SIGUSR1": delivery, "query after return": after,
                      "action query": measure(disposition)}))


def probe(runtime=None, platform=None, *, program_fn=observe_guest):
    program = inspect.getsource(program_fn) + f"\n{program_fn.__name__}()\n"
    command = ["/usr/bin/python3", "-ISB", "-c", program]
    opts = dict(stdin=subprocess.DEVNULL, text=True, timeout=30)
    if runtime is None:
        return json.loads(subprocess.check_output(command, **opts))
    with tempfile.TemporaryDirectory(prefix="rb-process-compare-") as directory:
        base = Path(directory)
        bundle, config = fixture(base)
        config["process"]["args"] = command
        (bundle / "config.json").write_text(json.dumps(config))
        state = base / "state"
        state.mkdir(mode=0o700)
        args = [runtime, "--rootless", "--network=none", "--ignore-cgroups", f"--root={state}"]
        if platform:
            args.append(f"--platform={platform}")
        cmd = args + ["run", "--bundle", str(bundle), "process-probe"]
        return json.loads(subprocess.check_output(cmd, **opts))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"])
    suite = parser.add_mutually_exclusive_group()
    suite.add_argument("--children", action="store_true", help="exercise child status, job control and resource accounting")
    suite.add_argument("--signal-cost", action="store_true", help="measure in-guest signal and stack latency")
    suite.add_argument("--delivery", action="store_true", help="exercise POSIX timer delivery and concurrent readers")
    parser.add_argument("--strict", action="store_true", help="fail on runb differences from Linux")
    args = parser.parse_args()
    for runtime in (args.runtime, args.runsc):
        print(subprocess.check_output([runtime, "--version"], text=True).splitlines()[0], flush=True)
    fn = observe_guest
    if args.children:
        fn = observe_children
    elif args.delivery:
        fn = observe_delivery
    elif args.signal_cost:
        fn = signal_cost
    linux = probe(program_fn=fn)
    runb = probe(args.runtime, args.platform, program_fn=fn)
    runsc = probe(args.runsc, program_fn=fn)
    if args.signal_cost:
        print(f"{'median us/op':<22} {'Linux':>8} {'runb':>8} {'runsc':>8}")
        for name in linux:
            print(f"{name:<22} {linux[name]:8.2f} {runb[name]:8.2f} {runsc[name]:8.2f}")
        return
    names = sorted(linux.keys() | runb.keys() | runsc.keys())
    matched = [0, 0, 0]
    for name in names:
        values = [results.get(name, "missing") for results in (linux, runb, runsc)]
        for i, (left, right) in enumerate(((0, 1), (0, 2), (1, 2))):
            matched[i] += values[left] == values[right] and values[left] != "missing"
        if values[0] != values[1] or values[1] != values[2]:
            print("DIFFERENCE", name, "Linux", values[0], "runb", values[1], "runsc", values[2])
    for count, label in zip(matched, ("Linux vs runb", "Linux vs runsc", "runb vs runsc")):
        print(f"{label} {count}/{len(names)} matching observations")
    if args.strict and matched[0] < len(names):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
