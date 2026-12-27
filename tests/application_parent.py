"""Virtual parent controls in the initial and direct exec thread groups."""

CONTROL = r"""
import ctypes as c, errno, os, signal, sys, threading
lib = c.CDLL(None, use_errno=True)

def death():
    state = c.c_int(-1)
    assert lib.prctl(2, c.byref(state), 0, 0, 0) == 0
    return state.value

def choose(value):
    assert lib.prctl(1, value, 0, 0, 0) == 0, c.get_errno()
    assert death() == value
"""

INITIAL = CONTROL + r"""
assert death() == signal.SIGKILL
for value in (0, 64, signal.SIGUSR1):
    choose(value)
assert lib.prctl(1, 65, 0, 0, 0) == -1 and c.get_errno() == errno.EINVAL
assert death() == signal.SIGUSR1
seen = []
def worker():
    seen.append(death())
    choose(signal.SIGUSR2)
    seen.append(death())
thread = threading.Thread(target=worker)
thread.start()
thread.join()
assert seen == [0, signal.SIGUSR2] and death() == signal.SIGUSR1
child = os.fork()
if not child:
    os._exit(0 if death() == 0 else 1)
assert os.waitpid(child, 0) == (child, 0)
"""

EXEC = CONTROL + r"""
def replace(value):
    choose(value)
    os.execl(sys.executable, sys.executable, "-ISB", "-c", sys.argv[1], str(int(value)))
choose(signal.SIGUSR1)
if sys.argv[2] == "leader":
    replace(signal.SIGUSR1)
else:
    w = threading.Thread(target=replace, args=(int(sys.argv[2]),))
    w.start()
    w.join()
    raise AssertionError("worker exec failed")
"""

AFTER_EXEC = CONTROL + r"""
observed = os.getpid(), death()
assert observed == (1, int(sys.argv[1])), observed
choose(0)
"""

AFTER_JOB = CONTROL + r"""
assert os.getppid() == 0 and death() == int(sys.argv[1])
choose(0)
"""

CHECKPOINT = CONTROL + r"""
choose(0)
gate, release = os.pipe()
ready, announce = os.pipe()
seen = []
def worker():
    assert death() == 0
    choose(signal.SIGUSR2)
    os.write(announce, b"x")
    assert os.read(gate, 1) == b"y"
    seen.append(death())
thread = threading.Thread(target=worker)
thread.start()
assert os.read(ready, 1) == b"x"
barrier()
assert death() == 0
choose(signal.SIGUSR1)
os.write(release, b"y")
thread.join()
assert seen == [signal.SIGUSR2] and death() == signal.SIGUSR1
os.write(1, b"restored parent controls\n")
"""

DESCENDANT = CONTROL + r"""
# The creating thread can die while its process and the child both
# remain alive. Deliver exactly one signal from the parent's group.
parent = os.getpid()
ready, notify = os.pipe()
children = []
old = signal.pthread_sigmask(signal.SIG_BLOCK, [signal.SIGUSR1, signal.SIGUSR2])
def sender():
    child = os.fork()
    if child:
        children.append(child)
        assert os.read(ready, 1) == b"r"
        return
    assert death() == 0
    choose(signal.SIGUSR1)
    assert lib.prctl(1, 65, 0, 0, 0) == -1 and c.get_errno() == errno.EINVAL
    assert death() == signal.SIGUSR1
    os.write(notify, b"r")
    event = signal.sigtimedwait([signal.SIGUSR1], 3)
    assert event is not None and event.si_signo == signal.SIGUSR1
    assert (event.si_pid, event.si_uid) == (parent, os.getuid()), event
    assert os.getppid() == parent and death() == signal.SIGUSR1
    assert signal.sigtimedwait([signal.SIGUSR1], 0) is None
    choose(0)
    os._exit(0)
worker = threading.Thread(target=sender)
worker.start()
worker.join()
assert len(children) == 1
assert os.waitpid(children[0], 0) == (children[0], 0)
os.close(ready)
os.close(notify)
signal.pthread_sigmask(signal.SIG_SETMASK, old)

# A nonleader exec preserves the execing thread's own registration.
child = os.fork()
if child:
    assert os.waitpid(child, 0) == (child, 0)
else:
    choose(signal.SIGUSR1)
    def replace():
        assert death() == 0
        choose(signal.SIGUSR2)
        os.execl(sys.executable, sys.executable, "-ISB", "-c", sys.argv[1])
    worker = threading.Thread(target=replace)
    worker.start()
    worker.join()
    os._exit(1)
"""

DESCENDANT_EXEC = CONTROL + r"""
assert death() == signal.SIGUSR2
choose(0)
choose(signal.SIGUSR1)
"""

DESCENDANT_DENIED = CONTROL + r"""
child = os.fork()
if not child:
    choose(signal.SIGUSR1)
    assert lib.prctl(1, signal.SIGUSR2, 0, 0, 0) == -1 and c.get_errno() == errno.EACCES
    assert death() == signal.SIGUSR1
    choose(0)
    os._exit(0)
assert os.waitpid(child, 0) == (child, 0)
"""


NOTIFY_INITIAL = CONTROL + r"""
assert death() == signal.SIGKILL
for value in (0, 64, signal.SIGUSR1):
    choose(value)
assert lib.prctl(1, 65, 0, 0, 0) == -1 and c.get_errno() == errno.EINVAL
assert lib.prctl(2, 1, 0, 0, 0) == -1 and c.get_errno() == errno.EFAULT
assert death() == signal.SIGUSR1
seen = []
def worker():
    seen.append(death())
    assert lib.prctl(1, 0, 0, 0, 0) == -1 and c.get_errno() == errno.EPERM
    seen.append(death())
w = threading.Thread(target=worker)
w.start()
w.join()
assert seen == [0, 0] and death() == signal.SIGUSR1
child = os.fork()
if not child:
    os._exit(0 if death() == 0 else 1)
assert os.waitpid(child, 0) == (child, 0)
"""

NOTIFY_EXEC = CONTROL + r"""
def fail_exec():
    try:
        os.execl("/missing-exec", "missing-exec")
    except FileNotFoundError:
        return
    raise AssertionError("unexpected exec")
def replace(expected):
    os.execl(sys.executable, sys.executable, "-ISB", "-c", sys.argv[1], str(int(expected)))
choose(signal.SIGUSR1)
fail_exec()
assert death() == signal.SIGUSR1
if sys.argv[3:] == ["overlap"]:
    # Both failed attempts have returned to the listener. The workers
    # must remain alive across the next exec, even if it is the leader's.
    ready = threading.Barrier(3, timeout=10)
    release = threading.Event()
    def blocked():
        fail_exec()
        assert death() == 0
        ready.wait()
        release.wait(15)
    for _ in range(2):
        threading.Thread(target=blocked, daemon=True).start()
    ready.wait()
else:
    w = threading.Thread(target=fail_exec)
    w.start()
    w.join()
assert death() == signal.SIGUSR1
if sys.argv[2] == "leader":
    replace(signal.SIGUSR1)
else:
    # A worker has no parent signal and inherits the numeric PID
    # during successful exec. The prior leader's override must vanish.
    w = threading.Thread(target=replace, args=(0,))
    w.start()
    w.join()
    raise AssertionError("worker exec failed")
"""

NOTIFY_CHECKPOINT = CONTROL + r"""
choose(signal.SIGUSR1)
barrier()
assert death() == signal.SIGUSR1
choose(0)
os.write(1, b"restored notify parent\n")
"""
