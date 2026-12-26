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
assert os.getpid() == 1 and death() == int(sys.argv[1])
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
