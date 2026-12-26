"""Process groups, session leaders and concurrent job changes."""

GUEST = r"""
import errno, os, select, signal, sys, threading

def job():
    fields = {}
    for line in open("/proc/self/status"):
        if line.startswith(("NSpgid:", "NSsid:")):
            fields[line.split(":")[0]] = int(line.split()[-1])
    expected = fields["NSpgid"], fields["NSsid"]
    assert os.getpgrp() == expected[0]
    for target in (0, os.getpid(), threading.get_native_id()):
        assert (os.getpgid(target), os.getsid(target)) == expected
    return expected

def read(fd, size):
    assert select.select([fd], [], [], 3)[0]
    return os.read(fd, size)

def denied(function, *args):
    try:
        function(*args)
    except OSError as e:
        assert e.errno == errno.EPERM, e
    else:
        raise AssertionError((function, args))

parent = os.getpid()
original = job()
assert original[0] > 0
go, release = os.pipe()
out, announce = os.pipe()
child = os.fork()
if not child:
    me = os.getpid()
    assert job() == original
    os.write(announce, b"r")
    assert read(go, 1) == b"x"
    assert job() == (me, original[1])
    denied(os.setpgid, 0, 0x7fffffff)
    assert job() == (me, original[1])
    os.setpgid(0, original[0])
    assert job() == original
    os.write(announce, b"r")
    for i in range(20):
        assert read(go, 1) == b"x"
        os.setpgid(0, original[0] if i & 1 else 0)
        assert read(go, 1) == b"c"
        current = job()
        assert current[1] == original[1] and current[0] in (me, original[0])
        os.write(announce, current[0].to_bytes(4, "little"))
    os._exit(0)

assert read(out, 1) == b"r"
os.setpgid(child, 0)
assert os.getpgid(child) == child
os.write(release, b"x")
assert read(out, 1) == b"r"
assert os.getpgid(child) == original[0]
for i in range(20):
    os.write(release, b"x")
    os.setpgid(child, child if i & 1 else original[0])
    os.write(release, b"c")
    observed = int.from_bytes(read(out, 4), "little")
    assert os.getpgid(child) == observed
assert os.waitpid(child, 0) == (child, 0)
assert job() == original

# A nonleader changes the whole process's session. A different
# worker then takes over the leader PID across exec.
child = os.fork()
if not child:
    me = os.getpid()
    assert job() == original
    changes = []
    def new_session():
        os.setsid()
        changes.append(job())
    thread = threading.Thread(target=new_session)
    thread.start()
    thread.join()
    assert changes == [(me, me)] and job() == (me, me)
    denied(os.setsid)
    denied(os.setpgid, 0, 0)
    os.set_inheritable(announce, True)
    os.set_inheritable(go, True)
    def replace():
        assert job() == (me, me)
        program = '''
import os,select,sys
me, announce, go = map(int, sys.argv[1:])
assert os.getpid() == os.getpgrp() == os.getsid(0) == me
os.write(announce, b"n")
assert select.select([go], [], [], 3)[0]
assert os.read(go, 1) == b"n"
assert os.getpgid(0) == os.getsid(0) == me
'''
        os.execv(sys.executable, ["python3", "-ISB", "-c", program, str(me), str(announce), str(go)])
    thread = threading.Thread(target=replace)
    thread.start()
    thread.join()
    os._exit(99)
assert read(out, 1) == b"n"
assert os.getpgid(child) == child == os.getsid(child)
denied(os.setpgid, child, child)
os.write(release, b"n")
assert os.waitpid(child, 0) == (child, 0)

# A job and session can outlive their original leader. After adoption
# both the member's own kill(0) and the parent's killpg reach it.
leader = os.fork()
if not leader:
    os.setsid()
    assert job() == (os.getpid(), os.getpid())
    signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1, signal.SIGUSR2})
    member = os.fork()
    if member:
        os.write(announce, member.to_bytes(4, "little"))
        os._exit(0)
    old = job()
    assert read(go, 1) == b"m"
    assert os.getppid() == parent
    assert job() == old and old[0] == old[1]
    os.kill(0, signal.SIGUSR1)
    me = signal.sigtimedwait({signal.SIGUSR1}, 3)
    assert me and me.si_pid == os.getpid()
    other = signal.sigtimedwait({signal.SIGUSR2}, 3)
    assert other and other.si_pid == parent
    os._exit(0)
member = int.from_bytes(read(out, 4), "little")
assert os.waitpid(leader, 0) == (leader, 0)
assert os.getpgid(member) == os.getsid(member) == leader
os.write(release, b"m")
os.killpg(leader, signal.SIGUSR2)
peeked = os.waitid(os.P_PGID, leader, os.WEXITED | os.WNOWAIT)
assert peeked.si_pid == member and peeked.si_status == 0
assert os.waitpid(-leader, 0) == (member, 0)
assert job() == original
"""
