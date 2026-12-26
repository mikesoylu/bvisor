"""Boot a real systemd and Docker in a standalone rootless system container.

The guest is a trusted Debian tree prepared with tests/system_rootfs.sh.
No host Docker socket, root or Internet access is required to run the tests.
"""

import argparse
import array
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time


def run(*argv, **kw):
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            text=True, check=True, timeout=90, **kw)
    return result.stdout.strip()


def check_identity(pid, name, guest_pid, ceiling=0x405FB):
    proc = Path(f"/proc/{pid}")
    assert (proc / "comm").read_text().strip() == name
    status = dict(line.split(":", 1) for line in (proc / "status").read_text().splitlines())
    assert int(status["NSpid"].split()[-1]) == guest_pid
    assert set(map(int, status["Uid"].split())) == {os.getuid()}
    assert set(map(int, status["Gid"].split())) == {os.getgid()}
    assert status["NoNewPrivs"].strip() == "1"
    assert status["Seccomp"].strip() == "2"
    # Read the real kernel sets from outside the guest. In particular,
    # no thread can regain SYS_ADMIN, NET_ADMIN, NET_RAW, MKNOD, AUDIT_WRITE or
    # SETFCAP on exec. Check the ceiling even for inactive permissions.
    for thread in (proc / "task").iterdir():
        try:
            fields = dict(line.split(":", 1) for line in (thread / "status").read_text().splitlines())
        except (FileNotFoundError, ProcessLookupError):
            continue
        for key in ("CapBnd", "CapEff", "CapPrm", "CapInh", "CapAmb"):
            assert int(fields[key], 16) & ~ceiling == 0, (thread, key, fields[key])


def check_inner(group, init, guest, name, ceiling):
    # Docker reports its PID in systemd's PID namespace. Locate that PID
    # in the delegated tree, then check the host's view of its credentials.
    init_status = Path(f"/proc/{init}/status").read_text().splitlines()
    depth = next(len(line.split()) - 2 for line in init_status if line.startswith("NSpid:"))
    target = guest("docker", "inspect", "--format", "{{.State.Pid}}", name)
    for procs in group.rglob("cgroup.procs"):
        try:
            pids = procs.read_text().split()
        except FileNotFoundError:
            continue
        for pid in pids:
            try:
                lines = Path(f"/proc/{pid}/status").read_text().splitlines()
            except (FileNotFoundError, ProcessLookupError):
                continue
            ns = next((line.split()[1:] for line in lines if line.startswith("NSpid:")), [])
            if len(ns) == depth + 2 and ns[depth] == target:
                assert ns[-1] == "1", ns
                check_identity(pid, "busybox", 1, ceiling)
                # Check the real namespaces and the guest view independently.
                namespaces = {}
                for kind in ("user", "uts", "cgroup", "ipc", "net", "mnt", "pid"):
                    namespaces[kind] = os.readlink(f"/proc/{pid}/ns/{kind}")
                    assert namespaces[kind] != os.readlink(f"/proc/{init}/ns/{kind}"), (name, kind)
                    nested = guest("readlink", f"/proc/{target}/ns/{kind}")
                    assert nested == namespaces[kind], (kind, nested, namespaces[kind])
                    assert nested != guest("readlink", f"/proc/1/ns/{kind}")
                    view = guest("docker", "exec", name, "/bin/busybox", "readlink", f"/proc/self/ns/{kind}")
                    assert view == nested, (name, kind, view, nested)
                    if kind == "pid":
                        assert guest("docker", "exec", name, "/bin/busybox", "readlink", "/proc/1/ns/pid") == view
                assert guest("docker", "exec", name, "/bin/busybox", "cat", "/proc/self/cgroup") == "0::/"
                ps = guest("docker", "exec", name, "/bin/busybox", "ps").splitlines()
                assert len(ps) == 3 and ps[1].split()[0] == "1" and "sleep 90" in ps[1], ps
                assert int(ps[2].split()[0]) > 1 and "busybox ps" in ps[2], ps
                stat = guest("docker", "exec", name, "/bin/busybox", "cat", "/proc/1/stat").split()
                assert stat[0] == "1" and stat[3] == "0"
                assert stat[4:6] == ["1", "1"]
                return namespaces
    raise AssertionError(f"missing nested Docker process {name}")


def check_helpers(pid):
    # The helpers are siblings of PID 1. Read their real credentials
    # from the host and make sure each has only its assigned rights.
    parent = next(line.split()[1] for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                  if line.startswith("PPid:"))
    expected = {"rb-maps": 0x800000c0, "rb-route": 0x1000, "rb-sysctl": 0x201000,
                "rb-netguard": 0x201000, "rb-shm-factory": 0x200000,
                "rb-fsctx": 0x200000, "rb-nsfs": 0x200000, "rb-cgns": 0x200000, "rb-pidns": 0x200000,
                "rb-netview": 0x200000, "rb-socket": 0x2000C0, "rb-mqueue": 0x2000CA, "rb-shm": 0, "rb-layers": 0x20001B,
                "rb-mntattr": 0x240000, "rb-move": 0x240000,
                "rb-umount": 0x240000, "rb-pivot": 0x240000, "rb-mntview": 0x240000}
    children = Path(f"/proc/{parent}/task/{parent}/children").read_text().split()
    workers = {}
    for child in children:
        try:
            lines = Path(f"/proc/{child}/status").read_text().splitlines()
        except (FileNotFoundError, ProcessLookupError):
            continue
        fields = dict(line.split(":", 1) for line in lines)
        name = fields["Name"].strip()
        if name in expected:
            rights = expected.pop(name)
            if name in ("rb-pivot", "rb-umount"):
                workers[name] = int(child)
            assert int(fields["CapEff"], 16) == int(fields["CapPrm"], 16) == rights
            assert all(int(fields[key], 16) == 0 for key in ("CapInh", "CapAmb", "CapBnd"))
            assert fields["NoNewPrivs"].strip() == "1" and fields["Seccomp"].strip() == "2"
            assert set(map(int, fields["Uid"].split())) == {os.getuid()}
    assert not expected, expected
    return int(parent), workers


def check_interrupted_mount(cmd, name, log, parent, worker_name, worker):
    # Delay only this sandbox's worker. A timer expires while the
    # operation is pending. Never replay a committed mount operation.
    operation = "pivot_root" if worker_name == "rb-pivot" else "umount2"
    program = r"""
        use strict;
        use POSIX;
        sub call {
            my ($nr, @args) = @_;
            die "call $nr: $!" if syscall($nr, @args) < 0;
        }
        my $base = "/tmp/timed-$ARGV[0]";
        mkdir($base) or die $!;
        call(272, 0x20000);
        call(165, "tmpfs", $base, "tmpfs", 6, "size=32k");
        chdir($base) or die $!;
        mkdir("old") or die $!;
        if ($ARGV[0] eq "umount2") {
            call(155, ".", "old");
            chdir("/old") or die "old: $!";
        }
        my $seen = 0;
        my $action = POSIX::SigAction->new(sub { $seen++ }, POSIX::SigSet->new(), POSIX::SA_RESTART());
        POSIX::sigaction(POSIX::SIGALRM(), $action) or die $!;
        call(38, 0, pack("q4", 0, 0, 0, 45000), 0);
        if ($ARGV[0] eq "umount2") {
            call(166, ".", 2);
            die "detach" unless $seen == 1 && ! -d "/old/etc";
        } else {
            call(155, ".", "old");
            die "pivot" unless $seen == 1 && ! -d "/etc" && -d "/old/etc";
        }
    """
    count = log.read_text().count(f"name={operation}")
    fd = os.pidfd_open(worker)
    try:
        status = Path(f"/proc/{worker}/status").read_text().splitlines()
        assert f"PPid:\t{parent}" in status and f"Name:\t{worker_name}" in status
        signal.pidfd_send_signal(fd, signal.SIGSTOP)
        try:
            proc = subprocess.Popen([*cmd, "exec", name, "perl", "-e", program, operation], stdin=subprocess.DEVNULL)
            for _ in range(500):
                if log.read_text().count(f"name={operation}") > count or proc.poll() is not None:
                    break
                time.sleep(0.005)
            time.sleep(0.15)
        finally:
            signal.pidfd_send_signal(fd, signal.SIGCONT)
    finally:
        os.close(fd)
    try:
        assert proc.wait(timeout=10) == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert log.read_text().count(f"name={operation}") == count + 1


def check_interactive_shell(guest, image):
    checks = """
        test "$$" = 1 || exit 1
        case "$-" in *m*) ;; *) exit 1 ;; esac
        /bin/busybox tty || exit 1
        /bin/busybox sleep 0.02 &
        wait "$!" && echo jobs-ok
    """
    result = guest("script", "-qec", f"docker run --rm -it --network none {image} /bin/sh -ic '{checks}'",
                   "/dev/null")
    assert "/dev/pts/" in result and "jobs-ok" in result and "can't" not in result, result


def check_admission(guest, leaf):
    # Reserve half of each parent budget without actually consuming it.
    # A second reservation must fail before its command can print.
    memory = int((leaf / "memory.max").read_text()) // 8192 * 4096
    tasks = int((leaf / "pids.max").read_text()) // 2
    common = ("docker", "run", "--network=none")
    limits = (f"--memory={memory}", f"--pids-limit={tasks}")
    guest(*common, *limits, "-d", "--name", "holder", "local:probe", "/bin/busybox", "sleep", "60")
    for option in limits:
        try:
            guest(*common, "--rm", option, "local:probe", "/bin/busybox", "echo", "started")
        except subprocess.CalledProcessError as error:
            assert error.returncode == 137 and "started" not in error.stdout, error
        else:
            raise AssertionError(f"oversubscribed {option}")
        assert guest("docker", "exec", "holder", "/bin/busybox", "cat", "/proc/1/comm") == "busybox"
    guest("docker", "rm", "-f", "holder")
    assert guest(*common, "--rm", *limits, "local:probe", "/bin/busybox", "echo", "ok") == "ok"
    print("Aggregate admission, live reservations and reuse after exit passed.")


def check_concurrent_launch(guest, stress):
    # Reuse container names and paths after removal. Each new PID 1
    # and each docker exec must see their own private root and boot ID.
    seen = set()
    peers = ("1", "2", "3", "4") if stress else ("1", "2", "3")
    if stress:
        guest("docker", "run", "--network=none", "-d", "--name", "witness",
              "local:probe", "/bin/busybox", "sleep", "300")
        witness = ("docker", "exec", "witness", "/bin/busybox", "cat", "/proc/sys/kernel/random/boot_id")
        stable = guest(*witness)
        assert len(stable) == 36
        seen.add(stable)
        # The same Docker ID will later reuse the cgroup path. Keep a
        # named object live until the old namespace disappears.
        guest("docker", "exec", "witness", "/bin/perl", "-e",
              'die "queue: $!" if syscall(68, 654321, 03600) < 0;')
    for _ in range(12 if stress else 1):
        result = guest("sh", "-ec", r"""
            pids=""
            for n in "$@"; do
                (
                    peer="peer$n"
                    docker run --network none --memory=48m --pids-limit=16 --hostname "$peer" --name "$peer" \
                        -d local:probe /bin/sh -ec '/bin/busybox hostname >/owner; exec /bin/busybox sleep 60' >/dev/null
                    test "$(docker exec "$peer" /bin/busybox hostname)" = "$peer"
                    docker exec "$peer" /bin/sh -ec '
                        for i in 1 2 3 4 5; do test ! -s /owner || break; /bin/busybox sleep 0.1; done
                        test "$(/bin/busybox cat /proc/1/root/owner)" = "$(/bin/busybox hostname)"
                        test ! -e /proc/1/root/var/run/docker.sock
                        /bin/busybox cat /proc/sys/kernel/random/boot_id'
                    docker rm -f "$peer" >/dev/null
                ) >"/tmp/peer$n" &
                pids="$pids $!"
            done
            for p in $pids; do wait "$p"; done
            for n in "$@"; do cat "/tmp/peer$n"; done
        """, "concurrent", *peers).splitlines()
        assert len(result) == len(peers), result
        for boot in result:
            assert len(boot) == 36 and boot not in seen, boot
            seen.add(boot)
        if stress:
            assert guest(*witness) == stable
    if stress:
        assert guest("docker", "ps", "-a", "--format", "{{.Names}}") == "witness"
        guest("docker", "exec", "witness", "/bin/perl", "-e",
              'die "lost queue" if syscall(68, 654321, 0) < 0;')
        guest("docker", "restart", "-t", "1", "witness")
        fresh = guest(*witness)
        assert len(fresh) == 36 and fresh not in seen
        guest("docker", "exec", "witness", "/bin/perl", "-e",
              'die "old queue" unless syscall(68, 654321, 0) < 0 && $! == 2;')
        guest("docker", "rm", "-f", "witness")
        print("48 launches, 96 exec joins and a persistent peer with clean restart passed.")
    outer = guest("readlink", "/proc/self/ns/cgroup")
    inner = guest("docker", "run", "--rm", "--cgroupns=host", "--network=none",
                  "local:probe", "/bin/sh", "-ec", """
        /bin/busybox grep -q ' /sys/fs/cgroup cgroup2 ro,' /proc/mounts
        test "$(/bin/busybox cat /proc/self/cgroup)" = 0::/
        /bin/busybox readlink /proc/self/ns/cgroup
    """)
    assert inner.startswith("cgroup:[") and inner != outer, (inner, outer)
    print("Concurrent launches, private roots, simultaneous exec and cgroup isolation passed.")


def check_workload_accounts(guest):
    # Linux must enforce the CPU, process and memory ceilings. Blood
    # answers sysinfo from the same leaf, even on a fresh docker exec.
    guest("docker", "run", "--rm", "--network=none", "--memory=64m", "--pids-limit=8", "--cpus=0.25",
          "local:probe", "/bin/perl", "-e", r"""
        sub read_one {
            open(my $f, "<", $_[0]) or die "$_[0]: $!";
            return scalar readline($f);
        }
        my $info = "\0" x 112;
        die "sysinfo: $!" unless syscall(99, $info) == 0;
        die "total" unless unpack("x32Q", $info) == 67108864;
        die "process count" unless unpack("x80S", $info) == 1;
        die "meminfo" unless read_one("/proc/meminfo") =~ /^MemTotal:\s+65536 kB/;
        die "cpu" unless read_one("/sys/fs/cgroup/cpu.max") eq "25000 100000\n";
        die "oom" unless read_one("/sys/fs/cgroup/memory.oom.group") == 1;
        die "shmmax" unless read_one("/proc/sys/kernel/shmmax") == 67108864;
        die "shm budget: $!" unless syscall(29, 0, 67112960, 0600) < 0 && $! == 28;
        die "loadavg" unless read_one("/proc/loadavg") =~ m{ \d+/1 1\s*$};
        for my $key ("memory.max", "pids.max", "cpu.max", "cgroup.procs") {
            die "writable $key" if open(my $f, ">", "/sys/fs/cgroup/$key");
        }
        for my $path ("/proc/gvisor/spec_environ", "/proc/sentry-meminfo") {
            die "private $path" if open(my $f, "<", $path);
        }
        my @children;
        for (1..8) {
            my $pid = fork();
            if (!defined $pid) { die "fork: $!" unless $! == 11; last }
            if (!$pid) { sleep 5; exit 0 }
            push @children, $pid;
        }
        die "pids.max" unless scalar(@children) == 7;
        kill 9, @children;
        waitpid($_, 0) for @children;
    """)
    # Bounded allocation, at most 64 MiB. Both peer servers stay live.
    try:
        guest("docker", "run", "--name", "small", "--network=none", "--memory=32m",
              "local:probe", "/bin/perl", "-e", 'my @v; push @v, ("x" x 1048576) for 1..64;')
    except subprocess.CalledProcessError as error:
        assert error.returncode == 137, error
    else:
        raise AssertionError("memory limit did not terminate workload")
    assert guest("docker", "inspect", "--format", "{{.State.OOMKilled}}", "small") == "true"
    guest("docker", "rm", "small")
    controller = guest("cat", "/proc/sys/kernel/random/boot_id")
    seen = {controller}
    for name, sibling in (("fs1", "fs2"), ("fs2", "fs1")):
        other = guest("docker", "inspect", "--format", "{{.State.Pid}}", sibling)
        boot = guest("docker", "exec", name, "/bin/busybox", "cat", "/proc/sys/kernel/random/boot_id")
        assert boot not in seen and len(boot) == 36, (name, boot, seen)
        seen.add(boot)
        guest("docker", "exec", name, "/bin/perl", "-e", r"""
            my $pid = int($ARGV[0]);
            die "peer process" if -d "/proc/$pid";
            open(my $table, "<", "/proc/net/netlink") or die $!;
            my @lines = <$table>;
            die "netlink table @lines" unless @lines == 2 && $lines[1] =~ / 424242 /;
            open(my $mounts, "<", "/proc/self/mountinfo") or die $!;
            die "unrestricted proc" unless grep { m{ /proc .* - proc .*subset=pid} } <$mounts>;
            die "kernel record" if -e "/proc/interrupts";
            die "checkpoint" if -e "/proc/gvisor/checkpoint";
            opendir(my $net, "/proc/net") or die "net directory: $!";
            my @real = stat("/proc/1/net");
            my $nfd = fileno($net);
            my @visible = stat("/proc/self/fd/$nfd");
            die "foreign network directory" unless @visible && @real && $real[0] == $visible[0] && $real[1] == $visible[1];
            die "peer signal: $!" unless syscall(62, $pid, 0) < 0 && $! == 3;
            die "peer pidfd: $!" unless syscall(434, $pid, 0) < 0 && $! == 3;
            open(my $uuid, "<", "/proc/sys/kernel/random/boot_id") or die $!;
            die "unstable boot ID" unless <$uuid> eq "$ARGV[1]\n";
            for my $name ("memory.max", "pids.max", "cpu.max") {
                open(my $limit, "<", "/sys/fs/cgroup/$name") or die $!;
                die "unlimited $name" unless <$limit> =~ /^[1-9][0-9]*/;
            }
        """, other, boot)
    print("Private procfs, netlink ports, abstract Unix sockets, PID targeting, sysinfo and enforced limits passed.")


def check_nested_devices(guest):
    # Give both servers the exact same target. Docker's default filter
    # denies mount before it reaches Blood, so this test uses the outer
    # filter alone. Neither server has CAP_SYS_ADMIN.
    server = r"""
        alarm 60;
        mkdir "/tmp";
        # Both workloads use the same abstract socket name and virtual
        # netlink port. Keep both descriptors live throughout the checks.
        my $unix = syscall(41, 1, 2, 0);
        my $addr = pack("S", 1) . "\0private-name";
        die "unix: $!" if $unix < 0 || syscall(49, $unix, $addr, length($addr)) < 0;
        my $events = syscall(41, 16, 2, 15);
        my $port = pack("SSLL", 16, 0, 424242, 0);
        die "uevent: $!" if $events < 0 || syscall(49, $events, $port, length($port)) < 0;
        my @handles;
        for (1..8) {
            my $handle = "\0" x 8;
            die "io_setup: $!" unless syscall(206, 512, $handle) == 0;
            push @handles, unpack("Q", $handle);
        }
        # Hold both workloads' entire poll allowances at the same time.
        # A partial batch fills the last slot, even on another context.
        my $event = syscall(290, 0, 0);
        die "eventfd: $!" if $event < 0;
        my @iocbs = map { pack("Qx8Sx2LQx32", $_, 5, $event, 1) } (0..16);
        die "initial polls: $!" unless syscall(209, $handles[0], 15, pack("p*", @iocbs)) == 15;
        die "partial polls: $!" unless syscall(209, $handles[1], 2, pack("p*", @iocbs[15,16])) == 1;
        die "excess poll" unless syscall(209, $handles[2], 1, pack("p", $iocbs[16])) < 0 && $! == 11;
        die "cancel: $!" unless syscall(210, $handles[0], $iocbs[0], 0) < 0 && $! == 115;
        die "reused poll: $!" unless syscall(209, $handles[2], 1, pack("p", $iocbs[16])) == 1;
        my $extra = "\0" x 8;
        die "aio budget" unless syscall(206, 1, $extra) < 0 && $! == 11;
        my $target = "/tmp/view";
        mkdir $target or die "mkdir: $!";
        sysopen(my $dev, "/dev/fuse", 2) or die "open: $!";
        my $opts = "fd=" . fileno($dev) . ",rootmode=40000,user_id=0,group_id=0";
        my $kind = "fuse.test";
        die "mount: $!" if syscall(165, 0, $target, $kind, 6, $opts) < 0;
        while (sysread($dev, my $packet, 132096)) {
            my ($len, $op, $id) = unpack("LLQ", $packet);
            die "frame" unless $len == length($packet) && $id;
            my $out;
            if ($op == 26) {
                die "incorrect pid" unless unpack("L", substr($packet, 32)) == 1;
                $out = pack("LLLLSSLLSx34", 7, 31, 131072, 0x400021, 16, 12, 131072, 1, 32);
            } elsif ($op == 3) {
                $out = pack("x16QQx44LLx20", 1, 0, 040000 | $ARGV[0], 1);
            } else { die "operation: $op" }
            my $reply = pack("LlQ", length($out) + 16, 0, $id) . $out;
            die "write: $!" unless syswrite($dev, $reply) == length($reply);
            if ($op == 26) { open(my $ready, ">", "/ready") or die $!; close($ready) }
        }
        die "unexpected FUSE disconnect: $!" unless $! == 19;
        open(my $done, ">", "/detached") or die $!;
        close($done);
        # Keep PID 1 alive until the client finishes checking the result.
        sleep 60;
    """
    for name, mode in (("fs1", "448"), ("fs2", "493")):
        guest("docker", "run", "-d", "--network=none", "--security-opt", "seccomp=unconfined",
              "--name", name, "local:probe", "/bin/perl", "-e", server, mode)
        try:
            guest("docker", "exec", name, "/bin/sh", "-ec",
                  "for i in 1 2 3 4 5; do test ! -f /ready || exit 0; /bin/busybox sleep 0.1; done; exit 1")
        except subprocess.CalledProcessError:
            guest("docker", "logs", name)
            raise
    for name, mode in (("fs1", "700"), ("fs2", "755"), ("fs1", "700")):
        assert guest("docker", "exec", name, "/bin/busybox", "stat", "-c", "%a", "/tmp/view") == mode
    check_workload_accounts(guest)
    # Leave both sets of objects live until the corresponding PID 1
    # exits. Numeric IDs and IPC_PRIVATE keys can repeat across workloads.
    for name in ("fs1", "fs2"):
        guest("docker", "exec", name, "/bin/perl", "-e", r"""
            for my $path ("aio-nr", "aio-max-nr") {
                open(my $fd, "<", "/proc/sys/fs/$path") or die "$path: $!";
                die "wrong reservation" unless <$fd> == 4096;
            }
            for my $path ("shmmni", "msgmni", "sem") {
                open(my $fd, "<", "/proc/sys/kernel/$path") or die "$path: $!";
                my @fields = split " ", <$fd>;
                die "wrong slots" unless $fields[-1] == 32;
            }
            for my $n (0..31) {
                for my $id (syscall(68, 0, 0600), syscall(64, 0, 1, 0600), syscall(29, 0, 4096, 0600)) {
                    die "IPC slot $n: $id $!" if $id < 0 || ($id & 32767) != $n;
                }
            }
            die "queue budget" unless syscall(68, 0, 0600) < 0 && $! == 28;
            die "sem budget" unless syscall(64, 0, 1, 0600) < 0 && $! == 28;
            die "shm budget" unless syscall(29, 0, 4096, 0600) < 0 && $! == 28;
        """)
    print("Independent IPC slots, memory budgets and AIO reservations passed.")
    # Check the Blood policy even when the inner daemon adds no filter.
    # A name with owner-search permission must resolve only locally.
    serials = []
    for name in ("fs1", "fs2"):
        serial = guest("docker", "exec", name, "/bin/perl", "-e", r"""
            die "admin grant" if syscall(157, 23, 21, 0, 0, 0) != 0;
            for my $flags (0x10000000, 0x6c020000, 0x7e020400, 0x20000) {
                die "unshare: $!" unless syscall(272, $flags) < 0 && $! == 1;
            }
            die "setns: $!" unless syscall(308, -1, 0x7e020000) < 0 && $! == 1;
            die "seccomp: $!" unless syscall(317, 1, 0, 0) < 0 && $! == 1;
            die "prctl: $!" unless syscall(157, 22, 2, 0, 0, 0) < 0 && $! == 1;
            my $label = "bvisor-private";
            my $serial = syscall(250, 1, $label, 0, 0, 0);
            die "keyctl: $!" if $serial <= 0;
            die "setperm: $!" if syscall(250, 5, $serial, 0x3f3f0000, 0, 0) < 0;
            my $pid = fork();
            die "fork: $!" unless defined $pid;
            if ($pid == 0) { exit(syscall(250, 0, -3, 0, 0, 0) == $serial ? 0 : 1); }
            die "inheritance" unless waitpid($pid, 0) == $pid && $? == 0;
            print $serial;
        """)
        serials.append(serial)
    assert serials[0] != serials[1], serials
    for i, name in enumerate(("fs1", "fs2")):
        guest("docker", "exec", name, "/bin/perl", "-e", r"""
            my $other = int($ARGV[1]);
            die "foreign serial: $!" unless syscall(250, 6, $other, 0, 0, 0) < 0 && $! == 126;
            my $label = "bvisor-private";
            die "wrong ring" unless syscall(250, 1, $label, 0, 0, 0) == int($ARGV[0]);
        """, serials[i], serials[1 - i])
    print("Private session keyrings and irreversible setup permission drops passed.")
    guest("docker", "exec", "--user", "123:456", "fs1", "/bin/perl", "-e", r"""
        my $target = "/tmp/view";
        die "non-owner detach" unless syscall(166, $target, 2) < 0 && $! == 13;
    """)
    guest("docker", "exec", "fs1", "/bin/perl", "-e", r"""
        my $wrong = "/tmp";
        die "real unmount" unless syscall(166, $wrong, 2) < 0 && $! == 1;
        my $target = "/tmp/view";
        die "FUSE detach: $!" unless syscall(166, $target, 2) == 0;
        die "repeated FUSE detach" unless syscall(166, $target, 2) < 0 && $! == 1;
        for (1..100) { exit 0 if -e "/detached"; select(undef, undef, undef, 0.01) }
        die "FUSE reader did not disconnect";
    """)
    guest("docker", "rm", "-f", "fs1")
    assert guest("docker", "exec", "fs2", "/bin/busybox", "stat", "-c", "%a", "/tmp/view") == "755"
    guest("docker", "rm", "-f", "fs2")
    print("Concurrent private FUSE mounts and independent shutdown passed.")


def check_peer_networks(guest):
    # Both peers have a live bridge endpoint. Check EACCES explicitly,
    # so an absent server, timeout or DNS failure cannot count as isolation.
    image = "local:probe"
    guest("docker", "run", "--rm", "-d", "--name", "listener", image,
          "/bin/busybox", "httpd", "-f", "-p", "8090", "-h", "/bin")
    target = guest("docker", "inspect", "--format", "{{.NetworkSettings.IPAddress}}", "listener")
    assert target
    for network in ("bridge", "extra"):
        guest("docker", "run", "--rm", "--network", network, image, "/bin/perl", "-e", r"""
            my $dest = pack("snC4x8", 2, 8090, split(/\./, $ARGV[0]));
            socket(my $tcp, 2, 1, 0) or die "socket: $!";
            die "TCP: $!" if connect($tcp, $dest) || $! != 13;
            socket(my $udp, 2, 2, 0) or die "socket: $!";
            die "UDP: $!" if defined(send($udp, "probe", 0, $dest)) || $! != 13;
            die "controller route" if connect($udp, pack("snC4x8", 2, 53, 192, 0, 2, 2)) || $! != 13;
        """, target)
    guest("docker", "exec", "listener", "/bin/busybox", "wget", "-T", "3", "-q",
          "-O", "/dev/null", "http://127.0.0.1:8090/busybox")
    guest("docker", "rm", "-f", "listener")
    print("Nested TCP and UDP peer isolation on the same bridge and across bridges passed.")


def wait_removed(leaf):
    for _ in range(100):
        if not leaf.exists():
            return
        time.sleep(0.05)
    raise AssertionError(f"stale cgroup {leaf}")


def exercise(binary, rootfs, base, online, stress):
    bundle = base / "bundle"
    bundle.mkdir()
    (bundle / "rootfs").symlink_to(rootfs)
    cmd = [binary, "--root", base / "state"]
    system = list(cmd)
    if os.environ.get("RB_CGROUP_ROOT"):
        system.extend(["--cgroup-root", os.environ["RB_CGROUP_ROOT"]])
    if online:
        system.append("--network=sandbox")
    run(*system, "spec", "--bundle", bundle, "--", "/sbin/init")
    name = "system"

    def guest(*args):
        return run(*cmd, "exec", name, *args)

    def shell(script):
        return guest("/bin/sh", "-ec", script)

    log = base / "boot.log"
    try:
        with log.open("w") as output:
            run(*system, "--strace", "--strace-syscalls=mq_open,mq_unlink,fsopen,fsconfig,fsmount,open_tree,move_mount,mount_setattr,mount,umount2,pivot_root",
                "run", "--detach", "--bundle", bundle, name, "/sbin/init", stderr=output)
        shell('timeout 30 sh -c "until test -S /run/systemd/private; do sleep 0.1; done"')
        assert guest("systemctl", "is-system-running", "--wait") == "running"
        shell("""
            for unit in docker containerd systemd-journald systemd-logind; do
                systemctl is-active --quiet "$unit"
            done
            test "$(cat /proc/1/comm)" = systemd
            test "$(cat /run/systemd/container)" = bvisor
            test ! -e /dev/net/tun
            test ! -e /sys/firmware
            if unshare -U true 2>/dev/null; then exit 1; fi
            if mknod /tmp/forbidden c 1 1 2>/dev/null; then exit 1; fi
            test "$(hostname)" = bvisor
            unshare -u sh -ec '
                hostname private
                test "$(uname -n)" = private
                test "$(cat /proc/sys/kernel/hostname)" = private
                test "$(unshare -u hostname)" = private
                test "$(nsenter -t 1 -u hostname)" = bvisor
                if setpriv --bounding-set=-sys_admin -- hostname denied 2>/dev/null; then exit 1; fi
                test "$(hostname)" = private
            '
            test "$(hostname)" = bvisor
            touch /etc/bvisor-private-change
        """)
        assert not (rootfs / "etc/bvisor-private-change").exists()
        # SCM_RIGHTS accounts queued descriptors across this host UID.
        # Keep an unrelated transfer outstanding while the worker sends
        # a mount context back to the supervisor.
        sender, receiver = socket.socketpair()
        with sender, receiver, open(os.devnull, "rb") as null:
            rights = array.array("i", [null.fileno()] * 6)
            sender.sendmsg([b"x"], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
            guest("perl", "-e", r"""
                # Linux amd64, using Debian's perl-base for the raw syscall ABI.
                use strict;
                sub call {
                    my ($nr, @args) = @_;
                    my $ret = syscall($nr, @args);
                    die "syscall $nr failed: $!\n" if $ret < 0;
                    return $ret;
                }
                sub deny {
                    my ($nr, @args) = @_;
                    die "unexpected success for syscall $nr\n" if syscall($nr, @args) >= 0;
                }
                sub uts {
                    my ($fd) = @_;
                    my $link = readlink("/proc/self/ns/uts");
                    my $ino = (stat "/proc/thread-self/ns/uts")[1];
                    my $pid = call(39);
                    die "UTS identity mismatch" unless $link eq "uts:[$ino]" &&
                        readlink("/proc/self/fd/$fd") eq $link &&
                        readlink("/proc/$pid/task/$pid/ns/uts") eq $link;
                    return $link;
                }
                my $uts = 0x04000000;
                my $original = call(257, -100, "/proc/self/ns/uts", 0, 0);
                my $first = uts($original);
                deny(56, $uts | 0x811, 0, 0, 0, 0); # CLONE_SIGHAND without CLONE_VM
                die "failed clone changed UTS" unless uts($original) eq $first;
                call(272, $uts);
                my $current = call(257, -100, "/proc/self/ns/uts", 0, 0);
                my $second = uts($current);
                die "unshare lost UTS" if $first eq $second;
                call(170, "saved", 5);
                call(308, $original, 0);
                die "failed to join parent" unless uts($original) eq $first;
                call(308, $current, $uts);
                die "failed to rejoin" unless uts($current) eq $second && qx(hostname) eq "saved\n";
                my $peer = call(434, $$, 0);
                deny(308, $peer, 0);
                deny(308, $peer, $uts | 0x20000);
                my $newpid = call(56, $uts | 17, 0, 0, 0, 0);
                if (!$newpid) {
                    my $newfd = call(257, -100, "/proc/self/ns/uts", 0, 0);
                    die "clone lost UTS" if uts($newfd) eq $second;
                    call(170, "child", 5);
                    die "child hostname" unless qx(hostname) eq "child\n";
                    call(308, $peer, $uts);
                    die "pidfd join" unless uts($current) eq $second && qx(hostname) eq "saved\n";
                    exit 0;
                }
                die "UTS child failed" unless waitpid($newpid, 0) == $newpid && $? == 0;
                die "leaked child hostname" unless qx(hostname) eq "saved\n";
                call(308, $original, $uts);
                die "failed to restore UTS" unless uts($original) eq $first;
                my %kinds = (mnt => 0x20000, cgroup => 0x02000000, uts => $uts,
                             ipc => 0x08000000, pid => 0x20000000, net => 0x40000000);
                my %handles;
                for my $name (keys %kinds) {
                    $handles{$name} = call(257, -100, "/proc/self/ns/$name", 0, 0);
                }
                my $both = $kinds{cgroup} | $uts;
                my $cg = readlink("/proc/self/ns/cgroup");
                my $before = qx(cat /proc/self/cgroup);
                deny(56, $both | 0x811, 0, 0, 0, 0);
                die "partial clone" if uts($original) ne $first || readlink("/proc/self/ns/cgroup") ne $cg;
                call(272, $both);
                my $private = call(257, -100, "/proc/self/ns/cgroup", 0, 0);
                my $fresh = readlink("/proc/self/ns/cgroup");
                die "cgroup identity" unless $fresh ne $cg && $fresh eq readlink("/proc/self/fd/$private") &&
                    $fresh eq "cgroup:[" . (stat "/proc/thread-self/ns/cgroup")[1] . "]";
                die "unshare" if readlink("/proc/self/ns/uts") eq $first;
                die "wrong cgroup root" unless qx(cat /proc/self/cgroup) eq "0::/\n";
                call(308, $handles{cgroup}, 0);
                die "lost membership" unless qx(cat /proc/self/cgroup) eq $before;
                call(308, $private, $kinds{cgroup});
                die "rejoin" unless qx(cat /proc/thread-self/cgroup) eq "0::/\n";
                my $member = call(56, $both | 17, 0, 0, 0, 0);
                if (!$member) {
                    die "clone" if readlink("/proc/self/ns/cgroup") eq $fresh;
                    call(308, $peer, $both);
                    die "combined pidfd join" unless readlink("/proc/self/ns/cgroup") eq $fresh;
                    exit 0;
                }
                die "namespace child" unless waitpid($member, 0) == $member && $? == 0;
                call(308, $handles{cgroup}, $kinds{cgroup});
                call(308, $original, $uts);
                deny(308, $handles{net}, $uts);
                deny(308, $handles{uts}, $kinds{mnt});
                deny(308, call(257, -100, "/proc/self/ns/user", 0, 0), 0);
                deny(308, call(257, -100, "/proc/self/ns/time", 0, 0), 0);
                call(308, $handles{net}, 0);
                call(308, $handles{net}, $kinds{net});
                my $net = $kinds{net};
                my $netid = readlink("/proc/self/ns/net");
                my $addr = pack("S<a*", 1, "\0bvisor.bind.$$");
                my $basefd = call(41, 1, 2, 0);
                call(49, $basefd, $addr, length($addr));
                # Unix bind keys include socket type. Hold the very same
                # abstract names in the parent and in both children.
                for my $kind (1, 5) {
                    my $stream = call(41, 1, $kind, 0);
                    call(49, $stream, $addr, length($addr));
                }
                deny(56, $net | 0x811, 0, 0, 0, 0);
                die "partial net" unless readlink("/proc/self/ns/net") eq $netid;
                my $netpid = call(56, $net | 17, 0, 0, 0, 0);
                if (!$netpid) {
                    my $name = readlink("/proc/self/ns/net");
                    die "network" if $name eq $netid;
                    my $savednet = call(257, -100, "/proc/thread-self/ns/net", 0, 0);
                    die "network identity" unless readlink("/proc/self/fd/$savednet") eq $name;
                    my $privatefd = call(41, 1, 0x80802, 0);
                    die "socket flags" unless call(72, $privatefd, 1, 0) == 1 && (call(72, $privatefd, 3, 0) & 0x800);
                    call(49, $privatefd, $addr, length($addr));
                    my $pair = "\0" x 8;
                    deny(53, 1, 2, 0, 0);
                    deny(53, 2, 2, 0, $pair);
                    die "socketpair" if syscall(53, 1, 0x80802, 0, $pair) < 0;
                    my ($left, $right) = unpack("L<2", $pair);
                    die "pair flags" unless call(72, $left, 1, 0) == 1 && (call(72, $right, 3, 0) & 0x800);
                    call(44, $left, "p", 1, 0, $addr, length($addr));
                    my $pairbyte = "?";
                    die "pair network" unless syscall(0, $privatefd, $pairbyte, 1) == 1 && $pairbyte eq "p";
                    call(3, $left);
                    call(3, $right);
                    for my $kind (1, 5) {
                        call(53, 1, 0x80800 | $kind, 0, $pair);
                        my ($a, $b) = unpack("L<2", $pair);
                        call(49, $a, $addr, length($addr));
                        deny(49, $b, $addr, length($addr));
                        die "flags" unless call(72, $a, 1, 0) && (call(72, $b, 3, 0) & 0x800);
                        call(1, $a, "s", 1);
                        die "pair" unless syscall(0, $b, $pairbyte, 1) == 1 && $pairbyte eq "s";
                        call(3, $a);
                        call(3, $b);
                    }
                    my $otherfd = call(41, 1, 2, 0);
                    deny(49, $otherfd, $addr, length($addr));
                    deny(41, 17, 3, 0);
                    deny(41, 2, 3, 1);
                    for my $family (2, 10) {
                        for my $pair ([1,0],[0x80801,6],[2,0],[0x80002,17]) {
                            call(3, call(41, $family, @$pair));
                        }
                    }
                    call(3, call(41, 16, 3, 0));
                    call(3, call(41, 16, 2, 0));
                    call(308, $peer, $net);
                    die "pidfd network" unless readlink("/proc/self/ns/net") eq $netid;
                    # The sender remains in the private network after rejoining.
                    call(44, $otherfd, "m", 1, 0, $addr, length($addr));
                    my $byte = "?";
                    die "lost private socket" unless syscall(0, $privatefd, $byte, 1) == 1 && $byte eq "m";
                    call(308, $savednet, 0);
                    die "rejoin" unless readlink("/proc/self/ns/net") eq $name;
                    my $table = qx(cat /proc/self/net/unix);
                    die "unix view" unless scalar(grep { /bvisor\.bind\./ } split("\n", $table)) == 1;
                    call(272, $net);
                    die "unshare" if readlink("/proc/self/ns/net") eq $name;
                    call(3, call(41, 1, 2, 0)); # warm the worker before dropping credentials
                    call(116, 0, 0);
                    call(119, 65534, 65534, 65534);
                    call(117, 65534, 65534, 65534);
                    my $sock = call(41, 1, 2, 0);
                    call(49, $sock, $addr, length($addr));
                    my @info = stat "/proc/self/fd/$sock";
                    die "worker identity" unless $info[4] == 65534 && $info[5] == 65534;
                    deny(308, $handles{net}, 0);
                    exit 0;
                }
                die "network child" unless waitpid($netpid, 0) == $netpid && $? == 0;
                call(3, $basefd);
                deny(272, 0x100020000);
                sub table {
                    my ($kind, $key) = @_;
                    open(my $fh, "<", "/proc/sysvipc/$kind") or die "sysvipc/$kind: $!";
                    return scalar grep { /^\s*$key\s/ } <$fh>;
                }
                sub info {
                    my ($nr, @args) = @_;
                    my $data = "\0" x 128;
                    die "IPC info $nr: $!" if syscall($nr, @args, $data) < 0;
                    return $data;
                }
                my $key = 0x2539;
                my $sem = call(64, $key, 1, 03600);
                my $msg = call(68, $key, 03600);
                my $buf = "\0" x 128;
                call(66, $sem, 0, 16, 42);
                my $firstipc = readlink("/proc/self/ns/ipc");
                call(272, $kinds{ipc});
                my $newipc = call(257, -100, "/proc/self/ns/ipc", 0, 0);
                die "unshare IPC" if readlink("/proc/self/ns/ipc") eq $firstipc;
                deny(64, $key, 1, 0);
                deny(68, $key, 0);
                deny(66, $sem, 0, 12, 0);
                deny(66, $sem, 0, 0, 0);
                deny(71, $msg, 0, 0);
                deny(66, $sem % 256, 0, 20, $buf);
                deny(71, $msg % 256, 13, $buf);
                die "foreign IPC listed" if table("sem", $key) || table("msg", $key);
                $buf = info(66, 0, 0, 19);
                die "SEM_INFO" if unpack("x28L<", $buf) != 0;
                $buf = info(71, 0, 12);
                die "MSG_INFO" if unpack("L<", $buf) != 0;
                my $othersem = call(64, $key, 1, 03600);
                my $othermsg = call(68, $key, 03600);
                call(66, $othersem, 0, 16, 99);
                die "missing IPC" unless table("sem", $key) == 1 && table("msg", $key) == 1;
                call(308, $handles{ipc}, 0);
                die "original IPC" unless call(64, $key, 1, 0) == $sem &&
                    call(68, $key, 0) == $msg && call(66, $sem, 0, 12, 0) == 42;
                my $groupsem = call(64, 0, 1, 0640);
                my $groupmsg = call(68, 0, 0640);
                call(66, $groupsem, 0, 16, 21);
                my $service = fork();
                die "fork: $!" unless defined $service;
                if (!$service) {
                    call(116, 1, pack("L<", 0));
                    call(106, 65534);
                    call(105, 65534);
                    deny(66, $sem, 0, 12, 0);
                    deny(66, $sem, 0, 16, 1);
                    deny(66, $sem, 0, 0, 0);
                    deny(71, $msg, 2, $buf);
                    deny(71, $msg, 0, 0);
                    die "group access" unless call(66, $groupsem, 0, 12, 0) == 21;
                    deny(66, $groupsem, 0, 16, 0);
                    deny(66, $groupsem, 0, 0, 0);
                    $buf = info(71, $groupmsg, 2);
                    deny(69, $groupmsg, pack("Q<", 1), 0, 04000);
                    deny(71, $groupmsg, 0, 0);
                    my $own = call(68, 0, 0600);
                    $buf = info(71, $own, 2);
                    die "wrong owner" if unpack("x4L<", $buf) != 65534 || unpack("x8L<", $buf) != 65534;
                    call(71, $own, 0, 0);
                    exit 0;
                }
                die "IPC permissions" unless waitpid($service, 0) == $service && $? == 0;
                call(66, $groupsem, 0, 0, 0);
                call(71, $groupmsg, 0, 0);
                call(66, $sem, 0, 0, 0);
                call(71, $msg, 0, 0);
                call(308, $newipc, $kinds{ipc});
                die "saved IPC" unless call(66, $othersem, 0, 12, 0) == 99 &&
                    call(68, $key, 0) == $othermsg;
                call(66, $othersem, 0, 0, 0);
                call(71, $othermsg, 0, 0);
                call(308, $handles{ipc}, 0);
                my $adjust = call(64, 0, 1, 0600);
                my $increment = pack("s<3", 0, 1, 4096);
                call(65, $adjust, $increment, 1);
                my $sharing = call(56, 0x40000 | 17, 0, 0, 0, 0);
                if (!$sharing) {
                    call(65, $adjust, $increment, 1);
                    call(272, 0x40000);
                    die "premature undo" unless call(66, $adjust, 0, 12, 0) == 2;
                    exit 0;
                }
                die "undo child" unless waitpid($sharing, 0) == $sharing && $? == 0;
                die "shared undo list" unless call(66, $adjust, 0, 12, 0) == 2;
                call(272, 0x40000);
                die "last undo" unless call(66, $adjust, 0, 12, 0) == 0;
                call(65, $adjust, $increment, 1);
                call(272, $kinds{ipc});
                call(308, $handles{ipc}, 0);
                die "unshare undo" unless call(66, $adjust, 0, 12, 0) == 0;
                call(65, $adjust, $increment, 1);
                call(308, $handles{ipc}, 0);
                die "setns undo" unless call(66, $adjust, 0, 12, 0) == 0;
                call(66, $adjust, 0, 0, 0);
                my $sharedkey = 1320621;
                my $mem = call(29, $sharedkey, 4096, 03600);
                my $base = call(30, $mem, 0, 0);
                my $marker = "shared";
                # A pipe copies known bytes into the attached mapping.
                pipe(my $in, my $out) or die "pipe: $!";
                call(1, fileno($out), $marker, 6);
                die "copy" if call(0, fileno($in), $base, 6) != 6;
                die "segment" unless table("shm", $sharedkey) == 1;
                die "SHM_INFO" unless unpack("x16Q<", info(31, 0, 14)) >= 1;
                die "IPC_STAT" unless unpack("x48Q<", info(31, $mem, 2)) == 4096;
                deny(29, $sharedkey, 0, 03600);
                my $space = readlink("/proc/self/ns/ipc");
                my $combined = $kinds{ipc} | $both;
                deny(56, 0x40000 | $kinds{ipc} | 17, 0, 0, 0, 0);
                deny(56, $combined | 0x811, 0, 0, 0, 0);
                die "failed clone changed IPC" unless readlink("/proc/self/ns/ipc") eq $space;
                my $shmchild = call(56, $combined | 17, 0, 0, 0, 0);
                if (!$shmchild) {
                    die "shared clone" if readlink("/proc/self/ns/ipc") eq $space;
                    deny(29, $sharedkey, 0, 0);
                    deny(30, $mem, 0, 0);
                    deny(31, $mem, 0, 0);
                    deny(31, $mem, 2, $buf);
                    deny(31, $mem % 256, 15, $buf);
                    die "foreign segment" if table("shm", $sharedkey) || unpack("L<", info(31, 0, 14)) != 0;
                    die "inherited mapping" unless unpack("P6", pack("Q<", $base)) eq $marker;
                    my $private = call(29, $sharedkey, 4096, 03600);
                    my $own = call(30, $private, 0, 0);
                    die "new memory" if unpack("P6", pack("Q<", $own)) ne "\0" x 6;
                    call(31, $private, 0, 0);
                    deny(29, $sharedkey, 0, 0);
                    die "still attached" unless unpack("x88Q<", info(31, $private, 2)) == 1;
                    call(67, $own);
                    deny(31, $private, 2, $buf);
                    call(308, $peer, $combined);
                    die "pidfd IPC join" unless readlink("/proc/self/ns/ipc") eq $space;
                    my $again = call(30, $mem, 0, 4096);
                    die "read-only mapping" unless unpack("P6", pack("Q<", $again)) eq $marker;
                    call(67, $again);
                    call(67, $base);
                    call(116, 0, 0);
                    call(106, 65534);
                    call(105, 65534);
                    deny(30, $mem, 0, 0);
                    deny(31, $mem, 0, 0);
                    my $user = call(29, 0, 4096, 0600);
                    my $ownbase = call(30, $user, 0, 0);
                    my $stats = info(31, $user, 2);
                    die "shm owner" unless unpack("x4L<", $stats) == 65534 && unpack("x12L<", $stats) == 65534;
                    call(31, $user, 0, 0);
                    call(67, $ownbase);
                    exit 0;
                }
                die "SHM child" unless waitpid($shmchild, 0) == $shmchild && $? == 0;
                die "lost IPC" if call(29, $sharedkey, 0, 0) != $mem;
                my $updated = info(31, $mem, 2);
                substr($updated, 20, 4) = pack("L<", 0400);
                call(31, $mem, 1, $updated);
                deny(30, $mem, 0, 0);
                call(31, $mem, 0, 0);
                call(67, $base);
                deny(31, $mem, 2, $buf);
                close($in);
                close($out);
                for (1..300) {
                    my $id = call(29, $sharedkey, 1, 03600);
                    deny(30, $mem, 0, 0);
                    my $ptr = call(30, $id, 0, 0);
                    call(31, $id, 0, 0);
                    call(67, $ptr);
                }
                die "orphaned segment" if table("shm", $sharedkey);
                my $mqname = "bvisor.test";
                my $mq = call(240, $mqname, 0302, 0600, 0);
                call(242, $mq, "base", 4, 0, 0);
                call(272, $kinds{ipc});
                deny(240, $mqname, 0, 0, 0);
                deny(241, $mqname);
                for my $bad ("", ".", "..", "/tmp/file", "bad/name", "z" x 256) {
                    deny(240, $bad, 0302, 0600, 0);
                    deny(241, $bad);
                }
                my $attr = pack("Q<8", 0, 2, 32, 0, 0, 0, 0, 0);
                my $nested = call(240, $mqname, 0302, 0600, $attr);
                die "mq CLOEXEC" unless call(72, $nested, 1, 0) == 1;
                call(242, $nested, "child", 5, 0, 0);
                my $reader = call(240, $mqname, 04000, 0, 0);
                my $client = fork();
                die "fork: $!" unless defined $client;
                if (!$client) {
                    call(116, 0, 0);
                    call(106, 65534);
                    call(105, 65534);
                    deny(240, $mqname, 0, 0, 0);
                    deny(241, $mqname);
                    umask(0077);
                    my $own = call(240, "own", 0302, 0666, $attr);
                    my @st = stat("/proc/self/fd/$own");
                    die "mq owner" unless @st && $st[4] == 65534 && $st[5] == 65534 && ($st[2] & 0777) == 0600;
                    call(241, "own");
                    my $limit = pack("Q<2", 0, 0);
                    call(160, 12, $limit);
                    deny(240, "limit", 0302, 0600, $attr);
                    exit 0;
                }
                die "mq client" unless waitpid($client, 0) == $client && $? == 0;
                call(241, $mqname);
                deny(240, $mqname, 0, 0, 0);
                my $payload = "\0" x 32;
                die "private mq: $!" unless syscall(243, $reader, $payload, 32, 0, 0) == 5 &&
                    substr($payload, 0, 5) eq "child";
                $payload = "\0" x 8192;
                die "inherited mq: $!" unless syscall(243, $mq, $payload, 8192, 0, 0) == 4 &&
                    substr($payload, 0, 4) eq "base";
                call(308, $handles{ipc}, 0);
                call(241, $mqname);
                for my $fd ($mq, $reader, $nested) { call(3, $fd); }
                my $dot = ".";
                die "initial namespace must be pinned" if syscall(155, $dot, $dot) >= 0 || $! != 1;
                mkdir("/tmp/working-directory", 0700) or die $!;
                chdir("/tmp/working-directory") or die $!;
                my $mnt = $kinds{mnt};
                my $origin = readlink("/proc/self/ns/mnt");
                deny(56, $mnt | 0x211, 0, 0, 0, 0); # CLONE_FS
                deny(56, $mnt | 0x811, 0, 0, 0, 0); # invalid after reservation
                die "failed mount clone" unless readlink("/proc/self/ns/mnt") eq $origin;
                my $mntchild = call(56, $mnt | 17, 0, 0, 0, 0);
                if (!$mntchild) {
                    die "mount clone" if readlink("/proc/self/ns/mnt") eq $origin;
                    die "clone cwd" unless qx(pwd) eq "/tmp/working-directory\n";
                    call(308, $peer, $mnt);
                    die "pidfd mount join" unless readlink("/proc/self/ns/mnt") eq $origin && qx(pwd) eq "/\n";
                    exit 0;
                }
                die "mount clone failed" unless waitpid($mntchild, 0) == $mntchild && $? == 0;
                my $confined = fork();
                die $! unless defined $confined;
                if (!$confined) {
                    call(157, 24, 18, 0, 0, 0); # SYS_CHROOT
                    deny(272, $mnt);
                    deny(308, $handles{mnt}, 0);
                    exit 0;
                }
                die "missing SYS_CHROOT" unless waitpid($confined, 0) == $confined && $? == 0;
                my $limited = fork();
                die $! unless defined $limited;
                if (!$limited) {
                    # Force the internal directory transfer to fail after
                    # CLONE_FS. A partial transition must never return.
                    call(160, 7, pack("Q<2", 0, 0));
                    syscall(272, $mnt);
                    exit 1;
                }
                die "partial root switch" unless waitpid($limited, 0) == $limited && ($? & 127) == 9;
                call(272, $mnt);
                die "lost cwd" unless qx(pwd) eq "/tmp/working-directory\n";
                my $joined = call(257, -100, "/proc/self/ns/mnt", 0, 0);
                my $mntid = readlink("/proc/self/ns/mnt");
                die "private mount identity" unless $mntid ne $origin &&
                    $mntid eq readlink("/proc/self/fd/$joined") &&
                    $mntid eq "mnt:[" . (stat "/proc/thread-self/ns/mnt")[1] . "]";
                call(308, $handles{mnt}, 0);
                die "join cwd" unless qx(pwd) eq "/\n";
                call(308, $joined, $kinds{mnt});
                call(3, $joined);
                rmdir("/tmp/working-directory") or die $!;
                deny(155, ".", "../old");
                call(165, 0, "/", 0, 0x44000, 0); # MS_PRIVATE | MS_REC
                deny(165, 0, "/", 0, 0xc0000, 0); # multiple propagation modes
                deny(430, "sysfs", 1);
                my $fs = call(430, "tmpfs", 1);
                deny(431, $fs, 5, "fd", 0, 1);
                deny(431, $fs, 1, "size", "-1", 0);
                call(431, $fs, 1, "mode", "0700", 0);
                call(431, $fs, 1, "size", "128k", 0);
                call(431, $fs, 6, 0, 0, 0);
                deny(432, $fs, 1, 0x100000);
                my $tree = call(432, $fs, 1, 6);
                die "missing close-on-exec" unless call(72, $tree, 1, 0) == 1;
                my $pending = call(430, "tmpfs", 1);
                call(431, $pending, 6, 0, 0, 0);
                my $path = "/tmp/mount-probe";
                mkdir($path, 0700) or die $!;
                deny(429, $tree, "", -100, $path, 0x104);
                deny(429, $tree, "", -100, $path, 0x204);
                deny(429, $tree, "", -100, $path, 0);
                open(my $info, "<", "/proc/self/mountinfo") or die $!;
                die "mount present too early" if grep { / \Q$path\E / } <$info>;
                call(429, $tree, "", -100, $path, 4);
                seek($info, 0, 0) or die $!;
                die "stale mountinfo" unless grep { / \Q$path\E / } <$info>;
                close $info;
                die "private mount view" unless qx(cat /proc/mounts) =~ /\Q$path\E tmpfs /;
                open(my $f, ">", "$path/probe") or die $!;
                close $f;
                my $outside = fork();
                die $! unless defined $outside;
                if (!$outside) {
                    call(308, $handles{mnt}, 0);
                    die "private mount leaked" if -f "$path/probe" || qx(cat /proc/mounts) =~ /\Q$path\E tmpfs /;
                    call(308, $peer, $mnt);
                    die "lost private mount" unless -f "$path/probe" && readlink("/proc/self/ns/mnt") eq $mntid;
                    exit 0;
                }
                die "private mount join" unless waitpid($outside, 0) == $outside && $? == 0;
                my $other = "$path-next";
                mkdir($other, 0700) or die $!;
                my $dest = call(257, -100, $other, 0x280000, 0); # O_PATH | O_CLOEXEC
                call(429, -100, $path, $dest, "", 0x40);
                die "wrong mount after move" if -f "$path/probe" || ! -f "$other/probe";
                my $child = fork();
                die $! unless defined $child;
                if (!$child) {
                    # An open handle must not outlive the caller's authority.
                    call(157, 24, 21, 0, 0, 0);
                    for my $name (keys %kinds) {
                        my $kind = $kinds{$name};
                        deny(272, $kind);
                        deny(308, $handles{$name}, 0);
                        deny(308, $handles{$name}, $kind);
                        deny(308, $peer, $kind);
                        die "clone after drop" if syscall(56, $kind | 17, 0, 0, 0, 0) >= 0 || $! != 1;
                    }
                    call(272, 0x600); # CLONE_FS | CLONE_FILES
                    deny(430, "tmpfs", 1);
                    deny(432, $pending, 1, 0);
                    deny(428, -100, $other, 0x80001);
                    deny(165, "tmpfs", $path, "tmpfs", 6, "size=64k");
                    deny(165, "sysfs", $path, "sysfs", 15, 0);
                    deny(429, $tree, "", -100, $path, 4);
                    deny(442, $tree, "", 0x1000, pack("Q<4", 1, 0, 0, 0), 32);
                    deny(166, $other, 2);
                    exit 0;
                }
                die "capability drop failed" if waitpid($child, 0) != $child || $? != 0;
                # The rejected fsmount left the context untouched.
                call(3, call(432, $pending, 1, 0));
                call(3, $pending);
                call(429, $tree, "", -100, $path, 4);
                rmdir($other) or die $!;
                my $attr = pack("Q<4", 8, 0, 0, 0);
                deny(442, -100, "/proc/self/fd/$tree", 0x8100, $attr, 32);
                deny(442, -100, "/proc/self/fd/$tree/..", 0x8000, $attr, 32);
                call(442, -100, "/proc/self/fd/$tree", 0x8000, $attr, 32);
                call(442, -100, "/proc/thread-self/fd/$tree", 0x8000, $attr, 32);
                call(442, $tree, "", 0x9000, pack("Q<4", 8, 0, 0, 0), 32);
                deny(442, $tree, "", 0x1000, pack("Q<4", 0, 8, 0, 0), 32);
                deny(442, $tree, "", 0x1000, pack("Q<4", 0x100000, 0, 0, 0), 32);
                call(442, -100, $path, 0x100, pack("Q<4", 1, 0, 0, 0), 32);
                die "expected a read-only mount" if open($f, ">", "$path/block") || $! != 30;
                symlink($path, $other) or die $!;
                deny(166, $other, 2);
                unlink($other) or die $!;
                deny(166, $path, 1);
                deny(166, $path, 4);
                die "lost mount" unless -f "$path/probe";
                call(166, $path, 2);
                die "stale mount" if -f "$path/probe";
                # Legacy mount cannot bypass the filesystem allowlist.
                # Exercise flags 15 too, formerly a separate ptrace path.
                deny(165, "sysfs", $path, "sysfs", 0, 0);
                deny(165, "sysfs", $path, "sysfs", 15, "unexpected");
                deny(165, "tmpfs", $path, "tmpfs", 15, "size=16k,source=/tmp");
                deny(165, "tmpfs", $path, "tmpfs", 6, "size=101%");
                deny(165, "ramfs", $path, "ramfs", 6, "size=128k");
                deny(165, "devpts", $path, "devpts", 10, "mode=0620");
                deny(165, "proc", $path, "proc", 0, 0);
                deny(165, "mqueue", $path, "mqueue", 0, 0);
                deny(165, "overlay", $path, "overlay", 0, "lowerdir=/etc,upperdir=/tmp,workdir=/run");
                deny(165, "other", $path, "debugfs", 15, 0);
                call(165, "sysfs", $path, "sysfs", 15, 0);
                die "expected read-only synthetic sysfs" if -e "$path/firmware" || open($f, ">", "$path/block");
                call(166, $path, 0);
                call(165, "tmpfs", $path, "tmpfs", 6, "size=128k,mode=0710");
                die "incorrect mount mode" unless ((stat $path)[2] & 07777) == 0710;
                open($f, ">", "$path/regular") or die $!;
                deny(166, $path, 0); # in use
                close $f;
                call(166, $path, 0);
                die "regular unmount failed" if -f "$path/regular";
                mkdir($other, 0700) or die $!;
                my $source = "$path-src";
                mkdir($source, 0700) or die $!;
                open($f, ">", "$source/marker") or die $!;
                close $f;
                my $ref = call(257, -100, $source, 0x280000, 0);
                # The detached clone follows aliases rather than the original
                # descriptor slot. Ordinary non-cloning opens remain O_PATH.
                my $lookup = call(428, -100, $source, 0x80000);
                die "expected O_PATH" unless (call(72, $lookup, 3, 0) & 0x200000);
                call(3, $lookup);
                deny(428, $ref, "", 0x81003);
                my $copy = call(428, $ref, "", 0x89001);
                die "missing clone close-on-exec" unless call(72, $copy, 1, 0) == 1;
                my $alias = call(32, $copy);
                call(3, $copy);
                call(33, $ref, $copy);
                deny(429, $copy, "", -100, $path, 4);
                call(3, $copy);
                call(442, $alias, "", 0x1000, pack("Q<4", 1, 0, 0, 0), 32);
                call(429, $alias, "", -100, $path, 4);
                die "missing cloned file" unless -f "$path/marker";
                die "clone remained writable" if open($f, ">", "$path/blocked") || $! != 30;
                call(3, $alias);
                call(166, $path, 0);
                for (1 .. 160) {
                    my $discard = call(428, -100, $source, 1);
                    die "unexpected close-on-exec" if call(72, $discard, 1, 0);
                    call(3, $discard);
                }
                # A live tree consumes a bounded slot, including after dup.
                # Exhaustion must fail before fsmount consumes its context.
                my @handles;
                my $prepared = call(430, "tmpfs", 1);
                call(431, $prepared, 6, 0, 0, 0);
                for (1 .. 129) {
                    my @args = (-100, $source, 1);
                    my $fd = syscall(428, @args);
                    if ($fd == -1) { die "unexpected clone failure: $!" unless $! == 24; last; }
                    push @handles, $fd;
                }
                die "expected a finite mount table" unless @handles && @handles < 129;
                deny(432, $prepared, 1, 0);
                call(3, $_) for @handles;
                call(3, call(432, $prepared, 1, 0));
                call(3, $prepared);
                deny(165, "/proc/self/fd/$ref/..", $path, 0, 0x1000, 0);
                deny(165, "/proc/2147483647/ns/net", $path, 0, 0x1000, 0);
                call(165, "/proc/self/fd/$ref", $path, 0, 0x5000, 0);
                die "missing bind" unless -f "$path/marker";
                call(165, $path, $other, 0, 0x2000, 0);
                die "bad legacy move" if -f "$path/marker" || ! -f "$other/marker";
                call(165, 0, $other, 0, 0x1021, 0); # bind remount, read only
                die "bind remained writable" if open($f, ">", "$other/block") || $! != 30;
                open($f, ">", "$source/marker") or die "changed source";
                close $f;
                call(166, $other, 0);
                unlink("$source/marker") or die $!;
                rmdir($source) or die $!;
                rmdir($other) or die $!;
                rmdir($path) or die $!;
                # Fork into an independent namespace and pivot to a small
                # private root. Only this child should see the new /.
                $child = fork();
                die $! unless defined $child;
                if (!$child) {
                    call(272, 0x20000);
                    mkdir($path, 0700) or die $!;
                    call(165, "tmpfs", $path, "tmpfs", 6, "size=128k");
                    chdir($path) or die $!;
                    mkdir("old", 0700) or die $!;
                    call(155, ".", "old");
                    chdir("/") or die $!;
                    die "wrong root" if -d "/etc" || ! -d "/old/etc";
                    call(166, "/old", 2);
                    die "old root still attached" if -d "/old/etc";
                    exit 0;
                }
                die "pivot failed" if waitpid($child, 0) != $child || $? != 0 || ! -d "/etc";
                rmdir($path) or die $!;
            """)
        trace = log.read_text()
        names = {word for word in trace.split() if word.startswith("name=")}
        for operation in ("mq_open", "mq_unlink", "fsopen", "fsconfig", "fsmount", "open_tree", "move_mount", "mount_setattr", "mount", "umount2", "pivot_root"):
            assert f"name={operation}" in names, trace
        print("Private tmpfs, bind, move, remount, unmount, pivot and rejection checks passed.")
        state = json.loads(run(*cmd, "state", name))
        pid = state["pid"]
        check_identity(pid, "systemd", 1)
        parent, workers = check_helpers(pid)
        for worker_name, worker in workers.items():
            check_interrupted_mount(cmd, name, log, parent, worker_name, worker)
        print("Interrupted pivot and lazy detach each committed once.")
        guest("perl", "-e", r"""
            use strict;
            my $admin = 1 << 21;
            my $header = pack("L<2", 0x20080522, 0);
            sub caps {
                my $data = "\0" x 24;
                die "capget $!" if syscall(125, $header, $data) < 0;
                return unpack("L<6", $data);
            }
            sub setcaps {
                my $set = pack("L<6", @_);
                die "capset $!" if syscall(126, $header, $set) < 0;
            }
            sub denied {
                die "unexpected authority" if syscall(272, 0x04000000) >= 0 || $! != 1;
            }
            my @initial = caps();
            die "initial grant" unless ($initial[0] & $initial[1] & $admin) && syscall(157, 23, 21, 0, 0, 0) == 1;
            my @reduced = @initial;
            $reduced[0] &= ~$admin;
            setcaps(@reduced);
            denied();
            my @after = caps();
            die "effective admin" if ($after[0] & $admin) || !($after[1] & $admin);
            setcaps(@initial);
            die "restore $!" if syscall(272, 0x04000000) < 0;
            my $invalid = pack("L<6", 1 << 12, 1 << 12, 0, 0, 0, 0);
            die "bad capset" if syscall(126, $header, $invalid) >= 0 || $! != 1;
            die "failed capset changed grant" if syscall(272, 0x04000000) < 0;
            $reduced[1] &= ~$admin;
            setcaps(@reduced);
            denied();
            my $all = pack("L<6", @initial);
            die "permitted regain" if syscall(126, $header, $all) >= 0 || $! != 1;
            my $child = fork();
            die $! unless defined $child;
            if (!$child) { denied(); exit 0; }
            die "fork regain" unless waitpid($child, 0) == $child && $? == 0;
            die "exec regain" if system("unshare -u true 2>/dev/null") == 0;
            die "prctl $!" if syscall(157, 24, 21, 0, 0, 0) < 0;
            die "bound admin" if syscall(157, 23, 21, 0, 0, 0) != 0;
        """)
        guest("perl", "-e", r"""
            use strict;
            sub call {
                my ($nr, @args) = @_;
                my $ret = syscall($nr, @args);
                die "syscall $nr: $!" if $ret < 0;
                return $ret;
            }
            sub deny {
                my ($nr, @args) = @_;
                die "unexpected success for $nr" if syscall($nr, @args) >= 0;
            }
            my $parent = call(39);
            my $pin = call(434, $parent, 0);
            my $origin = readlink("/proc/self/ns/pid") or die $!;
            my $original = call(257, -100, "/proc/self/ns/pid", 0, 0);
            pipe(my $gate, my $release) or die $!;
            my $pid = call(56, 0x20000011, 0, 0, 0, 0);
            if (!$pid) {
                close $release;
                die "gate" unless sysread($gate, my $byte, 1) == 1;
                close $gate;
                die "init identity" unless call(39) == 1 && call(186) == 1 && call(110) == 0;
                die "namespace unchanged" if readlink("/proc/self/ns/pid") eq $origin;
                deny(308, $original, 0x20000000);
                deny(308, $pin, 0x20000000);
                for my $op (62, 200, 434, 145) { deny($op, $parent, 0); }
                deny(140, 0, $parent);
                deny(234, $parent, $parent, 0);
                deny(424, $pin, 0, 0, 0);
                deny(62, -1, 0);
                call(62, 1, 0);
                call(234, 1, 1, 0);
                my $me = call(434, 1, 0);
                call(424, $me, 0, 0, 0);
                deny(424, $me, 0, 0, 4);
                my $cap = "\0" x 24;
                my $header = pack("L<2", 0x20080522, $parent);
                deny(125, $header, $cap);
                $header = pack("L<2", 0x20080522, 1);
                die $! if syscall(125, $header, $cap) < 0;
                die "PID 1 grant" unless unpack("L<", $cap) & 0x200000;
                die "explicit self capset: $!" if syscall(126, $header, $cap) < 0;
                die "changed caller header" unless $header eq pack("L<2", 0x20080522, 1);
                $header = pack("L<2", 0x20080522, $parent);
                deny(126, $header, $cap);
                my $seen = 0;
                $SIG{USR1} = sub { $seen = 1 };
                my $inner = fork();
                die $! unless defined $inner;
                if (!$inner) {
                    die "parent identity" unless call(110) == 1;
                    call(424, $me, 10, 0, 0);
                    exit 0;
                }
                waitpid($inner, 0);
                die "signal" unless $seen && $? == 0;
                exit 0;
            }
            close $gate;
            my $name = readlink("/proc/$pid/ns/pid") or die $!;
            for my $fd (call(257, -100, "/proc/$pid/ns/pid", 0, 0), call(434, $pid, 0)) {
                call(308, $fd, 0x20000000);
                call(3, $fd);
                die "setns current" unless readlink("/proc/self/ns/pid") eq $origin;
                die "setns future" unless readlink("/proc/self/ns/pid_for_children") eq $name;
                my $joined = fork();
                die $! unless defined $joined;
                if (!$joined) {
                    die "joined parent" unless call(39) != 1 && call(110) == 0;
                    die "joined namespace" unless readlink("/proc/self/ns/pid") eq $name;
                    call(62, 1, 0);
                    exit 0;
                }
                die "join" unless waitpid($joined, 0) == $joined && $? == 0;
                call(308, $original, 0x20000000);
                die "restore" unless readlink("/proc/self/ns/pid_for_children") eq $origin;
            }
            die "release" unless syswrite($release, "x", 1) == 1;
            close $release;
            die "private pid $?" unless waitpid($pid, 0) == $pid && $? == 0;
            my $helper = fork();
            die $! unless defined $helper;
            if (!$helper) {
                call(272, 0x20000000);
                die "active membership changed" if readlink("/proc/self/ns/pid") ne $origin;
                my $pending = readlink("/proc/self/ns/pid_for_children") or die $!;
                die "future membership" if $origin eq $pending;
                pipe(my $reader, my $report) or die $!;
                pipe(my $done, my $finish) or die $!;
                my $leader = fork();
                die $! unless defined $leader;
                if (!$leader) {
                    close $reader;
                    close $finish;
                    die "pending activation" if call(39) != 1 || readlink("/proc/self/ns/pid") ne $pending;
                    my $kid = fork();
                    die $! unless defined $kid;
                    if (!$kid) {
                        sleep 20;
                        exit 1;
                    }
                    die "report" unless syswrite($report, pack("L<", $kid), 4) == 4;
                    die "gate" unless sysread($done, my $byte, 1) == 1;
                    exit 0;
                }
                close $report;
                close $done;
                die "missing child" unless sysread($reader, my $number, 4) == 4;
                my $childfd = call(434, unpack("L<", $number), 0);
                die "release" unless syswrite($finish, "x", 1) == 1;
                die "leader" unless waitpid($leader, 0) == $leader && $? == 0;
                die "fork in dead namespace" if syscall(57) >= 0 || $! != 12;
                my $poll = pack("L<S<S<", $childfd, 1, 0);
                die "descendant outlived namespace" unless syscall(7, $poll, 1, 2000) == 1 &&
                    (unpack("x6S<", $poll) & 1);
                exit 0;
            }
            die "reclamation" unless waitpid($helper, 0) == $helper && $? == 0;
        """)
        assert guest("unshare", "--pid", "--fork", "--mount-proc", "setpriv", "--reuid=123",
                     "--regid=456", "--clear-groups", "id", "-u") == "123"
        print("Virtual capability drops, private PID membership, signals and reaper lifetime passed.")
        group = Path("/sys/fs/cgroup" + Path(f"/proc/{pid}/cgroup").read_text().strip().split("::")[1])
        assert group.parts[-2:] == ("system", "init.scope")
        leaf = group.parent.parent
        assert (leaf / "cgroup.max.depth").read_text().strip() == "32"
        assert (leaf / "cgroup.max.descendants").read_text().strip() == "1024"
        daemon_pid = int(guest("systemctl", "show", "-p", "MainPID", "--value", "docker"))
        docker = group.parent / "system.slice/docker.service"
        pids = (docker / "cgroup.procs").read_text().split()
        host_daemon = next(p for p in pids if Path(f"/proc/{p}/comm").read_text().strip() == "dockerd")
        check_identity(host_daemon, "dockerd", daemon_pid)
        guest("perl", "-e", r"""
            use strict;
            my $header = pack("L<2", 0x20080522, 0);
            for my $bit (12, 13, 27, 29, 31) {
                my $set = pack("L<6", 1 << $bit, 1 << $bit, 0, 0, 0, 0);
                die "capset $bit should fail with EPERM" if syscall(126, $header, $set) >= 0 || $! != 1;
            }
            open(my $fd, ">", "/proc/sys/net/ipv4/ip_forward") or die $!;
            die $! if syscall(157, 24, 21, 0, 0, 0) < 0; # drop SYS_ADMIN from bounding set
            die "stale write grant" if defined(syswrite($fd, "0")) || $! != 1;
        """)
        shell("""
            test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
            # Dropping SYS_ADMIN must also disable virtual network controls.
            if printf 0 | setpriv --bounding-set=-sys_admin -- tee /proc/sys/net/ipv4/ip_forward >/dev/null 2>&1; then
                exit 1
            fi
            if printf 9 | tee /proc/sys/net/ipv4/ip_forward >/dev/null 2>&1; then exit 1; fi
            test "$(cat /proc/sys/net/ipv4/ip_forward)" = 1
        """)
        assert guest("systemd-run", "--quiet", "--wait", "--pipe", "--uid=nobody", "id", "-u") == "65534"
        print(f"systemd and dockerd run as host UID {os.getuid()}. Guest service UID 65534 passed.")
        assert guest("docker", "info", "--format", "{{.Driver}}") == "overlay2"
        shell("""
            mkdir -p /tmp/image/bin
            cp /bin/busybox /tmp/image/bin
            # The trusted Debian fixture includes perl-base. Copy only
            # its executable and runtime libraries for syscall checks.
            mkdir -p /tmp/image/lib64
            cp -L /usr/bin/perl /tmp/image/bin/
            cp -L /lib64/ld-linux-x86-64.so.2 /tmp/image/lib64/
            cp -L /lib/x86_64-linux-gnu/libm.so.6 /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libcrypt.so.1 /tmp/image/lib64/
            ln -s lib64 /tmp/image/lib
            ln -s busybox /tmp/image/bin/sh
            tar -C /tmp/image -cf /tmp/image.tar .
            docker import /tmp/image.tar local:probe
            docker run --rm --memory 64m --pids-limit 12 local:probe /bin/sh -ec '
                test "$$" = 1
                test "$(/bin/busybox cat /proc/1/comm)" = sh
                test -d /dev/mqueue
                test -c /dev/pts/ptmx
                /bin/busybox touch /owned
                /bin/busybox chown 123:456 /owned
                test "$(/bin/busybox stat -c %u:%g /owned)" = 123:456
                /bin/busybox chmod 600 /owned
                /bin/busybox mv /bin/sh /bin/moved
                test -L /bin/moved && test ! -L /bin/sh
                test "$(/bin/busybox cat /proc/self/cgroup)" = "0::/"
                test "$(/bin/busybox cat /sys/fs/cgroup/pids.max)" = 12
                test "$(/bin/busybox cat /sys/fs/cgroup/memory.max)" = 67108864
                test ! -e /sys/firmware
                test "$(/bin/busybox cat /proc/sys/net/ipv6/conf/eth0/disable_ipv6)" = 1
                test "$(/bin/busybox cat /proc/sys/net/ipv4/ip_unprivileged_port_start)" = 0
                /bin/busybox grep -q "^CapBnd:.*00000000000405fb$" /proc/self/status
                if /bin/busybox ip link set eth0 down 2>/dev/null; then exit 1; fi
            '
            docker network create extra
            docker run --rm --network extra --cap-drop ALL local:probe /bin/sh -ec '
                /bin/busybox grep -q "^CapEff:.*0000000000000000$" /proc/self/status
                /bin/busybox ip route | /bin/busybox grep -q "^default via "
            '
        """)
        check_admission(guest, leaf)
        check_concurrent_launch(guest, stress)
        check_peer_networks(guest)
        check_nested_devices(guest)
        shell("""
            docker network rm extra
            docker run --rm --network none --user 123:456 local:probe /bin/sh -ec '
                test "$$" = 1
                test "$(/bin/busybox id -u)" = 123
                test "$(/bin/busybox id -g)" = 456
                test -d /proc/1/
                /bin/busybox grep -q "^CapEff:.*0000000000000000$" /proc/self/status
                /bin/busybox ps | /bin/busybox grep -q "^ *1 *123 .*sh"
            '
            # The client has an outer private PTY and runc allocates a
            # separate inner devpts. No controlling host terminal is used.
            script -qec 'docker run --rm -it local:probe /bin/busybox tty' /dev/null | grep -q /dev/pts/
            docker run --rm -d --network none --hostname nested --name worker local:probe /bin/busybox sleep 90
            test "$(docker exec worker /bin/busybox hostname)" = nested
            test "$(docker exec worker /bin/busybox cat /proc/sys/kernel/hostname)" = nested
            test "$(hostname)" = bvisor
            test "$(docker exec -u 123:456 worker /bin/busybox id -u)" = 123
            test "$(docker exec -u 123:456 worker /bin/busybox id -g)" = 456
            docker run --rm -d --network none --cap-drop ALL --ipc=shareable --name dropped local:probe /bin/busybox sleep 90
        """)
        worker_ns = check_inner(group.parent, pid, guest, "worker", 0x405FB)
        dropped_ns = check_inner(group.parent, pid, guest, "dropped", 0)
        assert all(worker_ns[k] != dropped_ns[k] for k in worker_ns), (worker_ns, dropped_ns)
        check_interactive_shell(guest, "local:probe")
        for option in ("--pid=host", "--pid=container:worker", "--uts=host", "--ipc=host",
                       "--ipc=container:dropped", "--network=host", "--network=container:worker",
                       "--cap-add=SYS_ADMIN", "--privileged"):
            failed = subprocess.run([*cmd, "exec", name, "docker", "run", "--rm", option,
                                     "local:probe", "/bin/busybox", "true"],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=30)
            # Docker 26 maps a rejected bind of the host network to
            # ENOENT (127), and OCI setup errors to 125.
            assert failed.returncode in (125, 127) and b"Error response from daemon" in failed.stderr, (option, failed)
        assert guest("docker", "exec", "worker", "/bin/busybox", "hostname") == "nested"
        # Two active workloads reuse one key. Hold each segment until
        # both have been created, then reattach from new exec processes.
        for inner in ("worker", "dropped"):
            guest("docker", "exec", inner, "/bin/perl", "-e", r"""
                my $id = syscall(29, 1234567, 4096, 03600);
                die "shmget: $!" if $id < 0;
                my $ptr = syscall(30, $id, 0, 0);
                die "shmat: $!" if $ptr < 0;
                shmwrite($id, $ARGV[0], 0, 16) or die "shmwrite: $!";
                die "shmdt: $!" if syscall(67, $ptr) < 0;
            """, inner)
        for inner in ("worker", "dropped"):
            guest("docker", "exec", inner, "/bin/perl", "-e", r"""
                my $id = syscall(29, 1234567, 0, 0);
                die "shmget: $!" if $id < 0;
                shmread($id, my $bytes, 0, 16) or die "shmread: $!";
                die "foreign contents" unless unpack("Z*", $bytes) eq $ARGV[0];
                die "shmctl: $!" if syscall(31, $id, 0, 0) < 0;
            """, inner)
        # Use the system guest's perl-base to seed all three IPC tables
        # inside each container without giving either container any rights.
        for inner, key in (("worker", 1234001), ("dropped", 1234002)):
            target = guest("docker", "inspect", "--format", "{{.State.Pid}}", inner)
            guest("nsenter", "--ipc", "--target", target, "perl", "-e", r"""
                my $key = int($ARGV[0]);
                die "semget: $!" if syscall(64, $key, 1, 03600) < 0;
                die "msgget: $!" if syscall(68, $key, 03600) < 0;
                die "shmget: $!" if syscall(29, $key, 4096, 03600) < 0;
            """, str(key))
        for inner, key in (("worker", 1234001), ("dropped", 1234002)):
            target = guest("docker", "inspect", "--format", "{{.State.Pid}}", inner)
            for kind in ("msg", "sem", "shm"):
                listing = guest("docker", "exec", inner, "/bin/busybox", "cat", "/proc/sysvipc/" + kind)
                assert [int(line.split()[0]) for line in listing.splitlines()[1:]] == [key], listing
            guest("nsenter", "--ipc", "--target", target, "perl", "-e", r"""
                my $key = int($ARGV[0]);
                my $sem = syscall(64, $key, 1, 0);
                my $msg = syscall(68, $key, 0);
                my $shm = syscall(29, $key, 0, 0);
                die "shmctl: $!" if $shm < 0 || syscall(31, $shm, 0, 0) < 0;
                die "semctl: $!" if $sem < 0 || syscall(66, $sem, 0, 0, 0) < 0;
                die "msgctl: $!" if $msg < 0 || syscall(71, $msg, 0, 0) < 0;
            """, str(key))
        print("IPC namespaces, permissions, queues, semaphores and shared memory passed.")
        shell("""
            docker stop -t 1 worker dropped
            docker run --rm -v data:/data local:probe /bin/sh -c 'echo nested >/data/check'
            docker run --rm --read-only -v data:/data:ro --tmpfs /tmp:rw,nosuid,nodev,size=512k local:probe /bin/sh -ec '
                test "$(/bin/busybox cat /data/check)" = nested
                if /bin/busybox touch /forbidden 2>/dev/null; then exit 1; fi
                if /bin/busybox touch /data/forbidden 2>/dev/null; then exit 1; fi
                /bin/busybox touch /tmp/allowed
            '
            systemctl restart docker
            test "$(docker run --rm --network none -v data:/data local:probe /bin/busybox cat /data/check)" = nested
        """)
        print("Docker bridge, limits, PTY, exec, capability drops, read-only mounts, restart and volumes passed.")
        if online:
            assert "Hello from Docker!" in guest("docker", "run", "--rm", "hello-world")
            # The daemon pulls on the system link. A process behind
            # docker0 must also be able to resolve a name and use HTTPS.
            guest("docker", "run", "--rm", "alpine", "wget", "-q", "-T", "20", "-O", "/dev/null",
                  "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/latest-releases.yaml")
            check_interactive_shell(guest, "alpine")
            print("Public registry pull, bridge DNS and HTTPS passed.")
        guest("systemctl", "poweroff")
        assert json.loads(run(*cmd, "wait", name))["exitStatus"] == 0
        run(*cmd, "delete", name)
        wait_removed(leaf)
        print("Graceful shutdown and cgroup cleanup passed.")
        # A separate create/start exercises the pinned handles before PID 1
        # runs. No writable data survives the previous sandbox.
        with log.open("a") as output:
            # A created init keeps its configured stdout through start.
            subprocess.run([*system, "create", "--bundle", bundle, name, "/sbin/init"], stdin=subprocess.DEVNULL,
                           stdout=output, stderr=output, timeout=30, check=True)
        assert json.loads(run(*cmd, "state", name))["status"] == "created"
        run(*cmd, "start", name)
        shell(r"""
            test ! -e /etc/bvisor-private-change
            mkdir -p /sys/fs/cgroup/leftover/child /sys/fs/cgroup/"$(printf '\377')"
        """)
        pid = json.loads(run(*cmd, "state", name))["pid"]
        membership = Path(f"/proc/{pid}/cgroup").read_text().strip().split("::")[1]
        # Init can be in system/ or system/init.scope at this point.
        leaf = Path("/sys/fs/cgroup" + membership).parent
        if leaf.name == "system":
            leaf = leaf.parent
        assert (leaf / "system/leftover/child").is_dir()
        run(*cmd, "delete", "--force", name)
        wait_removed(leaf)
        print("Create, start, clean overlay and forced deletion passed.")
    except BaseException:
        print(log.read_text() if log.exists() else "No boot log")
        subprocess.run([*cmd, "delete", "--force", name], timeout=20)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rootfs", type=Path)
    parser.add_argument("--runtime", type=Path, default=Path("./runb"))
    parser.add_argument("--online", action="store_true", help="also test Docker Hub and outbound HTTPS")
    parser.add_argument("--stress", action="store_true", help="run 12 rounds of four concurrent nested containers")
    args = parser.parse_args()
    if os.getuid() == 0:
        parser.error("run as a regular user")
    if not __debug__:
        parser.error("this test requires Python assertions")
    with tempfile.TemporaryDirectory(prefix="bvisor-system-") as tmp:
        exercise(args.runtime.resolve(strict=True), args.rootfs.resolve(strict=True), Path(tmp), args.online, args.stress)
