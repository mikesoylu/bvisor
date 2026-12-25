"""Exercise Docker's interactive CLI against an engine with runb as default.

Requires an existing local alpine:latest image, runc and Python 3.11+ on Linux.
Run once per engine. DOCKER_HOST and the active Docker context work as usual.
The optional Debian check also needs a local debian:trixie image and network access.
The test does not modify daemon configuration or pull images.
"""
import argparse
import contextlib
import errno
import io
import json
import os
import pty
import re
import select
import signal
import subprocess
import tarfile
import termios
import time


def docker(*args, data=None, check=True):
    result = subprocess.run(["docker", *args], input=data, capture_output=True, timeout=30)
    if check and result.returncode:
        raise RuntimeError(f"docker {args} failed\n{result.stderr.decode()}")
    return result


def output(*args):
    return docker(*args).stdout.decode().strip()


def interactive(args, groups, *, debian=False):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (32, 112))
    transcript = bytearray()
    position = 0

    def expect(pattern, timeout=10):
        nonlocal position
        until = time.monotonic() + timeout
        while True:
            match = re.search(pattern, transcript[position:])
            if match:
                position += match.end()
                return
            delay = until - time.monotonic()
            if delay <= 0 or not select.select([master], [], [], delay)[0]:
                raise AssertionError(f"missing {pattern!r}\n{transcript[-2000:]!r}")
            try:
                data = os.read(master, 65536)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                data = b""
            if not data:
                raise AssertionError(f"early EOF waiting for {pattern!r}\n{transcript!r}")
            transcript.extend(data)

    with contextlib.ExitStack() as stack:
        stack.callback(os.close, master)
        stack.callback(os.close, slave)
        proc = stack.enter_context(subprocess.Popen(
            ["docker", *args], stdin=slave, stdout=slave, stderr=slave, start_new_session=True))
        try:
            expect(rb"# " if debian else rb"/ # ")
            assert b"job control turned off" not in transcript, transcript
            if debian:
                os.write(master, b'uname -r; tty; echo "flags=$-"; id _apt\n')
                expect(rb"\n6\.1\.0-bvisor\r+\n/dev/pts/0\r+\nflags=[a-z]*m[a-z]*\r+\n")
                expect(rb"uid=42\(_apt\) gid=65534\(nogroup\)")
                os.write(master, b"apt update -o APT::Update::Error-Mode=any && "
                         b"DEBIAN_FRONTEND=noninteractive apt install -y curl && "
                         b"curl --version && curl -fsSI --max-time 20 https://deb.debian.org/debian/; "
                         b'echo "apt-exit=$?"; exit\n')
                expect(rb"\napt-exit=0\r+\n", timeout=240)
                assert proc.wait(timeout=10) == 0
                assert b"HTTP/" in transcript and b"libcurl/" in transcript
                for error in [b"Error:", b"Warning:", b"Permission denied", b"Operation not permitted",
                              b"unsandboxed", b"TIOCSCTTY", b"setgroups ", b"setegid ", b"seteuid "]:
                    if error in transcript:
                        i = transcript.index(error)
                        raise AssertionError(transcript[i:i+250])
                return
            os.write(master, b'uname -r; tty; echo "flags=$-"; id -G; stty size\n')
            expect(rb"\n6\.1\.0-bvisor\r+\n/dev/pts/0\r+\nflags=[a-z]*m[a-z]*\r+\n")
            expect(re.escape(groups.encode()) + rb"\r+\n32 112\r+\n")
            expect(rb"/ # ")
            termios.tcsetwinsize(master, (37, 104))
            # This synthetic PTY isn't the CLI's controlling terminal.
            proc.send_signal(signal.SIGWINCH)
            os.write(master, b'for i in 1 2 3 4 5 6 7 8; do stty size; sleep .1; done\n')
            expect(rb"\n37 104\r+\n")
            expect(rb"/ # ")
            os.write(master, b"sleep 40\n")
            expect(rb"sleep 40\r+\n")
            time.sleep(0.2)
            os.write(master, b"\x1a")
            expect(rb"Stopped\s+sleep 40")
            expect(rb"/ # ")
            os.write(master, b"jobs\n")
            expect(rb"Stopped\s+sleep 40")
            expect(rb"/ # ")
            os.write(master, b"fg\n")
            expect(rb"\nsleep 40\r+\n")
            os.write(master, b"\x03")
            expect(rb"/ # ")
            os.write(master, b'echo "status=$?"; exit 17\n')
            expect(rb"\nstatus=130\r+\n")
            assert proc.wait(timeout=10) == 17, transcript
        finally:
            if proc.poll() is None:
                with contextlib.suppress(OSError):
                    os.write(master, b"\x03\nexit\n")
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()


def permissions(container):
    # Access requires an actual supplementary group. The primary GID and
    # the dropped capabilities alone cannot read this file.
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        node = tarfile.TarInfo("wheel-only")
        node.uid, node.gid, node.mode, node.size = 123, 10, 0o040, 2
        tar.addfile(node, io.BytesIO(b"ok"))
    docker("cp", "-a", "-", f"{container}:/tmp/", data=buf.getvalue())
    assert output("exec", container, "cat", "/tmp/wheel-only") == "ok"
    assert output("exec", "--user", "0:0", container, "id", "-G") == "0"
    denied = docker("exec", "--user", "0:0", container, "cat", "/tmp/wheel-only", check=False)
    assert denied.returncode == 1 and b"Permission denied" in denied.stderr, denied
    assert "CapEff:\t0000000000000000" in output("exec", container, "cat", "/proc/self/status")
    denied = docker("exec", container, "chown", "42:65534", "/tmp/wheel-only", check=False)
    assert denied.returncode == 1 and b"Operation not permitted" in denied.stderr, denied


def limits():
    files = [f"/sys/fs/cgroup/{name}" for name in ("memory.max", "memory.swap.max", "pids.max")]
    args = ["--memory=128m", "--memory-swap=128m", "--pids-limit=40"]
    reference = output("run", "--rm", "--runtime=runc", *args, "alpine", "cat", *files)
    assert reference.splitlines() == [str(128 << 20), "0", "40"], reference
    assert output("run", "--rm", *args, "alpine", "cat", *files) == reference
    # The kernel must enforce the limit, including for a guest fork.
    denied = docker("run", "--rm", "--pids-limit=1", "alpine", "sh", "-c",
                    "sleep 0.01 & wait", check=False)
    assert denied.returncode == 2 and b"can't fork" in denied.stderr, denied
    # A task launched with no explicit limits must still support live updates.
    container = output("run", "--rm", "-d", "alpine", "sleep", "60")
    try:
        docker("update", "--memory=150m", "--memory-swap=150m", "--pids-limit=32", container)
        actual = output("exec", container, "cat", *files)
        assert actual.splitlines() == [str(150 << 20), "0", "32"], actual
    finally:
        docker("rm", "-f", container, check=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("engine", choices=["rootful", "rootless"])
    parser.add_argument("--debian", action="store_true", help="install curl from Debian's signed repositories")
    args = parser.parse_args()
    info = json.loads(output("info", "--format", "{{json .}}"))
    assert info["DefaultRuntime"] == "runb", "register runb as the default first"
    security = info["SecurityOptions"]
    assert ("name=rootless" in security) == (args.engine == "rootless"), security
    image = output("image", "inspect", "alpine", "--format", "{{.Id}}")
    groups = output("run", "--rm", "--runtime=runc", "alpine", "id", "-G")
    assert {"0", "10"} <= set(groups.split()), groups
    print(args.engine, image, "groups", groups, flush=True)
    interactive(["run", "--rm", "-it", "alpine", "/bin/sh"], groups)
    # /work does not exist in the image. Only the tmpfs should be writable.
    private = ["--read-only", "--tmpfs=/work:mode=1777"]
    as_user = [*private, "--user=nobody", "--group-add=33333", "alpine",
               "sh", "-ec", "id; touch /work/test; stat -c '%u:%g %a' /work/test"]
    assert output("run", "--rm", *as_user) == output("run", "--rm", "--runtime=runc", *as_user)
    denied = docker("run", "--rm", *private, "alpine", "touch", "/tmp/must-fail", check=False)
    assert denied.returncode == 1 and b"Read-only file system" in denied.stderr, denied
    container = output("run", "--rm", "-d", "alpine", "sleep", "120")
    try:
        assert output("inspect", "-f", "{{.HostConfig.Runtime}}", container) == "runb"
        assert output("exec", container, "id", "-G") == groups
        for pid in ["1", "self"]:
            status = output("exec", container, "cat", f"/proc/{pid}/status")
            assert "CapEff:\t00000000000004ef" in status, status
            assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status, status
            if "name=apparmor" in security:
                profile = output("exec", container, "cat", f"/proc/{pid}/attr/apparmor/current")
                assert profile == "docker-default (enforce)", profile
        # APT drops to a real low-privilege account with a private directory.
        docker("exec", container, "sh", "-ec",
               "mkdir -m700 /tmp/lists; echo ok >/tmp/lists/file; chown -R 42:65534 /tmp/lists")
        assert output("exec", "-u", "42:65534", container, "cat", "/tmp/lists/file") == "ok"
        denied = docker("exec", "-u", "1000:1000", container, "cat", "/tmp/lists/file", check=False)
        assert denied.returncode == 1 and b"Permission denied" in denied.stderr, denied
        assert output("exec", "-t", "-u", "42:65534", container, "stat", "-c", "%u:%g %a",
                      "/dev/pts/0") == "42:5 620"
        interactive(["exec", "-it", container, "/bin/sh"], groups)
    finally:
        docker("rm", "-f", container, check=False)
    container = output("run", "--rm", "-d", "--cap-drop=ALL", "alpine", "sleep", "60")
    try:
        permissions(container)
    finally:
        docker("rm", "-f", container, check=False)
    print(f"{args.engine} Alpine init, exec, permissions and job control passed")
    if info["CgroupDriver"] == "systemd" and info["CgroupVersion"] == "2":
        limits()
        print(f"{args.engine} memory, process limits and live updates passed")
    if args.debian:
        output("image", "inspect", "debian:trixie")
        interactive(["run", "--rm", "-it", "debian:trixie", "/bin/sh"], None, debian=True)
        print(f"{args.engine} Debian APT, curl and HTTPS passed")


if __name__ == "__main__":
    main()
