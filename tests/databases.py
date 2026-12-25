"""Exercise temporary database servers in a separate OCI bundle with a private tmpfs."""
import argparse
import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time

from benchmark import add_filesystem_option, filesystem_flags
from compare import fixture


GUEST = r'''
import contextlib, os, signal, subprocess, sys, time

name, version = sys.argv[1:]
assert os.getpid() == 1 and os.getuid() == 1001
assert os.getcwd() == '/tmp'
os.umask(0o077)
pg = f'/usr/lib/postgresql/{version}/bin/'
cli = ['/usr/bin/redis-cli', '--raw', '-s', '/tmp/cache.sock']

def run(*command, **kwargs):
    return subprocess.check_output(command, timeout=15, text=True, **kwargs).strip()

@contextlib.contextmanager
def server(command, ready):
    with subprocess.Popen(command, stdout=sys.stderr) as task:
        try:
            for _ in range(500):
                if task.poll() is not None:
                    raise RuntimeError((command[0], task.returncode))
                if os.path.exists(ready):
                    yield task
                    if task.wait(15) != 0:
                        raise RuntimeError(("shutdown", task.returncode))
                    return
                time.sleep(.02)
            raise TimeoutError(command[0])
        finally:
            if task.poll() is None:
                task.kill()
                task.wait(5)

def redis():
    exe = '/usr/bin/redis-server'
    command = [exe, '--port', '0', '--unixsocket', '/tmp/cache.sock',
               '--unixsocketperm', '700', '--save', '', '--dir', '/tmp',
               '--daemonize', 'no', '--dbfilename', 'cache.rdb']
    for first in (True, False):
        with server(command, '/tmp/cache.sock'):
            assert run(*cli, 'ping') == 'PONG'
            if first:
                assert run(*cli, 'set', 'visits', '123') == 'OK'
                assert run(*cli, 'incrby', 'visits', '9') == '132'
                assert run(*cli, 'rpush', 'series', 'one', 'two') == '2'
            assert run(*cli, 'get', 'visits') == '132'
            assert run(*cli, 'lrange', 'series', '0', '-1') == 'one\ntwo'
            run(*cli, 'shutdown', 'save')
    print(run(exe, '--version').split()[2], 'redis snapshot restart passed')

def postgres():
    path = '/tmp/cluster'
    # Local authentication is confined to the private guest socket.
    run(pg+'initdb', '-D', path, '-L', '/usr/share/postgresql/'+version,
        '--no-locale', '-E', 'UTF8', '-U', 'guest', '-A', 'trust')
    command = [pg+'postgres', '-D', path, '-k', '/tmp', '-p', '55432', '-h', '',
               '-c', 'unix_socket_permissions=0700', '-c', 'shared_buffers=8MB']
    client = [pg+'psql', '-XqAt', '-v', 'ON_ERROR_STOP=1', '-h', '/tmp', '-p', '55432',
              '-U', 'guest', '-d', 'postgres', '-c']
    for first in (True, False):
        with server(command, '/tmp/.s.PGSQL.55432') as task:
            for _ in range(100):
                try:
                    if run(*client,'select 1', stderr=subprocess.DEVNULL) == '1':
                        break
                except subprocess.CalledProcessError:
                    time.sleep(.02)
            else:
                raise TimeoutError("postgres not ready")
            if first:
                run(*client, 'create table t (k integer primary key, v text); '
                    'insert into t select n, n::text from generate_series(1, 5000) n;')
                run(*client, 'begin; delete from t; rollback;')
                run(*client, 'checkpoint;')
            assert run(*client, 'select count(*), sum(k) from t') == '5000|12502500'
            assert run(*client, 'select v from t where k=421') == '421'
            task.send_signal(signal.SIGINT)
    print(run(pg+'postgres', '--version'), 'transaction and restart passed')

if name == 'redis':
    redis()
else:
    postgres()
'''


def package_files(bundle, spec, prefix, redis, postgres):
    """Copy trusted Debian binaries and their ELF dependencies into the fixture."""
    root = bundle / "rootfs"
    lib = prefix / "lib/x86_64-linux-gnu"
    copied = set()

    def install(src, dst):
        dest = root / dst.lstrip("/")
        if dest in copied:
            return
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copy(src, dest)
        copied.add(dest)

    def binary(name):
        exe = prefix / name
        install(exe, "/usr/" + name)
        # The selected package tree can supply libraries absent on the host.
        output = subprocess.check_output(["ldd", exe], text=True, timeout=10,
                                         env=dict(os.environ, LD_LIBRARY_PATH=str(lib), LC_ALL="C"))
        for line in output.splitlines():
            path = line.split("=>", 1)[-1].strip().rsplit(" (0x", 1)[0]
            if path == "not found":
                raise RuntimeError(f"{exe} needs {line.strip()}")
            if path.startswith("/"):
                dst = "/usr/lib/x86_64-linux-gnu/" + Path(path).name if Path(path).parent == lib else path
                install(path, dst)

    (root / "etc").mkdir()
    (root / "etc/passwd").write_text("guest:x:1001:1001:guest:/tmp:/bin/sh\n")
    (root / "etc/group").write_text("guest:x:1001:\n")
    if redis:
        for name in ("redis-server", "redis-cli"):
            binary("bin/" + name)
    if postgres:
        for name in ("initdb", "postgres", "psql"):
            binary(f"lib/postgresql/{postgres}/bin/{name}")
        for name in (f"lib/postgresql/{postgres}/lib", f"share/postgresql/{postgres}"):
            dst = "/usr/" + name
            (root / dst.lstrip("/")).mkdir(parents=True)
            spec["mounts"].append(dict(type="bind", source=str(prefix / name),
                                       destination=dst, options=["bind", "ro"]))
        spec["mounts"].append(dict(type="tmpfs", destination="/dev/shm", options=["mode=1777"]))
    for mount in spec["mounts"]:
        if mount["destination"] == "/tmp":
            mount["options"] = ["mode=1777", "size=256m"]
        elif mount["destination"] == "/dev":
            mount["options"] = ["nosuid", "mode=755"]
    spec["process"].update(user={"uid": 1001, "gid": 1001}, cwd="/tmp",
                           env=["PATH=/usr/bin:/bin", "HOME=/tmp", "LC_ALL=C",
                                "LD_LIBRARY_PATH=/usr/lib/x86_64-linux-gnu"])


def run_server(base, bundle, name):
    try:
        start = time.monotonic_ns()
        result = subprocess.run(base + ["run", "--bundle", str(bundle), name], timeout=75,
                                text=True, capture_output=True, stdin=subprocess.DEVNULL)
        elapsed = (time.monotonic_ns() - start) / 1e6
        if result.returncode or not result.stdout.strip().endswith("restart passed"):
            raise RuntimeError((base[0], name, result.returncode, result.stdout, result.stderr[-3200:]))
        return elapsed, result.stdout.strip()
    finally:
        subprocess.run(base + ["delete", "--force", name], timeout=10, check=True)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", default="./runb")
    p.add_argument("--runsc", help="also run the same bundle with the reference runtime")
    p.add_argument("--runs", type=int, default=1,
                   help="measured runs per application and runtime, with one warmup if greater than one")
    p.add_argument("--prefix", type=Path, default=Path("/usr"),
                   help="trusted Debian /usr tree, optionally unpacked in a temporary directory")
    p.add_argument("--redis", action="store_true")
    p.add_argument("--postgres", type=int, help="PostgreSQL major version")
    add_filesystem_option(p)
    args = p.parse_args()
    if not args.redis and not args.postgres:
        p.error("specify --redis or --postgres MAJOR")
    if args.runs < 1 or (args.postgres is not None and args.postgres <= 0):
        p.error("expected a positive run count and PostgreSQL version")
    prefix = args.prefix.resolve(strict=True)
    if prefix == Path("/"):
        p.error("select a package prefix")
    with tempfile.TemporaryDirectory(prefix="bvisor-databases-") as tmp:
        work = Path(tmp)
        bundle, spec = fixture(work)
        package_files(bundle, spec, prefix, args.redis, args.postgres)
        commands = []
        for index, runtime in enumerate((args.runtime, args.runsc)):
            if not runtime:
                continue
            state = work / f"state-{index}"
            state.mkdir(mode=0o700)
            commands.append([runtime, "--root", str(state), "--network=none", "--rootless",
                             "--ignore-cgroups", *filesystem_flags(args.proxy)])
        for name, enabled in (("redis", args.redis), ("postgres", args.postgres)):
            if not enabled:
                continue
            spec["process"]["args"] = ["/usr/bin/python3", "-ISB", "-c", GUEST,
                                       name, str(args.postgres or 0)]
            (bundle / "config.json").write_text(json.dumps(spec))
            samples = [[] for _ in commands]
            expected = None
            for n in range(-1 if args.runs > 1 else 0, args.runs):
                for i in range(len(commands))[::(-1 if n % 2 else 1)]:
                    elapsed, output = run_server(commands[i], bundle, name)
                    if expected is not None and output != expected:
                        raise RuntimeError(("database output differs", expected, output))
                    expected = output
                    if n >= 0:
                        samples[i].append(elapsed)
            for cmd, values in zip(commands, samples):
                print(cmd[0], args.proxy, expected, f"n={len(values)} median={statistics.median(values):.2f} ms",
                      flush=True)


if __name__ == "__main__":
    main()
