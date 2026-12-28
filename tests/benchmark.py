"""Compare installed runtimes on exactly the same OCI bundles, without a daemon."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import shutil
import statistics
import subprocess
import tempfile
import time


def filesystem_flags(mode):
    """Supply both CLIs with identical access and cache choices."""
    if mode == "default":
        return []
    if mode not in ("exclusive", "shared"):
        raise ValueError(mode)
    return ["--overlay2=none", "--directfs=false", f"--file-access={mode}", f"--file-access-mounts={mode}"]


def add_filesystem_option(parser):
    parser.add_argument("--proxy", choices=["shared", "exclusive"], default="default",
                        help="pass --directfs=false and this cache policy to both runtimes")


def erofs_root(bundle, config):
    """Prepare one immutable image before any timed launches."""
    path = bundle / "root.erofs"
    subprocess.run(["mkfs.erofs", "--quiet", "--all-root", path, bundle / "rootfs"], check=True, timeout=60)
    config["annotations"] = {"dev.gvisor.spec.rootfs.type": "erofs",
                             "dev.gvisor.spec.rootfs.source": str(path)}


def install_binary(root, path, destination=None, *, library_dir=None):
    """Copy a trusted system binary and its local ELF dependencies into rootfs."""
    def install(src, target=None):
        dest = root / (target or src).lstrip("/")
        dest.parent.mkdir(exist_ok=True, parents=True)
        shutil.copyfile(src, dest)
        shutil.copymode(src, dest)

    install(path, destination)
    env = dict(os.environ, LD_LIBRARY_PATH=str(library_dir)) if library_dir else None
    libs = subprocess.run(["ldd", path], capture_output=True, text=True, env=env)
    for line in libs.stdout.splitlines():
        value = line.split("=>")[-1].strip().split(" ")[0]
        if value.startswith("/"):
            # A non-system LLVM installation has no host search path in the guest.
            target = None
            if Path(value).parent == library_dir:
                target = "/lib/x86_64-linux-gnu/" + Path(value).name
            install(value, target)
        elif "=> not found" in line:
            raise RuntimeError(f"{path}: missing shared library {line.strip()}")


def bundle_at(bundle, argv):
    root = bundle / "rootfs"
    for name in ("dev", "proc", "sys", "tmp"):
        (root / name).mkdir(exist_ok=True, parents=True)
    for binary in ("/bin/sh", "/bin/true", "/bin/cat", "/bin/sleep", "/bin/uname"):
        install_binary(root, binary)
    config = {
        "ociVersion": "1.1.0",
        "root": {"path": "rootfs", "readonly": True},
        "process": {
            "args": argv, "cwd": "/", "user": {"uid": 0, "gid": 0},
            "env": ["PATH=/bin"], "noNewPrivileges": True,
        },
        "hostname": "bench",
        "mounts": [{"type": kind, "source": kind, "destination": dst}
                   for kind, dst in [("proc", "/proc"), ("tmpfs", "/dev"), ("sysfs", "/sys")]],
        "linux": {"namespaces": [{"type": ns} for ns in ["mount", "pid", "network", "uts", "ipc"]]},
    }
    (bundle / "config.json").write_text(json.dumps(config))
    return config


def git_clone_case(root):
    """Prepare a packed, deterministic 128 MiB repository outside the timer."""
    git = Path(subprocess.check_output(["git", "--exec-path"], text=True).strip()) / "git"
    install_binary(root, str(git) if git.is_file() else shutil.which("git"), "/bin/git")
    (root / "bin/git-upload-pack").symlink_to("git")
    (root / "templates").mkdir()
    repo = root / "source.git"
    env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "init", "-q", "--bare", "--template=", "-b", "main", repo],
                   check=True, env=env)
    random_bytes = random.Random(0)
    with subprocess.Popen(["git", "fast-import", "--quiet"], cwd=repo, env=env,
                          stdin=subprocess.PIPE) as importer:
        importer.stdin.write(b"commit refs/heads/main\ncommitter Bench <bench@example.org> 1700000000 +0000\n"
                             b"data 7\nfixture\n")
        for i in range(2048):
            importer.stdin.write(f"M 100644 inline files/{i:04d}\ndata 65536\n".encode())
            importer.stdin.write(random_bytes.randbytes(65536))
            importer.stdin.write(b"\n")
        importer.stdin.write(b"\ndone\n")
        importer.stdin.close()
        if importer.wait(timeout=60):
            raise RuntimeError("git fast-import failed")
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=repo, env=env)
    packed = sum(path.stat().st_size for path in (repo / "objects/pack").glob("*.pack"))
    print(f"{subprocess.check_output(['git', '--version'], text=True).strip()}, "
          f"128 MiB checkout, {packed / 2**20:.2f} MiB packed, {head.decode().strip()}")
    script = (
        "export HOME=/tmp GIT_CONFIG_NOSYSTEM=1 GIT_EXEC_PATH=/bin GIT_TEMPLATE_DIR=/templates; "
        "git clone --quiet --no-local /source.git /tmp/checkout; "
        "cd /tmp/checkout; set -- files/*; test $# -eq 2048; "
        "test -s files/0000; test -s files/2047; git rev-parse HEAD"
    )
    return "git clone (128 MiB)", ["/bin/sh", "-ec", script], head


def juicefs_case(root, path):
    """Check the mount and compute the reference digest before timing."""
    fs = subprocess.check_output(["findmnt", "-n", "-o", "FSTYPE", "-T", path], text=True).strip()
    if fs != "fuse.juicefs" or not path.is_file() or path.stat().st_size != 128 * 2**20:
        raise ValueError("--juicefs-file requires a 128 MiB regular file on a JuiceFS FUSE mount")
    install_binary(root, "/usr/bin/sha256sum")
    (root / "sample").touch()
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(2**20), b""):
            digest.update(block)
    return ("JuiceFS read + SHA-256 (128 MiB)", ["/usr/bin/sha256sum", "/sample"],
            f"{digest.hexdigest()}  /sample\n".encode())


def node_cases(root, http, typescript):
    """Resolve version-manager shims before copying the standalone Node executable."""
    node = subprocess.check_output(["node", "-p", "process.execPath"], text=True).strip()
    install_binary(root, node, "/bin/node")
    print("Node.js", subprocess.check_output([node, "--version"], text=True).strip())
    if http:
        shutil.copyfile(Path(__file__).with_name("benchmark_http.cjs"), root / "http.cjs")
        for count, label in [(1, "1 request"), (1024, "1,024 requests")]:
            yield f"Node.js HTTP JSON ({label})", ["/bin/node", "/http.cjs", str(count)], f"{count}\n".encode()
    if typescript:
        version = json.loads((typescript / "package.json").read_text())["version"]
        print("TypeScript", version)
        lib = typescript / "lib"
        (root / "typescript").mkdir()
        for file in [lib / "typescript.js", *lib.glob("lib*.d.ts")]:
            shutil.copyfile(file, root / "typescript" / file.name)
        shutil.copyfile(Path(__file__).with_name("benchmark_completion.cjs"), root / "completion.cjs")
        project = root / "project"
        project.mkdir()
        for i in range(64):
            (project / f"model{i}.ts").write_text(
                f"export declare const model{i}: {{ id: number; name: string; value_model{i}: boolean }};\n")
        yield "TypeScript (64 edits + completions)", ["/bin/node", "/completion.cjs"], b"64 completions\n"


def blood_build_case(root, workspace, llvm_bin):
    """Stage the compiler bootstrap workspace and the Debian amd64 linker inputs."""
    seed = shutil.which("blood")
    if not seed:
        raise ValueError("--blood-build requires blood on PATH")
    blood = Path(seed).resolve(strict=True)
    print(subprocess.check_output([blood, "--version"], text=True).strip())
    install_binary(root, str(blood), "/bin/blood")
    shutil.copytree(blood.parent / "std-store", root / "bin/std-store")
    shutil.copytree(workspace, root / "source", symlinks=True)
    arch = "x86_64-linux-gnu"
    for tool in ("clang-19", "ld.lld-19"):
        install_binary(root, str(llvm_bin / tool), "/bin/" + tool, library_dir=llvm_bin.parent / "lib" / arch)
    # The dynamic loader dependencies alone don't include startup objects,
    # linker scripts or the non-shared parts of glibc and libgcc.
    lib = Path("/lib") / arch
    for name in ("Scrt1.o", "crti.o", "crtn.o", "crt1.o", "libdl.a", "libc.so", "libm.so",
                 "libpthread.a", "libmvec.so.1", "librt.a"):
        shutil.copy2(lib / name, root / "lib" / arch / name)
    (root / "usr/lib" / arch).mkdir(parents=True, exist_ok=True)
    shutil.copy2(lib / "libc_nonshared.a", root / "usr/lib" / arch / "libc_nonshared.a")
    gcc = Path(subprocess.check_output(["gcc", "-print-libgcc-file-name"], text=True).strip()).parent
    dest = root / gcc.relative_to("/")
    dest.mkdir(parents=True)
    for name in ("crtbeginS.o", "crtendS.o", "crtbegin.o", "crtend.o", "libgcc.a", "libgcc_s.so"):
        shutil.copy2(gcc / name, dest / name)
    script = ("export HOME=/tmp BLOOD_JOBS=4; cd /source; "
              "blood --db /tmp/db build --dev blood.drive.main -o /tmp/compiler >&2; "
              "version=$(/tmp/compiler --version); case \"$version\" in 'blood '*) echo built;; *) exit 1;; esac")
    return "Blood compiler (cold dev build)", ["/bin/sh", "-ec", script], b"built\n"


def sample(cmd, expected, timeout=30):
    start = time.perf_counter_ns()
    result = subprocess.run(cmd, capture_output=True, timeout=timeout)
    elapsed = (time.perf_counter_ns() - start) / 1e6
    if result.returncode or result.stdout != expected:
        raise RuntimeError((cmd, result.returncode, result.stderr, result.stdout))
    return elapsed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runtime", default="./runb")
    p.add_argument("--runsc", default="runsc")
    p.add_argument("--runc", help="include vanilla runc with a common OCI user namespace")
    p.add_argument("--git-clone", action="store_true", help="also clone a local 128 MiB Git repository")
    p.add_argument("--juicefs-file", type=Path, help="also read and hash a 128 MiB JuiceFS file")
    p.add_argument("--node", action="store_true", help="serve 1 and 1,024 loopback HTTP requests using Node.js")
    p.add_argument("--typescript", type=Path, metavar="DIR", help="run editor completions with a TypeScript package")
    p.add_argument("--blood-build", type=Path, metavar="DIR", help="build a staged Blood compiler workspace")
    p.add_argument("--llvm-bin", type=Path, default=Path("/usr/bin"), help="directory with clang-19 and ld.lld-19")
    p.add_argument("--skip-basic", action="store_true", help="run only explicitly selected workloads")
    p.add_argument("--iterations", type=int, help="measured runs (30, or 1 with --blood-build)")
    p.add_argument("--warmup", type=int, help="warmup runs (3, or 0 with --blood-build)")
    p.add_argument("--erofs", action="store_true", help="prepare a shared read-only EROFS root image")
    add_filesystem_option(p)
    args = p.parse_args()
    if args.iterations is None:
        args.iterations = 1 if args.blood_build else 30
    if args.warmup is None:
        args.warmup = 0 if args.blood_build else 3
    if args.iterations <= 0 or args.warmup < 0:
        p.error("invalid iteration count")
    if args.skip_basic and not any([args.node, args.typescript, args.blood_build, args.juicefs_file, args.git_clone]):
        p.error("--skip-basic needs at least one selected workload")
    programs = [args.runtime, args.runsc]
    if args.runc:
        if args.erofs or args.proxy != "default":
            p.error("runc comparison requires the ordinary rootfs and default filesystem settings")
        programs.append(args.runc)
    print(platform.platform(), platform.machine())
    for program in programs:
        print(subprocess.check_output([program, "--version"], text=True).strip())
    with tempfile.TemporaryDirectory(prefix="rb-bench-") as tmp:
        base = Path(tmp)
        commands = []
        for i, binary in enumerate(programs):
            state = base / f"state-{i}"
            state.mkdir(mode=0o700)
            flags = []
            if i < 2:
                # With runc, put the same ID maps in the shared OCI spec.
                # runsc --rootless would try to set up a second mapping.
                flags = filesystem_flags(args.proxy)
                if not args.runc:
                    flags.append("--rootless")
                flags.extend(["--network=none", "--ignore-cgroups"])
            commands.append([binary, *flags, f"--root={state}", "run", "--bundle", tmp, "bench"])
        cases = [
            ("true", ["/bin/true"], b""),
            ("shell + pipe", ["/bin/sh", "-c", "echo ready | /bin/cat"], b"ready\n"),
            ("16 fork + exec", ["/bin/sh", "-ec",
                "i=0; while [ $i -lt 16 ]; do /bin/true; i=$((i+1)); done; echo $i"], b"16\n"),
        ]
        for count in (64, 1024, 4096):
            script = (f"i=0; while [ $i -lt {count} ]; do read v </marker; "
                      'test "$v" = ready; i=$((i+1)); done; echo $i')
            cases.append((f"{count} file reads", ["/bin/sh", "-ec", script], f"{count}\n".encode()))
        bundle = bundle_at(base, cases[0][1])
        if args.skip_basic:
            cases.clear()
        if args.runc:
            linux = bundle["linux"]
            linux["namespaces"].append({"type": "user"})
            linux["uidMappings"] = [dict(containerID=0, hostID=os.getuid(), size=1)]
            linux["gidMappings"] = [dict(containerID=0, hostID=os.getgid(), size=1)]
        (base / "rootfs" / "marker").write_bytes(b"ready\n")
        juicefs = None
        if args.juicefs_file:
            source = args.juicefs_file.resolve(strict=True)
            juicefs = juicefs_case(base / "rootfs", source)
            cases.append(juicefs)
        clone = git_clone_case(base / "rootfs") if args.git_clone else None
        if clone:
            cases.append(clone)
        if args.node or args.typescript:
            cases.extend(node_cases(base / "rootfs", args.node, args.typescript))
        build = None
        if args.blood_build:
            build = blood_build_case(base / "rootfs", args.blood_build, args.llvm_bin.resolve())
            cases.append(build)
        if args.erofs:
            erofs_root(base, bundle)
        mounts = bundle["mounts"]
        for case in cases:
            label, cmd, output = case
            bundle["mounts"] = mounts.copy()
            if case is juicefs:
                bundle["mounts"].append(dict(type="bind", source=str(source), destination="/sample",
                                             options=["bind", "ro", "nodev", "nosuid"]))
            elif case is clone or case is build:
                size = "3072m" if case is build else "512m"
                bundle["mounts"].append(dict(type="tmpfs", source="tmpfs", destination="/tmp",
                                             options=["mode=1777", f"size={size}"]))
            bundle["process"]["args"] = cmd
            (base / "config.json").write_text(json.dumps(bundle))
            results = [[] for _ in programs]
            for n in range(-args.warmup, args.iterations):
                for offset in range(len(programs)):
                    pos = (n + offset) % len(programs)
                    if case is juicefs:
                        # Best effort for the Linux page cache. Configure JuiceFS caching separately.
                        with source.open("rb") as f:
                            os.posix_fadvise(f.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
                    if case is build:
                        print(f"  {label} starting {programs[pos]}", flush=True)
                    value = sample(commands[pos], output, timeout=1200 if case is build else 30)
                    if case is build:
                        print(f"  {programs[pos]} verified in {value:.3f} ms", flush=True)
                    if n >= 0:
                        results[pos].append(value)
                if (case is clone or case is juicefs or cmd[0] == "/bin/node") and n >= 0 and (n + 1) % 5 == 0:
                    print(f"  {label} verified {n + 1}/{args.iterations} runs per runtime", flush=True)
            print(f"{label} (n={args.iterations}, ms, including create and teardown)")
            if args.iterations == 1:
                for program, data in zip(programs, results):
                    print(f"  {program} elapsed={data[0]:.3f}")
                continue
            medians = list(map(statistics.median, results))
            for program, data, median in zip(programs, results, medians):
                p95 = sorted(data)[(len(data) * 95 - 1) // 100]
                print(f"  {program} median={median:.3f} p95={p95:.3f}")
            print(f"  runsc / bvisor median = {medians[1]/medians[0]:.2f}x")
            if args.runc:
                print(f"  runc / bvisor median = {medians[2]/medians[0]:.2f}x")


if __name__ == "__main__":
    main()
