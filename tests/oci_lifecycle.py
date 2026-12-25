"""Run unmodified runtime-tools host validators in private state and bundle directories."""
import argparse
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import tarfile
import tempfile

from benchmark import add_filesystem_option
from oci import check_tap


SUITES = ("create", "state", "delete", "kill", "kill_no_effect", "misc_props",
          "config_updates_without_affect")
EXTRA = ("start", "pidfile", "killsig", "default")


def fixture(folder, busybox, runtimetest):
    root = folder / "rootfs"
    for name in ("proc", "sys", "dev", "bin", "etc", "tmp"):
        (root / name).mkdir(parents=True)
    shutil.copy2(busybox, root / "bin/busybox")
    for name in ("sh", "sleep", "ls", "true", "touch"):
        (root / "bin" / name).symlink_to("busybox")
    (root / "etc/passwd").write_text("root:x:0:0:root:/:/bin/sh\n")
    (root / "etc/group").write_text("root:x:0:\n")
    shutil.copy2(runtimetest, folder / "runtimetest")
    # The misc_props validator starts the generator's default command
    # directly. Other tests copy runtimetest into the unpacked bundle.
    shutil.copy2(runtimetest, root / "runtimetest")
    with tarfile.open(folder / "rootfs-amd64.tar.gz", "w:gz", compresslevel=1) as archive:
        archive.add(root, arcname=".")


def validate(args, folder):
    fixture(folder, args.busybox, args.runtimetest)
    state = folder / "state"
    command = [str(args.runtime.resolve()), "--root", str(state)]
    if args.proxy != "default":
        command.extend(["--directfs=false", "--overlay2=root:memory",
                        f"--file-access={args.proxy}", f"--file-access-mounts={args.proxy}"])
    wrapper = folder / "runtime"
    wrapper.write_text("#!/bin/sh\nexec " + shlex.join(command) + ' "$@"\n')
    wrapper.chmod(0o700)
    env = dict(PATH=os.environ["PATH"], RUNTIME=str(wrapper), TMPDIR=str(folder), HOME=str(folder))
    failed = []
    for suite in args.suite or SUITES:
        try:
            result = subprocess.run([args.validators.resolve() / suite], cwd=folder, env=env,
                                    stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=60)
            if result.returncode:
                raise RuntimeError(result.stdout + result.stderr)
            passed, skipped = check_tap(result.stdout)
            print(args.proxy, suite, f"{passed} passed, {skipped} skipped", flush=True)
        except (RuntimeError, subprocess.TimeoutExpired) as error:
            print(args.proxy, suite, "failed", error, flush=True)
            failed.append(suite)
        finally:
            for path in state.glob("*/state.json"):
                subprocess.run([*command, "delete", "-f", path.parent.name], check=True, timeout=10)
    if failed:
        raise SystemExit("Failed validators " + ", ".join(failed))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default=Path("./runb"), type=Path)
    parser.add_argument("--validators", type=Path, required=True, help="directory of compiled validation programs")
    parser.add_argument("--busybox", type=Path, required=True, help="static BusyBox for x86-64")
    parser.add_argument("--runtimetest", type=Path, required=True)
    parser.add_argument("--suite", action="append", choices=SUITES + EXTRA)
    add_filesystem_option(parser)
    with tempfile.TemporaryDirectory(prefix="rb-oci-") as tmp:
        validate(parser.parse_args(), Path(tmp))
