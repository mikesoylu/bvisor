"""Boot a disposable x86-64 VM to test cgroup v2 device enforcement as root.

Requires a Linux kernel with cgroup BPF, user namespaces and Landlock, static
BusyBox, cpio, and QEMU. No network device, host mount or disk is attached.
"""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile

import linux_vm


INIT = linux_vm.INIT + r"""# The VM serial console is outside the runtime's stream allowlist.
runtime() {
    if /bin/rb --root /state "$@" </dev/null >/tmp/out 2>&1; then
        return 0
    fi
    cat /tmp/out
    return 1
}

(
    set -e
    parent=/sys/fs/cgroup/runtime
    mkdir -m 700 "$parent"
    if runtime --device-cgroup=enforce --cgroup-root /sys/fs/cgroup do true; then exit 1; fi
    grep -q 'writable delegated' /tmp/out
    runtime --device-cgroup=enforce --cgroup-root "$parent" do /bin/busybox echo filtered
    grep -qx filtered /tmp/out

    cp /etc/config.json /work/
    runtime --device-cgroup=enforce --cgroup-root "$parent" run -d -b /work unit
    runtime debug unit
    grep -q '"deviceCgroup":true' /tmp/out
    runtime exec unit /bin/sh -ec ': </dev/zero; ! (: </dev/null)'

    # Independently check the cgroup, without the guest's nodev mounts.
    # The VM's ordinary /dev/null and /dev/full work before joining it.
    /bin/sh -ec '
        : </dev/null
        : >/dev/full
        echo $$ >"$1/cgroup.procs"
        : </dev/zero
        if (: </dev/null); then exit 11; fi
        if (: >/dev/full); then exit 12; fi
    ' probe "$parent/unit"

    # A second leaf with the ordinary allowlist must still obey the
    # ancestor that denied /dev/null.
    runtime --device-cgroup=enforce --cgroup-root "$parent/unit" do \
        /bin/sh -ec ': </dev/zero; ! (: </dev/null)'
    grep -q 'Operation not permitted' /tmp/out
    runtime delete -f unit

    cp /etc/split.json /work/config.json
    runtime --device-cgroup=enforce --cgroup-root "$parent" run -d -b /work split
    directions='
        : </dev/zero
        : >/dev/null
        : <>/dev/urandom
        if (: >/dev/zero); then exit 13; fi
        if (: </dev/null); then exit 14; fi
        if (: <>/dev/zero); then exit 15; fi
        if (: <>/dev/null); then exit 16; fi
        if (: >/dev/full); then exit 17; fi
    '
    runtime exec split /bin/sh -ec "$directions
        : </dev/alias
        if (: >/dev/alias); then exit 18; fi
    "
    grep -q 'Operation not permitted' /tmp/out

    # Even if the supervisor dies, membership in the VM leaf still
    # restricts device access. No runtime mount policy applies here.
    manager=$(sed -n 's/.*"supervisor":\([0-9]*\).*/\1/p' /state/split/state.json)
    [ "$manager" -gt 1 ]
    [ "$(readlink "/proc/$manager/exe")" = /bin/rb ]
    kill -KILL "$manager"
    for i in $(seq 100); do
        [ ! -e "/proc/$manager/exe" ] && grep -q '^populated 0$' "$parent/split/cgroup.events" && break
        sleep 0.05
    done
    [ ! -e "/proc/$manager/exe" ]
    grep -q '^populated 0$' "$parent/split/cgroup.events"
    /bin/sh -ec 'echo $$ >"$1/cgroup.procs"; exec /bin/sh -ec "$2"' probe "$parent/split" "$directions"
    runtime delete -f split
    [ ! -d "$parent/split" ]
    rmdir "$parent"
    echo "device cgroup checks passed"
)
poweroff -f
"""


def build_image(args, tmp):
    root = linux_vm.root_tree(args, tmp)
    shutil.copy(args.runtime, root / "bin/rb")
    subprocess.run([args.runtime, "--root", tmp / "state", "spec", "-b", root / "etc",
                    "--", "/bin/sleep", "300"], check=True, timeout=10)
    path = root / "etc/config.json"
    config = json.loads(path.read_text())
    config["root"]["path"] = "/"
    config["linux"].update(cgroupsPath="unit", resources=dict(devices=[
        dict(allow=False), dict(allow=True, type="c", major=1, minor=5, access="rw")]))
    path.write_text(json.dumps(config))
    config["linux"].update(cgroupsPath="split", resources=dict(devices=[
        dict(allow=False), dict(allow=True, type="c", major=1, minor=5, access="r"),
        dict(allow=True, type="c", major=1, minor=3, access="w"),
        dict(allow=True, type="c", major=1, minor=9, access="rw")]),
        devices=[dict(path="/dev/alias", type="c", major=1, minor=5)])
    (root / "etc/split.json").write_text(json.dumps(config))
    return linux_vm.pack_image(root, tmp, INIT)


def main():
    args = linux_vm.parser_for(__doc__).parse_args()
    args.runtime = args.runtime.resolve()
    with tempfile.TemporaryDirectory() as directory:
        image = build_image(args, Path(directory))
        if "device cgroup checks passed" not in linux_vm.boot(args, image):
            raise RuntimeError("VM did not confirm device policy and cleanup")


if __name__ == "__main__":
    main()
