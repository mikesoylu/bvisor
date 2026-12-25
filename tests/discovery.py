"""Validate help, filter reports and host inspection without changing settings."""
import csv
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile


BIN = str(Path(os.environ.get("RUNB", "./runb")).resolve())


def invoke(*args, success=True):
    result = subprocess.run([BIN, *args], timeout=10, text=True, capture_output=True)
    assert (result.returncode == 0) == success, (args, result)
    return result.stdout if success else result.stderr


def reports():
    assert invoke("--help").startswith("Usage: runb ")
    assert invoke("bwrap", "--help").startswith("runb bwrap ")
    version = invoke("--version")
    assert version.startswith("runb version ") and "(bvisor)\nbuild: " in version
    assert invoke("shim", "-v").startswith("io.containerd.bvisor.v1 ")
    assert invoke("help", "platforms").splitlines() == ["notify", "ptrace", "systrap"]
    for flags in ([], ["--platform=auto"], ["--platform=notify"],
                  ["--iouring", "--landlock=enabled"], ["--platform=ptrace"],
                  ["--platform=systrap"], ["--platform=systrap", "--systrap-disable-fast-path"]):
        args = [*flags, "help", "syscalls"]
        table = invoke(*args).splitlines()
        entries = dict((nr, (name, action)) for nr, name, action in
                       (line.split("\t") for line in table[2:]))
        text = invoke(*args, "--os=linux", "--arch", "amd64", "--format=json")
        rows = json.loads(text)["linux"]["amd64"]["syscalls"]
        assert len(entries) == len(rows) == 375
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "reported.csv"
            command = [*args, "--filename", path, "--format", "csv"]
            assert invoke(*command) == ""
            data = path.read_text()
            assert path.stat().st_mode & 0o777 == 0o600
            invoke(*command, success=False)
            assert path.read_text() == data
        parsed = list(csv.DictReader(io.StringIO(data)))
        assert len(parsed) == len(entries)
        for row in parsed:
            nr = row["Num"]
            name, action = entries[nr]
            assert row["OS"] == "linux" and row["Arch"] == "amd64"
            assert row["Name"] == rows[nr]["name"] == name
            refused = nr == "431"
            if refused:
                assert (name, action) == ("fsconfig", "supervisor")
            note = f"Base policy: {action}" + (" (refused)" if refused else "")
            assert row["Note"] == rows[nr]["note"] == note
            level = "Unimplemented" if refused or action in ("EPERM", "ENOSYS") else "Partial Support"
            assert row["Support"] == rows[nr]["support"] == level
        assert entries["427"][1] == ("supervisor" if "--iouring" in flags else "ENOSYS")
        assert entries["89"] == ("readlink", "supervisor")
        assert entries["267"] == ("readlinkat", "supervisor")
        platform = next((f.split("=")[1] for f in flags if f.startswith("--platform=")), "auto")
        if platform == "auto":
            platform = "systrap"
        assert entries["435"][1] == ("ENOSYS" if platform == "notify" else "ptrace")
        expected = "conditional" if platform == "systrap" else "supervisor"
        assert entries["105"][1] == ("systrap" if "--systrap-disable-fast-path" in flags else expected)
        assert entries["102"][1] == ("systrap" if "--systrap-disable-fast-path" in flags else "Linux")
        info = json.loads(invoke(*flags, "features"))
        assert info["annotations"]["bvisor.platform"] == platform
    for invalid in ("--os=bsd", "--arch=arm64", "--format=text", "bad-argument"):
        invoke("help", "syscalls", invalid, success=False)


def inspect_host():
    root = Path("/sys/devices/system/cpu")
    control = root / "smt/control"
    status = root / "vulnerabilities/mds"
    if status.is_file() and control.is_file():
        before = control.read_text().strip()
        if before in ("on", "off"):
            for flag in ("--reverse=false", "--reverse"):
                fields = dict(line.split("=", 1) for line in
                              invoke("mitigate", "--dryrun", flag).splitlines())
                assert fields["dryrun"] == "true" and fields["SMT"] == before
                assert fields["MDS"] == status.read_text().strip()
                assert control.read_text().strip() == before
    invoke("mitigate", "--dryrun", "bad-argument", success=False)
    assert "unavailable" in invoke("nvproxy", "help")
    assert "not linked" in invoke("nvproxy", "list-supported-drivers", success=False)
    invoke("nvproxy", "invalid", success=False)


if __name__ == "__main__":
    reports()
    inspect_host()
    print("Syscall reports and administrative dry runs passed")
