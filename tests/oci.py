"""Run a supplied static opencontainers/runtime-tools runtimetest inside temporary bundles."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from benchmark import add_filesystem_option, filesystem_flags


def check_tap(output):
    # runtimetest can exit zero even after a failed assertion. Count the
    # actual TAP records and require a complete plan and no failing tests.
    plan = re.findall(r"^1\.\.(\d+)\s*$", output, re.M)
    tests = re.findall(r"^(not ok|ok) (\d+)(.*)$", output, re.M)
    if not tests or plan != [str(len(tests))] or any(
            number != str(pos) or status != "ok" for pos, (status, number, _) in enumerate(tests, 1)):
        raise RuntimeError(output)
    skipped = sum("# SKIP" in detail for _, _, detail in tests)
    return len(tests) - skipped, skipped


def check_schema(directory, config):
    # Preload the whole schema directory so validation works offline.
    from jsonschema import Draft4Validator
    from referencing import Registry
    from referencing.jsonschema import DRAFT4

    schemas = {p.name: json.loads(p.read_text()) for p in directory.glob("*.json")}
    registry = Registry().with_resources(
        (name, DRAFT4.create_resource(body)) for name, body in schemas.items())
    Draft4Validator(schemas["config-schema.json"], registry=registry).validate(config)


def run(args, extended):
    with tempfile.TemporaryDirectory(prefix="bvisor-oci-") as tmp:
        folder = Path(tmp)
        bundle = folder / "bundle"
        guest = bundle / "rootfs"
        for name in ["proc", "sys", "dev", "tmp"]:
            (guest / name).mkdir(parents=True, exist_ok=True)
        base = [args.runtime, "--root", folder / "state", *filesystem_flags(args.proxy)]
        subprocess.run([*base, "spec", "-b", bundle, "--", "/runtimetest", "--path=/",
                        "--compliance-level=" + args.level], check=True, timeout=10)
        shutil.copy2(args.runtimetest, guest / "runtimetest")
        path = bundle / "config.json"
        if extended:
            (guest / "hidden").mkdir()
            (guest / "hidden/value").write_text("masked")
            (guest / "readonly").mkdir()
            spec = json.loads(path.read_text())
            spec["process"]["capabilities"] = {
                key: [] for key in ("bounding", "effective", "permitted", "inheritable", "ambient")}
            spec["process"]["oomScoreAdj"] = 500
            # The validator splits every '=' and checks only the first
            # value segment. The integration suite checks embedded '='.
            spec["process"]["env"].append("FIXTURE=runtime tools")
            spec["linux"].update(
                uidMappings=[dict(hostID=os.getuid(), containerID=0, size=1)],
                gidMappings=[dict(hostID=os.getgid(), containerID=0, size=1)],
                devices=[
                    dict(path="/dev/fixture/null", type="c", major=1, minor=3, fileMode=0o666),
                    dict(path="/dev/fixture/zero", type="u", major=1, minor=5, fileMode=0o666),
                    dict(path="/dev/fixture/pipe", type="p", major=0, minor=0,
                         fileMode=0o620, uid=0, gid=0),
                ],
                maskedPaths=["/hidden"],
                readonlyPaths=["/readonly"],
                sysctl={"net.ipv4.ip_unprivileged_port_start": "1234"},
            )
            path.write_text(json.dumps(spec))
        if args.schema:
            check_schema(args.schema, json.loads(path.read_text()))
        shutil.copy2(path, guest / "config.json")
        result = subprocess.run([*base, "run", "-b", bundle, "test"], stdin=subprocess.DEVNULL,
                                text=True, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError((result.returncode, result.stdout, result.stderr))
        passed, skipped = check_tap(result.stdout)
        print(args.proxy, "extended" if extended else "generated", args.level,
              f"{passed} passed, {skipped} skipped")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runtimetest", required=True, type=Path)
    parser.add_argument("--schema", type=Path, help="path to runtime-spec's schema directory (jsonschema 4.18+)")
    parser.add_argument("--level", choices=["must", "should", "may"], default="must")
    add_filesystem_option(parser)
    options = parser.parse_args()
    for extended in (False, True):
        run(options, extended)
