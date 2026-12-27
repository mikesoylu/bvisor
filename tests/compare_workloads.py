"""Check ordinary workload semantics against Linux and gVisor on the same host."""

import argparse
import json
from pathlib import Path
import subprocess

import compare_ipc as ipc
import compare_mqueue as queues
import compare_network as network
import compare_process as processes
import compare_sysv as sysv
import compare_unix as unix
import compare_vfs as vfs


def check(name, count, reference, actual, runsc=None, *, virtual=False):
    if len(reference) != count:
        raise RuntimeError(f"{name} expected {count} reference observations, got {len(reference)}")
    if any(value is not None for key, value in reference.items() if key.endswith(" completed")):
        raise RuntimeError(f"{name} reference stopped before completing the probe")
    if reference.keys() != actual.keys():
        missing = reference.keys() - actual.keys()
        extra = actual.keys() - reference.keys()
        raise RuntimeError(f"runb {name} missing {sorted(missing)}, extra {sorted(extra)}")
    differences = [k for k in reference if actual[k] != reference[k]]
    baseline = "runsc" if virtual else "Linux"
    result = f"{count - len(differences)}/{count}"
    # An unimplemented reference operation may omit follow-up results.
    # Count each missing key as a mismatch against the same denominator.
    comparison = "—"
    if runsc is not None:
        matches = sum(k in runsc and runsc[k] == reference[k] for k in reference)
        comparison = f"{matches}/{count}"
    print(f"{name:30} {baseline:8} {result:>9} {comparison:>9}", flush=True)
    for k in differences:
        print(f"  {k}  runb {actual[k]!r}  {baseline} {reference[k]!r}")
    return len(differences)


def workload_checks(runtime, runsc, platform):
    print(f"\n{platform:30} {'target':8} {'runb':>9} {'runsc':>9}", flush=True)
    failures = check("Files and descriptors", 245, vfs.collect(), vfs.collect(runtime, platform), vfs.collect(runsc))
    failures += check("Virtual filesystem", 11, vfs.collect(runsc, probe=vfs.virtual_view),
                      vfs.collect(runtime, platform, vfs.virtual_view), virtual=True)
    failures += check("Private TCP and UDP", 214, network.linux_probe(),
                      network.probe(runtime, platform, 0, 1024, True)[0], network.probe(runsc, None, 0, 1024, True)[0])
    for name, count, fn in (("Processes", 113, processes.observe_guest),
                            ("Signal delivery", 36, processes.observe_delivery),
                            ("Child status", 40, processes.observe_children)):
        failures += check(name, count, processes.probe(program_fn=fn),
                          processes.probe(runtime, platform, program_fn=fn), processes.probe(runsc, program_fn=fn))

    for nonroot in (False, True):
        uid = 123 if nonroot else 0
        baseline = ipc.linux_probe(1024, nonroot, credentials=True)
        expected = json.loads(json.dumps(ipc.linux_expectations(nonroot)))
        if any(k not in baseline or baseline[k] != val for k, val in expected.items()):
            raise RuntimeError("unexpected Linux IPC baseline")
        actual = ipc.probe(runtime, platform, 1024, nonroot)
        other = ipc.probe(runsc, None, 1024, nonroot)
        # The virtual session keyring operations have a separate target.
        # Do not touch any Linux session keys on the test host.
        rings = {"session ring", "ring description size", "ring description", "ring read",
                 "ring join by name", "ring inherited", "ring owner permissions"}
        failures += check(f"Credentials and IPC UID {uid}", 114, baseline,
                          {k: v for k, v in actual.items() if k not in rings},
                          {k: v for k, v in other.items() if k not in rings})
        failures += check(f"Session keyring UID {uid}", 7, {k: other[k] for k in rings},
                          {k: actual[k] for k in rings}, virtual=True)
        for name, count, observer in (("System V", 205, sysv.observe_operations),
                                      ("POSIX queues", 232, queues.observe_queues),
                                      ("Unix sockets", 75, unix.observe_unix)):
            args = dict(nofile=1024, nonroot=nonroot, observer=observer)
            linux = ipc.linux_probe(**args)
            # The detailed POSIX probe requires mq_getsetattr, which the
            # reference runtime lacks. The IPC row includes its errno.
            other = None if observer == queues.observe_queues else ipc.probe(runsc, None, ipc_only=True, **args)
            failures += check(f"{name} UID {uid}", count, linux, ipc.probe(runtime, platform, ipc_only=True, **args), other)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", default="runsc")
    parser.add_argument("--platform", choices=["systrap", "ptrace", "notify"], default="systrap")
    args = parser.parse_args()
    print("Linux", Path("/proc/sys/kernel/osrelease").read_text().strip())
    for runtime in (args.runtime, args.runsc):
        print(subprocess.check_output([runtime, "--version"], text=True, timeout=10).splitlines()[0])
    failures = workload_checks(args.runtime, args.runsc, args.platform)
    if failures:
        raise SystemExit(f"{failures} runb observations differ from the selected targets")


if __name__ == "__main__":
    main()
