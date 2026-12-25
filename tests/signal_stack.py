"""Check alternate signal stack delivery and the handler mask after a restore."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from benchmark import add_filesystem_option, bundle_at, filesystem_flags
from checkpoint import run_once


WORKLOAD = r"""
#include <signal.h>
#include <stdint.h>
#include <unistd.h>
#include <assert.h>
static unsigned char area[128*1024];
volatile sig_atomic_t seen;
static void received(int sig, siginfo_t *info, void *ctx) {
    sigset_t mask;
    char c;
    uintptr_t pos = (uintptr_t)&c, start = (uintptr_t)area;
    if (sig != SIGUSR1 || !info || !ctx || info->si_signo != SIGUSR1 ||
        pos < start || pos >= start + sizeof(area) || sigprocmask(SIG_SETMASK, 0, &mask) ||
        sigismember(&mask, SIGUSR2) != 1 || sigismember(&mask, SIGUSR1) != 1) _exit(12);
    seen++;
}
int main(void) {
    stack_t alt = {.ss_sp = area, .ss_size=sizeof(area)};
    assert(!sigaltstack(&alt, 0));
    struct sigaction sa = {.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK, .sa_sigaction = received};
    assert(!sigemptyset(&sa.sa_mask) && !sigaddset(&sa.sa_mask, SIGUSR2));
    assert(!sigaction(SIGUSR1, &sa, 0));
    assert(write(1, "ready\n", 6)==6);
    char c;
    assert(read(0,&c,1)==1);
    assert(!raise(SIGUSR1) && !raise(SIGUSR1) && seen == 2);
    assert(write(1, "resumed\n", 8)==8);
    return 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    add_filesystem_option(parser)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as path:
        bundle = Path(path)
        bundle_at(bundle, ["/handlers"])
        subprocess.run(["cc", "-O2", "-x", "c", "-o", bundle / "rootfs/handlers", "-"],
                       input=WORKLOAD, text=True, check=True)
        cmd = [str(Path(args.runtime).resolve()), *filesystem_flags(args.proxy),
               "--ignore-cgroups", "--root", str(bundle / "state")]
        for compression in ("none", "flate-best-speed"):
            run_once(cmd, bundle, compression)
            print(args.proxy, compression, "SA_SIGINFO, SA_ONSTACK, handler mask, two deliveries OK")


if __name__ == "__main__":
    main()
