"""Check thread registrations and robust mutex behavior after a restore."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from benchmark import add_filesystem_option, bundle_at, filesystem_flags
from checkpoint import run_once


COMMON = r"""
#define _GNU_SOURCE
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sys/prctl.h>
#include <sys/rseq.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <assert.h>

static struct robust_list_head *head(void) {
    struct robust_list_head *ptr;
    size_t size = 0;
    assert(!syscall(SYS_get_robust_list, 0, &ptr, &size));
    assert(ptr != NULL && size == sizeof(*ptr));
    return ptr;
}
static int *tid_address(void) {
    int *ptr;
    assert(!prctl(PR_GET_TID_ADDRESS, &ptr, 0, 0, 0));
    assert(ptr && *ptr == gettid());
    return ptr;
}
static void check_rseq(void) {
    if (!__rseq_size) return;
    char *area = (char *)__builtin_thread_pointer() + __rseq_offset;
    assert(syscall(SYS_rseq, area, sizeof(struct rseq), 0, RSEQ_SIG) == -1 && errno == EBUSY);
}
"""

SINGLE = COMMON + r"""
static pthread_mutex_t mutex;
static void *abandon(void *arg) {
    assert(!pthread_mutex_lock(&mutex));
    return arg;
}
int main(void) {
    pthread_mutexattr_t attr;
    assert(!pthread_mutexattr_init(&attr));
    assert(!pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST));
    assert(!pthread_mutex_init(&mutex, &attr));
    assert(!pthread_mutexattr_destroy(&attr));
    assert(!pthread_mutex_lock(&mutex));
    struct robust_list_head *before = head();
    assert(before->list.next != &before->list);
    int *tid = tid_address();
    check_rseq();
    assert(write(1, "ready\n", 6) == 6);
    char c;
    assert(read(0, &c, 1) == 1);
    assert(tid_address() == tid && head() == before);
    check_rseq();
    assert(!pthread_mutex_unlock(&mutex));
    assert(before->list.next == &before->list);
    pthread_t worker;
    assert(!pthread_create(&worker, NULL, abandon, NULL));
    assert(!pthread_join(worker, NULL));
    assert(pthread_mutex_lock(&mutex) == EOWNERDEAD);
    assert(!pthread_mutex_consistent(&mutex));
    assert(!pthread_mutex_unlock(&mutex));
    assert(!pthread_mutex_destroy(&mutex));
    assert(write(1, "resumed\n", 8) == 8);
    return 0;
}
"""

GROUP = COMMON + r"""
#include <signal.h>
#include <stdint.h>
#ifndef WORKERS
#define WORKERS 63
#endif
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static _Thread_local int mine;
static _Thread_local volatile sig_atomic_t received;
static unsigned char areas[WORKERS][64*1024];
static int ready, started;

static void onstack(int signal) {
    unsigned char here;
    uintptr_t pos = (uintptr_t)&here, base = (uintptr_t)areas[mine-2];
    if (signal != SIGWINCH || pos < base || pos >= base + sizeof(areas[0])) _exit(9);
    received++;
}

static void *worker(void *arg) {
    mine = (int)(uintptr_t)arg;
    assert(mine == gettid());
    stack_t alt = {.ss_sp = areas[mine-2], .ss_size = sizeof(areas[0]),
                   .ss_flags = mine % 2 ? (int)(1u << 31) : 0};
    assert(!sigaltstack(&alt, NULL));
    struct robust_list_head *before = head();
    int *tid = tid_address();
    check_rseq();
    sigset_t mask;
    sigemptyset(&mask);
    int sig = (mine % 2) ? SIGUSR1 : SIGUSR2;
    sigaddset(&mask, sig);
    assert(!pthread_sigmask(SIG_SETMASK, &mask, NULL));
    assert(!pthread_mutex_lock(&lock));
    ready++;
    assert(!pthread_cond_broadcast(&changed));
    if (mine == 2) {
        while (ready != WORKERS) assert(!pthread_cond_wait(&changed, &lock));
        assert(write(1, "ready\n", 6) == 6);
        char c;
        assert(read(0, &c, 1) == 1 && c == 'r');
        started = 1;
        assert(!pthread_cond_broadcast(&changed));
    } else {
        while (!started) assert(!pthread_cond_wait(&changed, &lock));
    }
    assert(!pthread_mutex_unlock(&lock));
    assert(mine == gettid() && *tid == mine);
    assert(tid == tid_address() && before == head());
    assert(!pthread_sigmask(SIG_SETMASK, NULL, &mask));
    assert(sigismember(&mask, sig) == 1);
    stack_t restored = {0};
    assert(!sigaltstack(NULL, &restored));
    assert(restored.ss_flags == alt.ss_flags && restored.ss_size == alt.ss_size && restored.ss_sp == alt.ss_sp);
    assert(!raise(SIGWINCH) && !raise(SIGWINCH) && received == 2);
    check_rseq();
    return (void *)(uintptr_t)mine;
}

int main(void) {
    struct sigaction action = {.sa_handler = onstack, .sa_flags = SA_ONSTACK | SA_RESTART};
    assert(!sigemptyset(&action.sa_mask) && !sigaction(SIGWINCH, &action, NULL));
    pthread_t workers[WORKERS];
    pthread_attr_t attr;
    assert(!pthread_attr_init(&attr));
    assert(!pthread_attr_setstacksize(&attr, 256*1024));
    for (uintptr_t i = 0; i < WORKERS; i++) {
        assert(!pthread_create(&workers[i], &attr, worker, (void *)(i+2)));
    }
    assert(!pthread_attr_destroy(&attr));
    for (uintptr_t i = 0; i < WORKERS; i++) {
        void *result = NULL;
        assert(!pthread_join(workers[i], &result));
        assert((uintptr_t)result == i + 2);
    }
    assert(write(1, "resumed\n", 8) == 8);
    return 0;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--ptrace", action="store_true")
    add_filesystem_option(parser)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as path:
        bundle = Path(path)
        bundle_at(bundle, ["/thread"])
        cmd = [str(Path(args.runtime).resolve()), *filesystem_flags(args.proxy),
               "--ignore-cgroups", "--root", str(bundle / "state")]
        if args.ptrace:
            cmd.append("--platform=ptrace")
        for workers in (0, 63, 127, 255):
            program = GROUP if workers else SINGLE
            description = (f"{workers + 1} threads, TLS, join, signal masks and alternate stacks"
                           if workers else "robust list and owner death")
            subprocess.run(["cc", "-O2", "-pthread", f"-DWORKERS={workers}", "-x", "c", "-o", bundle / "rootfs/thread", "-"],
                           input=program, text=True, check=True)
            for compression in ("none", "flate-best-speed"):
                run_once(cmd, bundle, compression)
                print(args.proxy, compression, description, "rseq and tid address OK")


if __name__ == "__main__":
    main()
