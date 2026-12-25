"""Compare verified process checkpoints on an identical, quiescent OCI guest."""
import argparse
import json
import os
from pathlib import Path
import select
import shutil
import statistics
import subprocess
import tempfile
import time

from benchmark import add_filesystem_option, bundle_at, filesystem_flags


# A guest fixture. Every page and every descriptor is checked after resume.
WORKLOAD = r"""
#include <assert.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#if THREADS > 1
#include <pthread.h>
#include <stdint.h>
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate = PTHREAD_COND_INITIALIZER;
static pthread_t workers[THREADS - 1];
static _Thread_local unsigned local;
static unsigned ready, resume;

#if PROCESSES > 1
static void *warm_worker(void *arg) { return arg; }
#endif

static void *worker(void *arg) {
    local = (uintptr_t)arg;
    pid_t tid = syscall(SYS_gettid);
    assert(!pthread_mutex_lock(&lock));
    ready++;
    assert(!pthread_cond_broadcast(&gate));
    while (!resume) assert(!pthread_cond_wait(&gate, &lock));
    assert(!pthread_mutex_unlock(&lock));
    assert(tid == syscall(SYS_gettid));
    return (void *)(uintptr_t)local;
}

static void start_workers(void) {
    pthread_attr_t attr;
    assert(!pthread_attr_init(&attr));
    assert(!pthread_attr_setstacksize(&attr, 256 * 1024));
    for (uintptr_t i = 0; i < THREADS - 1; i++) {
        assert(!pthread_create(&workers[i], &attr, worker, (void *)(i+1)));
    }
    assert(!pthread_attr_destroy(&attr));
    assert(!pthread_mutex_lock(&lock));
    while (ready < THREADS - 1) assert(!pthread_cond_wait(&gate, &lock));
    assert(!pthread_mutex_unlock(&lock));
}

static void join_workers(void) {
    assert(!pthread_mutex_lock(&lock));
    resume = 1;
    assert(!pthread_cond_broadcast(&gate));
    assert(!pthread_mutex_unlock(&lock));
    for (uintptr_t i = 0; i < THREADS - 1; i++) {
        void *result;
        assert(!pthread_join(workers[i], &result));
        assert((uintptr_t)result == i + 1);
    }
}
#endif

// Force growth beyond the mapping that existed at the checkpoint.
__attribute__((noinline)) static void grow_stack(void) {
    volatile unsigned char data[1 << 20];
    for (size_t i = 0; i < sizeof(data); i += 4096) data[i] = (unsigned char)(i >> 12);
    for (size_t i = 0; i < sizeof(data); i += 4096) assert(data[i] == (unsigned char)(i >> 12));
}

static unsigned char page_value(size_t offset) {
    size_t page = offset >> 12;
    return page % TOUCH_EVERY == 0 ? 1 + page % 251 : 0;
}

int main(int argc, char **argv) {
    assert(argc == 3);
    size_t size = (size_t)atoi(argv[1]) << 20;
    int total = atoi(argv[2]), fds[512];
    assert(total >= 0 && total <= 512);
#if NO_HUGEPAGES
    // Keep gaps absent on hosts where a single write can fault in 2 MiB.
    volatile unsigned char *memory = mmap(NULL, size, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(memory != MAP_FAILED);
    assert(!madvise((void *)memory, size, MADV_NOHUGEPAGE));
#else
    volatile unsigned char *memory = TOUCH_EVERY == 1 ? malloc(size) : calloc(size, 1);
    assert(memory || size == 0);
#endif
    for (size_t i = 0; i < size; i += 4096 * TOUCH_EVERY) memory[i] = page_value(i);
    for (int i = 0; i < total; ++i) {
#if REGULAR_FILES
        fds[i] = open("/check", O_RDONLY | O_CLOEXEC);
        assert(fds[i] >= 3 && lseek(fds[i], i+1, SEEK_SET) == i+1);
#else
        fds[i] = eventfd(i+1, EFD_CLOEXEC);
        assert(fds[i] >= 3);
#endif
    }
#if PROCESSES > 1
#if THREADS > 1
    // Initialize the pthread signal handlers once before they are inherited.
    pthread_t warm;
    pthread_attr_t attr;
    assert(!pthread_attr_init(&attr));
    assert(!pthread_attr_setstacksize(&attr, 256 * 1024));
    assert(!pthread_create(&warm, &attr, warm_worker, NULL));
    assert(!pthread_attr_destroy(&attr));
    assert(!pthread_join(warm, NULL));
#endif
    pid_t pids[PROCESSES - 1];
    int index = 0;
    pid_t creator = 0;
    int arrived = eventfd(0, EFD_CLOEXEC), release = eventfd(0, EFD_CLOEXEC | EFD_SEMAPHORE);
    assert(arrived >= 3 && release >= 3);
    for (int n = 1; n < PROCESSES; n++) {
        pid_t me = getpid();
        pid_t pid = fork();
        assert(pid >= 0);
        if (pid) {
            pids[n - 1] = pid;
            if (CHAIN) break;
            continue;
        }
        creator = me;
        index = n;
        if (!CHAIN) break;
    }
#endif
#if THREADS > 1
    start_workers();
#endif
#if PROCESSES > 1
    if (index) {
        int n = index;
        pid_t me = getpid(), parent = getppid();
        assert(parent == creator);
        long child_end = syscall(SYS_brk, 0);
#if PRIVATE_MIB
        // This allocation exists only in this child. Each child may
        // independently choose the same virtual address.
        size_t own_size = (size_t)PRIVATE_MIB << 20;
        volatile unsigned char *own = mmap(NULL, own_size, PROT_READ | PROT_WRITE,
                                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        assert(own != MAP_FAILED);
#if NO_HUGEPAGES
        assert(!madvise((void *)own, own_size, MADV_NOHUGEPAGE));
#endif
        for (size_t i = 0; i < own_size; i += 4096 * TOUCH_EVERY) own[i] = n;
        own[own_size-1] = 99 + n;
#endif
        // Change one page per 256 KiB in the dense case. The sparse
        // case changes one page in each gap between parent writes.
        const size_t stride = TOUCH_EVERY > 1 ? 4096 * TOUCH_EVERY : 262144;
        const size_t first = SPLIT_GAPS ? ((size_t)n * TOUCH_EVERY / PROCESSES) * 4096 :
                             (TOUCH_EVERY > 1 ? stride / 8192 * 4096 : 0);
        for (size_t i = first; i < size; i += stride) memory[i] ^= n;
        assert(!eventfd_write(arrived, 1));
        eventfd_t gate;
        assert(!eventfd_read(release, &gate) && gate == 1);
        assert(getpid() == me && getppid() == parent && syscall(SYS_brk, 0) == child_end);
#if PRIVATE_MIB
        for (size_t i = 0; i < own_size; i += 4096) {
            assert(own[i] == (i % (4096 * TOUCH_EVERY) == 0 ? n : 0));
        }
        assert(own[own_size-1] == 99 + n);
        assert(!munmap((void *)own, own_size));
#endif
        for (size_t i = 0; i < size; i += 4096) {
            unsigned char expected = page_value(i);
            if (i % stride == first) expected ^= n;
            assert(memory[i] == expected);
        }
        for (int i = 0; i < total; ++i) assert(fcntl(fds[i], F_GETFD) == FD_CLOEXEC);
#if THREADS > 1
        join_workers();
#endif
        if (CHAIN && n + 1 < PROCESSES) {
            int status;
            assert(waitpid(pids[n], &status, 0) == pids[n]);
            assert(WIFEXITED(status) && WEXITSTATUS(status) == 11 + n);
        }
        _exit(10 + n);
    }
    for (eventfd_t sum = 0; sum < PROCESSES - 1;) {
        eventfd_t count;
        assert(!eventfd_read(arrived, &count));
        sum += count;
    }
#endif
    long end = syscall(SYS_brk, 0);
    assert(write(1, "ready\n", 6) == 6);
    char cmd;
    assert(read(0, &cmd, 1) == 1 && cmd == 'r');
    assert(syscall(SYS_brk, 0) == end);
#if THREADS > 1
    join_workers();
#endif
#if PROCESSES > 1
    assert(!eventfd_write(release, PROCESSES - 1));
    for (int n = 1; n < (CHAIN ? 2 : PROCESSES); n++) {
        int status;
        assert(waitpid(pids[n - 1], &status, 0) == pids[n - 1]);
        assert(WIFEXITED(status) && WEXITSTATUS(status) == 10 + n);
    }
#endif
    grow_stack();
    for (int i = 0; i < total; ++i) {
        assert(fcntl(fds[i], F_GETFD) == FD_CLOEXEC);
#if REGULAR_FILES
        assert(lseek(fds[i], 0, SEEK_CUR) == i+1);
#else
        eventfd_t count;
        assert(!eventfd_read(fds[i], &count) && count == (eventfd_t)i+1);
#endif
    }
    for (size_t i = 0; i < size; i += 4096) assert(memory[i] == page_value(i));
    assert(write(1, "resumed\n", 8) == 8);
    return 0;
}
"""


def run_once(cmd, bundle, compression):
    image = bundle / "snapshot"
    image.mkdir(mode=0o700)

    def run(*argv, data=b"", check=True):
        return subprocess.run([*cmd, *argv], input=data, stdout=subprocess.PIPE,
                              timeout=30, check=check)

    try:
        with subprocess.Popen([*cmd, "run", "--bundle", bundle, "--detach", "source"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            if child.wait(timeout=30) or not select.select([child.stdout], [], [], 10)[0]:
                raise RuntimeError("cannot start checkpoint guest")
            if child.stdout.readline() != b"ready\n":
                raise RuntimeError("checkpoint guest did not reach barrier")
            start = time.perf_counter_ns()
            run("checkpoint", f"--compression={compression}", "--image-path", image, "source")
            checkpoint = (time.perf_counter_ns() - start) / 1e6
        run("delete", "--force", "source")
        size = sum(p.stat().st_size for p in image.rglob("*") if p.is_file())
        allocated = sum(p.stat().st_blocks * 512 for p in image.rglob("*") if p.is_file())
        start = time.perf_counter_ns()
        result = run("restore", "--bundle", bundle, "--image-path", image, "source", data=b"r")
        restore = (time.perf_counter_ns() - start) / 1e6
        if result.stdout != b"resumed\n":
            raise RuntimeError(f"resume verification failed {result.stdout!r}")
        return checkpoint, restore, size, allocated
    finally:
        run("delete", "--force", "source", check=False)
        shutil.rmtree(image)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--runsc", help="optional reference binary")
    parser.add_argument("--iterations", type=int, default=9)
    parser.add_argument("--warmup", type=int, default=2)
    parser.add_argument("--descriptors", type=int, default=64)
    parser.add_argument("--regular-files", action="store_true",
                        help="open the same file independently with distinct offsets")
    parser.add_argument("--threads", type=int, default=1, help="threads per process including each leader (1 to 256)")
    parser.add_argument("--processes", type=int, default=1, help="process count including init (1 to 128)")
    parser.add_argument("--ptrace", action="store_true", help="select the ptrace platform on both runtimes")
    parser.add_argument("--chain", action="store_true", help="fork each process from the previous one")
    parser.add_argument("--memory-mib", type=int, default=8)
    parser.add_argument("--private-mib", type=int, default=0,
                        help="additional anonymous MiB allocated by each child after forking")
    parser.add_argument("--touch-every", type=int, default=1,
                        help="write one page per N pages before capture, verify all after restore")
    parser.add_argument("--split-gaps", action="store_true",
                        help="give each child a distinct page in every sparse interval")
    parser.add_argument("--no-hugepages", action="store_true",
                        help="request MADV_NOHUGEPAGE on the test mapping before touching it")
    parser.add_argument("--compression", choices=["none", "flate-best-speed"], default="none")
    parser.add_argument("--state-engine", choices=["graph", "wire"],
                        help="pass a process metadata engine to both runtimes")
    add_filesystem_option(parser)
    args = parser.parse_args()
    if not 1 <= args.touch_every <= 32768:
        parser.error("touch interval must be between 1 and 32768 pages")
    if not 1 <= args.threads <= 256:
        parser.error("thread count must be between 1 and 256")
    if not 1 <= args.processes <= 128:
        parser.error("process count must be between 1 and 128")
    if args.split_gaps and (args.processes < 2 or args.touch_every < args.processes):
        parser.error("--split-gaps needs at least two processes and one page per process in each interval")
    if args.no_hugepages and not args.memory_mib:
        parser.error("--no-hugepages requires a nonempty test mapping")
    if args.chain and args.processes < 2:
        parser.error("--chain requires at least two processes")
    if not 0 <= args.private_mib <= 128 or (args.private_mib and args.processes == 1):
        parser.error("--private-mib needs multiple processes and 0 to 128 MiB per child")
    if args.processes > 1 and args.descriptors > 510:
        parser.error("forked workloads allow up to 510 data descriptors")
    if args.processes * (args.threads - 1) > 255:
        parser.error("the tree can include up to 255 threads in addition to its process leaders")
    if (args.iterations < 1 or args.warmup < 0 or not 0 <= args.descriptors <= 512
            or not 0 <= args.memory_mib <= 128):
        parser.error("invalid number of samples, descriptors or MiB")
    with tempfile.TemporaryDirectory(prefix="rb-checkpoint-") as tmp:
        bundle = Path(tmp)
        spec = bundle_at(bundle, ["/check", str(args.memory_mib), str(args.descriptors)])
        # Use an explicit one-ID rootless OCI user namespace on both runtimes.
        spec["linux"]["namespaces"].append({"type": "user"})
        for kind, value in [("uid", os.getuid()), ("gid", os.getgid())]:
            spec["linux"][kind + "Mappings"] = [dict(containerID=0, hostID=value, size=1)]
        (bundle / "config.json").write_text(json.dumps(spec))
        # Use the same bundle and dynamically linked guest for both runtimes.
        subprocess.run(["cc", "-O2", "-pthread", f"-DTHREADS={args.threads}", f"-DPROCESSES={args.processes}",
                        f"-DREGULAR_FILES={int(args.regular_files)}",
                        f"-DCHAIN={int(args.chain)}", f"-DTOUCH_EVERY={args.touch_every}",
                        f"-DSPLIT_GAPS={int(args.split_gaps)}",
                        f"-DNO_HUGEPAGES={int(args.no_hugepages)}",
                        f"-DPRIVATE_MIB={args.private_mib}",
                        "-x", "c", "-o", bundle / "check", "-"],
                       check=True, text=True, input=WORKLOAD)
        (bundle / "check").rename(bundle / "rootfs/check")
        results, commands = {}, {}
        for binary in filter(None, [args.runtime, args.runsc]):
            state = bundle / f"state-{len(commands)}"
            state.mkdir(mode=0o700)
            commands[binary] = [binary, *filesystem_flags(args.proxy), "--network=none",
                                "--ignore-cgroups", f"--root={state}"]
            if args.ptrace:
                commands[binary].append("--platform=ptrace")
            if args.state_engine:
                commands[binary].append(f"--state-engine={args.state_engine}")
            results[binary] = []
        for i in range(-args.warmup, args.iterations):
            for binary in (reversed(commands) if i % 2 else commands):
                sample = run_once(commands[binary], bundle, args.compression)
                if i >= 0:
                    results[binary].append(sample)
        print(json.dumps({"memory_mib": args.memory_mib, "private_mib": args.private_mib,
                          "eventfds": 0 if args.regular_files else args.descriptors,
                          "regular_files": args.descriptors if args.regular_files else 0, "threads": args.threads,
                          "total_threads": args.processes * args.threads, "processes": args.processes,
                          "chain": args.chain, "touch_every": args.touch_every,
                          "split_gaps": args.split_gaps, "no_hugepages": args.no_hugepages,
                          "barrier_fds": 2 if args.processes > 1 else 0,
                          "compression": args.compression, "iterations": args.iterations, "proxy": args.proxy,
                          "state_engine": args.state_engine or "default",
                          "platform": "ptrace" if args.ptrace else "default"}))
        for binary, values in results.items():
            summary = dict(zip(["checkpoint_ms", "restore_through_exit_ms", "image_bytes", "allocated_bytes"],
                               (round(statistics.median(v), 3) for v in zip(*values))))
            print(binary, json.dumps(summary))


if __name__ == "__main__":
    main()
