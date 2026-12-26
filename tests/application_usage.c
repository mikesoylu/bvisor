// Verify the raw amd64 ABI and cumulative usage across fork, wait and exec.
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) _exit(__LINE__); } while (0)
_Static_assert(sizeof(struct rusage) == 144, "amd64 getrusage ABI");
static int rounds;
static pid_t child;
static struct rusage collected;

static void work(void) {
    static volatile unsigned char pages[2 * 1024 * 1024];
    for (size_t i = 0; i < sizeof(pages); i += 4096) pages[i] = 1;
    for (int i = 0; i < 2000000; ++i) pages[0]++;
}

static struct rusage usage(int who) {
    struct rusage output;
    memset(&output, 0xff, sizeof(output));
    CHECK(syscall(SYS_getrusage, who, &output) == 0);
    return output;
}

static void empty(void) {
    static const struct rusage zero;
    for (int i = 0; i <= rounds; ++i) {
        struct { uint64_t before; struct rusage value; uint64_t after; } data;
        memset(&data, 0xa5, sizeof(data));
        // Linux takes an int, ignoring the register's upper half.
        CHECK(syscall(SYS_getrusage, UINT64_C(0x93ac41bbffffffff), &data.value) == 0);
        CHECK(!memcmp(&data.value, &zero, sizeof(zero)));
        CHECK(data.before == UINT64_C(0xa5a5a5a5a5a5a5a5) && data.after == data.before);
    }
}

static void accounted(void) {
    struct rusage value = usage(RUSAGE_CHILDREN);
    CHECK(value.ru_minflt > 0 && value.ru_maxrss > 0);
    CHECK(value.ru_utime.tv_sec || value.ru_utime.tv_usec || value.ru_stime.tv_sec || value.ru_stime.tv_usec);
}

static void *reap(void *unused) {
    (void)unused;
    int status;
    empty();
    CHECK(wait4(child, &status, 0, &collected) == child && status == 0);
    accounted();
    return NULL;
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    if (!strcmp(argv[1], "load")) { work(); return 0; }
    if (!strcmp(argv[1], "used")) { accounted(); return 0; }
    if (!strcmp(argv[1], "fresh")) { empty(); return 0; }
    if (!strcmp(argv[1], "denied")) {
        struct rusage value;
        for (int who = -1; who <= 1; ++who)
            CHECK(syscall(SYS_getrusage, who, &value) == -1 && errno == EACCES);
        return 0;
    }
    if (!strcmp(argv[1], "fault")) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) { work(); _exit(0); }
        CHECK(syscall(SYS_wait4, pid, (int *)1, 0, NULL) == -1 && errno == EFAULT);
        CHECK(waitpid(pid, NULL, WNOHANG) == -1 && errno == ECHILD);
        accounted();
        return 0;
    }
    if (!strcmp(argv[1], "waitid")) {
        pid_t pid = fork();
        CHECK(pid >= 0);
        if (!pid) { work(); _exit(0); }
        siginfo_t info;
        CHECK(waitid(P_PID, pid, &info, WEXITED) == 0 && info.si_pid == pid);
        accounted();
        return 0;
    }
    rounds = atoi(argv[1]);
    empty();
    for (int who = -2; who <= 2; ++who) {
        CHECK(syscall(SYS_getrusage, who, (void *)1) == -1);
        CHECK(errno == (who == -2 || who == 2 ? EINVAL : EFAULT));
    }
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        empty();
        work();
        _exit(0);
    }
    siginfo_t si;
    CHECK(waitid(P_PID, child, &si, WEXITED | WNOWAIT) == 0 && si.si_pid == child);
    empty();
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, reap, NULL) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    for (int i = 0; i <= rounds; ++i) {
        struct rusage total = usage(RUSAGE_CHILDREN);
        CHECK(!memcmp(&total, &collected, sizeof(total)));
        CHECK(usage(RUSAGE_SELF).ru_minflt > 0);
        CHECK(usage(RUSAGE_THREAD).ru_minflt > 0);
    }
    // A fork starts fresh even when the parent has already collected
    // usage. An exec of the parent must keep its own cumulative values.
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        execl(argv[0], argv[0], "fresh", NULL);
        _exit(252);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    execl(argv[0], argv[0], "used", NULL);
    return 253;
}
