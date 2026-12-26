// Exercise real handler frames, including returns that change uc_sigmask.
#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) _exit(__LINE__); } while (0)
#define BIT(s) (UINT64_C(1) << ((s)-1))
#define BASE BIT(SIGWINCH)
#define HANDLER (BASE | BIT(SIGUSR1) | BIT(SIGALRM))

static volatile sig_atomic_t mode, calls;
static sigjmp_buf saved;
static jmp_buf skipped;

static long mask(int how, const uint64_t *set, uint64_t *old) {
    return syscall(SYS_rt_sigprocmask, how, set, old, 8);
}

static uint64_t current(void) {
    uint64_t value;
    CHECK(mask(SIG_SETMASK, NULL, &value) == 0);
    return value;
}

static void replace(uint64_t bits) {
    CHECK(mask(SIG_SETMASK, &bits, NULL) == 0);
}

static void send_self(int signal) {
    CHECK(syscall(SYS_tgkill, getpid(), syscall(SYS_gettid), signal) == 0);
}

static void handler(int sig, siginfo_t *info, void *context) {
    ucontext_t *frame = context;
    CHECK(info->si_signo == sig);
    ++calls;
    if (sig == SIGUSR2) {
        CHECK(current() == (HANDLER | BIT(SIGHUP) | BIT(SIGUSR2) | BIT(SIGPIPE)));
        replace(BIT(SIGXFSZ));
        CHECK(sigaddset(&frame->uc_sigmask, SIGCHLD) == 0);
        return;
    }
    CHECK(current() == HANDLER);
    if (mode == 3) return;
    uint64_t extra = BIT(SIGHUP), previous = 0;
    CHECK(mask(SIG_BLOCK, &extra, &previous) == 0 && previous == HANDLER);
    CHECK(current() == (HANDLER | extra));
    if (mode == 1) siglongjmp(saved, 1);
    if (mode == 2) longjmp(skipped, 1);
    send_self(SIGUSR2);
    CHECK(current() == (HANDLER | extra | BIT(SIGCHLD)));
    CHECK(sigaddset(&frame->uc_sigmask, SIGCONT) == 0);
}

static void *worker(void *unused) {
    (void)unused;
    CHECK(current() == BASE);
    replace(BIT(SIGPIPE));
    CHECK(current() == BIT(SIGPIPE));
    return NULL;
}

static void stop_continue(void) {
    pid_t child = fork();
    CHECK(child != -1);
    if (child == 0) {
        replace(BASE);
        CHECK(current() == BASE);
        send_self(SIGSTOP);
        CHECK(current() == BASE);
        _exit(0);
    }
    int status = 0;
    CHECK(waitpid(child, &status, WUNTRACED) == child);
    CHECK(WIFSTOPPED(status) && WSTOPSIG(status) == SIGSTOP);
    CHECK(kill(child, SIGCONT) == 0);
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "unchanged") == 0) {
        uint64_t old = current(), bits = old ^ BIT(SIGUSR1);
        CHECK(mask(SIG_SETMASK, &bits, NULL) == -1 && errno == EPERM);
        CHECK(current() == old);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "pending") == 0) {
        uint64_t pending = UINT64_MAX;
        replace(0);
        CHECK(syscall(SYS_rt_sigpending, &pending, 8) == 0 && !pending);
        replace(BIT(SIGUSR2));
        send_self(SIGUSR2);
        CHECK(syscall(SYS_rt_sigpending, &pending, 1) == 0 && !pending);
        CHECK(syscall(SYS_rt_sigpending, &pending, 8) == 0 && pending == BIT(SIGUSR2));
        uint64_t selected = BIT(SIGUSR2);
        CHECK(current() == selected);
        siginfo_t info = {0};
        CHECK(syscall(SYS_rt_sigtimedwait, &selected, &info, &(struct timespec){1, 0}, 8) == SIGUSR2);
        CHECK(info.si_signo == SIGUSR2 && info.si_pid == getpid() && current() == selected);
        CHECK(syscall(SYS_rt_sigpending, &pending, 8) == 0 && !pending);
        return 0;
    }
    struct sigaction action = {.sa_sigaction = handler, .sa_flags = SA_SIGINFO};
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaddset(&action.sa_mask, SIGALRM) == 0);
    CHECK(sigaction(SIGUSR1, &action, NULL) == 0);
    CHECK(sigemptyset(&action.sa_mask) == 0);
    CHECK(sigaddset(&action.sa_mask, SIGPIPE) == 0);
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    replace(BASE | BIT(SIGKILL) | BIT(SIGSTOP));
    CHECK(current() == BASE);
    uint64_t input = BIT(SIGPIPE), value;
    if (argc == 2 && strcmp(argv[1], "policy") == 0) {
        CHECK(mask(SIG_BLOCK, &input, NULL) == -1 && errno == EACCES);
        CHECK(current() == BASE);
        return 0;
    }
    CHECK(mask(SIG_BLOCK, &input, (uint64_t *)1) == -1 && errno == EFAULT);
    CHECK(current() == (BASE | input));
    CHECK(mask(SIG_UNBLOCK, &input, &value) == 0 && value == (BASE | input));
    CHECK(current() == BASE);
    CHECK(syscall(SYS_ppoll, NULL, 0, &(struct timespec){0}, &input, 8) == 0);
    CHECK(current() == BASE);
    send_self(SIGUSR1);
    CHECK(calls == 2 && current() == (BASE | BIT(SIGCONT)));
    replace(BASE);
    mode = 1;
    if (sigsetjmp(saved, 1) == 0) {
        send_self(SIGUSR1);
        _exit(234);
    }
    CHECK(calls == 3 && current() == BASE);
    mode = 2;
    if (setjmp(skipped) == 0) {
        send_self(SIGUSR1);
        _exit(235);
    }
    CHECK(calls == 4 && current() == (HANDLER | BIT(SIGHUP)));
    mode = 3;
    replace(BASE | BIT(SIGUSR1));
    send_self(SIGUSR1);
    uint64_t temporary = BASE;
    CHECK(syscall(SYS_rt_sigsuspend, &temporary, 8) == -1 && errno == EINTR);
    CHECK(calls == 5 && current() == (BASE | BIT(SIGUSR1)));
    replace(BASE);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, worker, NULL) == 0);
    CHECK(pthread_join(thread, NULL) == 0 && current() == BASE);
    stop_continue();
    return 0;
}
