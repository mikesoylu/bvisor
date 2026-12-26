// A handler can replace a disposition while a reader keeps querying it.
// Check only calls for which the generation is unchanged at both ends.
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) _exit(__LINE__); } while (0)

static volatile sig_atomic_t generation;
static uint64_t actions[2][4] = {
    {0, SA_RESTART, 0, 1},
    {1, SA_NODEFER, 0, 2},
};

static void install(int index) {
    uint64_t action[4];
    for (unsigned i = 0; i < 4; ++i) action[i] = actions[index][i];
    CHECK(syscall(SYS_rt_sigaction, SIGUSR2, action, NULL, 8) == 0);
}

static void tick(int signal) {
    (void)signal;
    int saved = errno;
    int next = generation + 1;
    install(next & 1);
    generation = next;
    errno = saved;
}

static void verify(void) {
    uint64_t current[4];
    int before = generation;
    CHECK(syscall(SYS_rt_sigaction, SIGUSR2, NULL, current, 8) == 0);
    if (generation != before) return;
    for (unsigned i = 0; i < 4; ++i) CHECK(current[i] == actions[before & 1][i]);
}

int main(void) {
    struct sigaction hook = {.sa_handler = tick, .sa_flags = SA_RESTART};
    CHECK(sigemptyset(&hook.sa_mask) == 0);
    CHECK(sigaction(SIGALRM, &hook, NULL) == 0);
    install(0);
    const struct itimerval interval = {{0, 2000}, {0, 2000}};
    CHECK(setitimer(ITIMER_REAL, &interval, NULL) == 0);
    while (generation < 8) verify();
    CHECK(setitimer(ITIMER_REAL, &(struct itimerval){0}, NULL) == 0);
    for (unsigned i = 0; i < 32; ++i) verify();
    return 0;
}
