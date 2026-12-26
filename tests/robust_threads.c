// Exercise thread-local registrations, a raw fork and real robust mutex recovery.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <linux/futex.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_mutex_t lock;

static struct robust_list_head *current(void) {
    struct robust_list_head *head = (void *)(uintptr_t)1;
    size_t size = 0;
    assert(syscall(SYS_get_robust_list, 0, &head, &size) == 0);
    assert(size == sizeof(*head));
    return head;
}

static void install(struct robust_list_head *head) {
    for (int i = 0; i < 2; ++i) {
        assert(syscall(SYS_set_robust_list, head, sizeof(*head)) == 0);
        assert(current() == head);
    }
}

static void *worker(void *unused) {
    (void)unused;
    struct robust_list_head *old = current(), local = {0};
    assert(old);
    local.list.next = &local.list;
    install(&local);
    assert(syscall(SYS_set_robust_list, old, 23) == -1 && errno == EINVAL);
    assert(current() == &local);
    install(NULL);
    install(old);
    assert(!pthread_mutex_lock(&lock));
    return NULL;
}

int main(int argc, char **argv) {
    struct robust_list_head *old = current(), local = {0};
    assert(old);
    if (argc == 2) {
        assert((uintptr_t)old != strtoull(argv[1], NULL, 16));
        return 0;
    }
    local.list.next = &local.list;
    install(&local);
    pthread_mutexattr_t attr;
    assert(!pthread_mutexattr_init(&attr));
    assert(!pthread_mutexattr_setrobust(&attr, PTHREAD_MUTEX_ROBUST));
    assert(!pthread_mutex_init(&lock, &attr));
    assert(!pthread_mutexattr_destroy(&attr));
    pthread_t th;
    assert(!pthread_create(&th, NULL, worker, NULL));
    assert(!pthread_join(th, NULL) && current() == &local);
    install(old);
    assert(pthread_mutex_trylock(&lock) == EOWNERDEAD);
    assert(!pthread_mutex_consistent(&lock));
    assert(!pthread_mutex_unlock(&lock));
    assert(!pthread_mutex_destroy(&lock));
    install(&local);
    int child = syscall(SYS_fork);
    assert(child >= 0);
    if (!child) {
        // No libc startup ran between the fork and this syscall.
        if (!getenv("REGISTER_FIRST")) assert(current() == NULL);
        install(&local);
        char buffer[64];
        snprintf(buffer, sizeof(buffer), "%lx", (unsigned long)&local);
        execl(argv[0], argv[0], buffer, (char *)0);
        _exit(4);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    assert(current() == &local);
    install(old);
    puts("thread registrations passed");
}
