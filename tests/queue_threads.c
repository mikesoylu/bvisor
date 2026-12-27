/* Exercise the real glibc notification thread as well as raw netlink delivery. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "queue_threads:%d: %s, errno %d\n", __LINE__, #x, errno); _exit(1); } } while (0)

static int pipefd[2];
static mqd_t queue;

static void callback(union sigval value) {
    int n = value.sival_int;
    CHECK(write(pipefd[1], &n, sizeof n) == sizeof n);
}

static int pending(int fd, int ms) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int n = poll(&p, 1, ms);
    CHECK(n >= 0);
    return n;
}

static void post(void) {
    CHECK(mq_send(queue, "hi", 2, 3) == 0);
}

static void drain(void) {
    char payload[16];
    unsigned priority;
    CHECK(mq_receive(queue, payload, sizeof payload, &priority) == 2);
    CHECK(priority == 3 && !memcmp(payload, "hi", 2));
}

static void notification(int fd, int code) {
    unsigned char data[32];
    CHECK(pending(fd, 3000));
    CHECK(recv(fd, data, sizeof data, MSG_WAITALL | MSG_NOSIGNAL) == 32);
    for (int i = 0; i < 31; ++i) CHECK(data[i] == (unsigned char)(191 + i));
    CHECK(data[31] == code);
    CHECK(!pending(fd, 0));
}

static int route(void) {
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);
    return fd;
}

static void raw_notifications(int guest) {
    int sock = route();
    int saved = dup(sock);
    CHECK(saved >= 0);
    unsigned char data[32];
    for (int i = 0; i < 32; ++i) data[i] = 191 + i;
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_signo = sock, .sigev_value.sival_ptr = data};
    if (guest) {
        struct sigevent bad = event;
        bad.sigev_value.sival_ptr = (void *)1;
        CHECK(syscall(SYS_mq_notify, queue, &bad) == -1 && errno == EFAULT);
        bad = event;
        bad.sigev_signo = pipefd[1];
        CHECK(syscall(SYS_mq_notify, queue, &bad) == -1 && errno == EBADF);
        bad.sigev_signo = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        CHECK(bad.sigev_signo >= 0 && syscall(SYS_mq_notify, queue, &bad) == -1 && errno == EBADF);
        close(bad.sigev_signo);
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            CHECK(syscall(SYS_mq_notify, queue, &event) == -1 && errno == EPERM);
            _exit(0);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child && status == 0);
    }
    CHECK(syscall(SYS_mq_notify, queue, &event) == 0);
    CHECK(syscall(SYS_mq_notify, queue, &event) == -1 && errno == EBUSY);
    memset(data, 0, sizeof data);
    int other = route();
    CHECK(dup2(other, sock) == sock);
    post();
    notification(saved, 1);
    CHECK(!pending(other, 0));
    drain();
    post();
    drain();
    CHECK(!pending(saved, 0));

    for (int i = 0; i < 32; ++i) data[i] = 191 + i;
    event.sigev_signo = saved;
    CHECK(syscall(SYS_mq_notify, queue, &event) == 0);
    CHECK(syscall(SYS_mq_notify, queue, NULL) == 0);
    notification(saved, 2);
    int alias = dup(queue);
    CHECK(alias >= 0 && syscall(SYS_mq_notify, queue, &event) == 0);
    CHECK(close(alias) == 0);
    notification(saved, 2);
    post();
    CHECK(syscall(SYS_mq_notify, queue, &event) == 0);
    CHECK(!pending(saved, 0));
    drain();
    post();
    notification(saved, 1);
    drain();
    if (guest) {
        unsigned char packet[16] = {16};
        CHECK(send(saved, packet, sizeof packet, 0) == -1 && errno == EPERM);
    }
    CHECK(close(sock) == 0 && close(saved) == 0 && close(other) == 0);
}

int main(int argc, char **argv) {
    alarm(24);
    char name[64];
    snprintf(name, sizeof name, "/bv-thread-%d", getpid());
    struct mq_attr attr = {.mq_maxmsg = 3, .mq_msgsize = 16};
    queue = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    CHECK(queue >= 0 && mq_unlink(name) == 0);
    CHECK(pipe2(pipefd, O_CLOEXEC) == 0);
    raw_notifications(argc == 2 && !strcmp(argv[1], "guest"));

    pthread_attr_t attributes;
    CHECK(pthread_attr_init(&attributes) == 0);
    struct sigevent event = {.sigev_notify = SIGEV_THREAD, .sigev_notify_function = callback};
    for (int i = 0; i < 12; ++i) {
        event.sigev_notify_attributes = i % 2 ? &attributes : NULL;
        event.sigev_value.sival_int = 240 + i;
        CHECK(mq_notify(queue, &event) == 0);
        if (i % 3 == 1) {
            CHECK(mq_notify(queue, NULL) == 0);
            CHECK(mq_notify(queue, &event) == 0);
        }
        post();
        CHECK(pending(pipefd[0], 3000));
        int value;
        CHECK(read(pipefd[0], &value, sizeof value) == sizeof value && value == 240 + i);
        drain();
        CHECK(!pending(pipefd[0], 0));
    }
    CHECK(!pthread_attr_destroy(&attributes));
    CHECK(!mq_close(queue));
    puts("POSIX queue thread callbacks passed");
    return 0;
}
