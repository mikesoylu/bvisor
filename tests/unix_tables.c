// Connection credentials expose which task sent each message. A table
// shared with a separate process needs the worker. Tracking only a
// particular slot would miss the peer's ability to replace that slot.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(x) do { if (!(x)) { dprintf(2, "Unix table %d: %s (errno %d)\n", __LINE__, #x, errno); _exit(1); } } while (0)

static char *program, *mode;

static pid_t sender(int vector) {
    int pair[2], on = 1;
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) == 0);
    CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
    char body[] = "a.b", received[2] = {0};
    struct iovec parts[] = { {body, 1}, {body + 2, 1} };
    int count = vector ? 2 : 1;
    struct msghdr msg = { .msg_iov = parts, .msg_iovlen = count };
    CHECK(sendmsg(pair[0], &msg, vector ? 0 : MSG_NOSIGNAL) == count);
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(struct ucred))]; } c;
    msg.msg_control = c.bytes;
    msg.msg_controllen = sizeof(c.bytes);
    parts[0] = (struct iovec){received, sizeof(received)};
    msg.msg_iovlen = 1;
    CHECK(recvmsg(pair[1], &msg, MSG_DONTWAIT) == count && !memcmp(received, "ab", count));
    struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
    CHECK(h && h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_CREDENTIALS);
    CHECK(h->cmsg_len == CMSG_LEN(sizeof(struct ucred)) && !CMSG_NXTHDR(&msg, h));
    struct ucred ids;
    memcpy(&ids, CMSG_DATA(h), sizeof(ids));
    CHECK(ids.uid == getuid() && ids.gid == getgid());
    CHECK(!close(pair[0]) && !close(pair[1]));
    return ids.pid;
}

static void verify_sender(int sole, int vector) {
    pid_t expected = !strcmp(mode, "native") || (sole && !strcmp(mode, "trace")) ? getpid() : 0;
    for (int i = 0;; ++i) {
        pid_t pid = sender(vector);
        if (pid == expected) return;
        // A delayed exit can briefly retain a dead member. There is
        // never a grace period for a table with a live sharer.
        CHECK(pid == 0 && expected == getpid() && i < 100);
        usleep(1000);
    }
}

static void verify(int sole) {
    verify_sender(sole, 0);
}

enum action { HOLD, REFUSED, UNSHARE, RANGE, CLOEXEC_RANGE, EXEC };
struct peer { int ready[2], done[2], marker; pid_t pid; };

static void read_event(int fd) {
    struct pollfd f = { .fd = fd, .events = POLLIN };
    char byte;
    CHECK(poll(&f, 1, 3000) == 1);
    CHECK(read(fd, &byte, 1) == 1 && byte == 'x');
}

static void wait_done(int ready, int done) {
    CHECK(write(ready, "x", 1) == 1);
    read_event(done);
    _exit(0);
}

static int share_memory(void *data) {
    struct peer *p = data;
    wait_done(p->ready[1], p->done[0]);
    return 0;
}

static void check_memory_peer(void) {
    // Separate descriptor tables do not imply separate address spaces.
    static char stack[65536] __attribute__((aligned(16)));
    struct peer p;
    CHECK(!pipe(p.ready) && !pipe(p.done));
    verify_sender(1, 1);
    p.pid = clone(share_memory, stack + sizeof(stack), CLONE_VM | SIGCHLD, &p);
    CHECK(p.pid > 0);
    read_event(p.ready[0]);
    verify(1);
    verify_sender(0, 1);
    CHECK(write(p.done[1], "x", 1) == 1);
    int status;
    CHECK(waitpid(p.pid, &status, 0) == p.pid && status == 0);
    for (int i = 0; i < 2; ++i) CHECK(!close(p.ready[i]) && !close(p.done[i]));
    verify_sender(1, 1);
}

static void *replace(void *data) {
    struct peer *p = data;
    char ready[20], done[20];
    snprintf(ready, sizeof(ready), "%d", p->ready[1]);
    snprintf(done, sizeof(done), "%d", p->done[0]);
    char *args[] = { program, mode, ready, done, NULL };
    execv(program, args);
    _exit(1);
}

static struct peer launch(enum action op) {
    struct peer p;
    CHECK(!pipe(p.ready) && !pipe(p.done));
    p.marker = fcntl(p.ready[0], F_DUPFD, 80);
    CHECK(p.marker >= 80);
    p.pid = syscall(SYS_clone, CLONE_FILES | SIGCHLD, NULL, NULL, NULL, 0);
    CHECK(p.pid >= 0);
    if (!p.pid) {
        verify(0);
        if (op == REFUSED) {
            CHECK(syscall(SYS_close_range, p.marker + 1, p.marker, CLOSE_RANGE_UNSHARE) == -1 && errno == EINVAL);
            CHECK(!unshare(CLONE_FS));
            verify(0);
        } else if (op == UNSHARE) {
            CHECK(!unshare(CLONE_FILES));
            CHECK(!close(p.marker));
            verify(1);
        } else if (op == RANGE || op == CLOEXEC_RANGE) {
            int flags = CLOSE_RANGE_UNSHARE | (op == RANGE ? 0 : CLOSE_RANGE_CLOEXEC);
            CHECK(!syscall(SYS_close_range, p.marker, p.marker, flags));
            if (op == RANGE) CHECK(fcntl(p.marker, F_GETFD) == -1 && errno == EBADF);
            else CHECK(fcntl(p.marker, F_GETFD) == FD_CLOEXEC);
            verify(1);
        } else if (op == EXEC) {
            pthread_t thread;
            CHECK(!pthread_create(&thread, NULL, replace, &p));
            for (;;) pause();
        }
        wait_done(p.ready[1], p.done[0]);
    }
    read_event(p.ready[0]);
    CHECK(fcntl(p.marker, F_GETFD) == 0);
    return p;
}

static void finish(struct peer p) {
    CHECK(write(p.done[1], "x", 1) == 1);
    int status;
    CHECK(waitpid(p.pid, &status, 0) == p.pid && status == 0);
    CHECK(!close(p.marker));
    for (int i = 0; i < 2; ++i) CHECK(!close(p.ready[i]) && !close(p.done[i]));
}

int main(int argc, char **argv) {
    CHECK(argc == 2 || argc == 4);
    program = argv[0];
    mode = argv[1];
    verify(1);
    if (argc == 4) wait_done(atoi(argv[2]), atoi(argv[3]));
    check_memory_peer();
    struct peer a = launch(HOLD);
    struct peer b = launch(REFUSED);
    verify(0);
    finish(a);
    verify(0);
    finish(b);
    verify(1);
    for (enum action op = UNSHARE; op <= EXEC; ++op) {
        struct peer holder = launch(HOLD);
        struct peer other = launch(op);
        verify(0);
        finish(holder);
        verify(1);
        finish(other);
        verify(1);
    }
    return 0;
}
