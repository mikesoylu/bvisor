/* Exercise IP bind and connect on a Docker bridge with no external destinations. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* No bind or connect happens here. The host-side check verifies that
 * even these operations ran under a confined address worker. */
static void socket_controls(int family, int type) {
    int client = socket(family, type | SOCK_CLOEXEC, 0);
    if (family == AF_INET6 && client < 0 && errno == EAFNOSUPPORT) return;
    assert(client >= 0);
    int alias = dup(client);
    assert(alias >= 0);
    int v = 1;
    assert(setsockopt(client, SOL_SOCKET, SO_REUSEADDR, &v, sizeof(v)) == 0);
    int level = family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6;
    int option = family == AF_INET ? IP_TTL : IPV6_UNICAST_HOPS;
    v = 37;
    assert(setsockopt(alias, level, option, &v, sizeof(v)) == 0);
    v = 0;
    socklen_t len = sizeof(v);
    assert(getsockopt(client, level, option, &v, &len) == 0 && len == sizeof(v) && v == 37);
    v = 256;
    assert(setsockopt(client, level, option, &v, sizeof(v)) == -1 && errno == EINVAL);
    struct timeval timeout = {.tv_sec = 3};
    assert(setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0);
    struct linger linger = {.l_onoff = 0, .l_linger = 0};
    assert(setsockopt(alias, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
    if (type == SOCK_STREAM) {
        v = 1;
        assert(setsockopt(alias, IPPROTO_TCP, TCP_NODELAY, &v, 4) == 0);
        assert(setsockopt(client, IPPROTO_TCP, TCP_NODELAY, &v, 1) == -1 && errno == EINVAL);
        v = 0;
        assert(getsockopt(client, IPPROTO_TCP, TCP_NODELAY, &v, &len) == 0 && v == 1);
        unsigned char info[512];
        memset(info, 0xA5, sizeof(info));
        len = sizeof(info);
        assert(getsockopt(client, IPPROTO_TCP, TCP_INFO, info, &len) == 0);
        assert(info[0] == TCP_CLOSE && len >= sizeof(struct tcp_info) && len < sizeof(info));
        assert(info[len] == 0xA5);
        len = 1;
        info[1] = 0xA5;
        assert(getsockopt(client, IPPROTO_TCP, TCP_INFO, info, &len) == 0);
        assert(info[0] == TCP_CLOSE && len == 1 && info[1] == 0xA5);
    }
    if (type == SOCK_DGRAM) {
        /* No bind or connect yet. A missing destination must still
         * reach the credential-bound sender and report its error. */
        struct iovec v = {"probe", 5};
        struct msghdr msg = {.msg_iov=&v, .msg_iovlen=1};
        assert(sendmsg(alias, &msg, 0) == -1 && errno == EDESTADDRREQ);
    }
    close(alias);
    close(client);
}

/* Exercise a named send, scatter/gather, a two-message batch and an
 * empty datagram. The receiver never depends on a public network. */
static void named_packets(int sender, int reader, const struct sockaddr *target, socklen_t len) {
    char data[8];
    assert(sendto(sender, "", 0, 0, target, len) == 0);
    assert(recv(reader, data, sizeof(data), 0) == 0);
    struct iovec vec[] = {{"one", 3}, {"-two", 4}};
    struct msghdr msg = {.msg_name=(void *)target, .msg_namelen=len, .msg_iov=vec, .msg_iovlen=2};
    assert(sendmsg(sender, &msg, 0) == 7);
    assert(recv(reader, data, sizeof(data), 0) == 7 && !memcmp(data, "one-two", 7));
    struct mmsghdr batch[] = {{.msg_hdr=msg}, {.msg_hdr=msg}};
    batch[1].msg_hdr.msg_name = NULL;
    batch[1].msg_hdr.msg_namelen = 0;
    batch[1].msg_hdr.msg_iovlen = 1;
    assert(sendmmsg(sender, batch, 2, MSG_DONTWAIT) == 2);
    assert(batch[0].msg_len == 7 && batch[1].msg_len == 3);
    assert(recv(reader, data, sizeof(data), 0) == 7 && !memcmp(data, "one-two", 7));
    assert(recv(reader, data, sizeof(data), 0) == 3 && !memcmp(data, "one", 3));

    char bytes[64], received[64];
    struct iovec segments[64];
    for (int i = 0; i < 64; ++i) {
        bytes[i] = (char)i;
        segments[i] = (struct iovec){bytes + i, 1};
    }
    msg.msg_iov = segments;
    msg.msg_iovlen = 64;
    assert(sendmsg(sender, &msg, 0) == 64);
    assert(recv(reader, received, sizeof(received), 0) == 64 && !memcmp(received, bytes, 64));
    segments[31].iov_base = NULL;
    assert(sendmsg(sender, &msg, 0) == -1 && errno == EFAULT);

    /* The name must be checked even when a payload page fails. */
    void *guard = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(guard != MAP_FAILED);
    segments[31].iov_base = guard;
    assert(sendmsg(sender, &msg, 0) == -1 && errno == EFAULT);
    msg.msg_namelen = 3;
    assert(sendmsg(sender, &msg, 0) == -1 && errno == EINVAL);
    msg.msg_namelen = len;
    msg.msg_name = guard;
    assert(sendmsg(sender, &msg, 0) == -1 && errno == EFAULT);
    assert(munmap(guard, 4096) == 0);

    /* A padded destination and payload can exceed the gather limit
     * together even when the datagram fits. */
    struct sockaddr_storage padded = {0};
    memcpy(&padded, target, len);
    char large[65420], copy[65420];
    memset(large, 0xA5, sizeof(large));
    large[0] = 0x11;
    large[sizeof(large) - 1] = 0x33;
    assert(sendto(sender, large, sizeof(large), 0, (void *)&padded, sizeof(padded)) == sizeof(large));
    assert(recv(reader, copy, sizeof(copy), 0) == sizeof(copy) && !memcmp(copy, large, sizeof(copy)));
    assert(recv(reader, data, sizeof(data), MSG_DONTWAIT) == -1 && errno == EAGAIN);
}

static void local_exchange(int family, int type) {
    struct sockaddr_storage target = {0};
    socklen_t size;
    if (family == AF_INET) {
        struct sockaddr_in *ip = (struct sockaddr_in *)&target;
        ip->sin_family = AF_INET;
        ip->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        size = sizeof(*ip);
    } else {
        struct sockaddr_in6 *ip = (struct sockaddr_in6 *)&target;
        ip->sin6_family = AF_INET6;
        ip->sin6_addr = in6addr_loopback;
        size = sizeof(*ip);
    }
    int srv = socket(family, type | SOCK_CLOEXEC, 0);
    if (family == AF_INET6 && srv < 0 && errno == EAFNOSUPPORT) return;
    assert(srv >= 0);
    int client = socket(family, type | SOCK_CLOEXEC, 0);
    assert(client >= 0);
    if (bind(srv, (struct sockaddr *)&target, size) < 0) {
        /* Docker may disable IPv6 in the bridge namespace. */
        assert(family == AF_INET6 && errno == EADDRNOTAVAIL);
        close(client);
        close(srv);
        return;
    }
    assert(getsockname(srv, (struct sockaddr *)&target, &size) == 0);
    int duplicate = socket(family, type, 0);
    assert(duplicate >= 0);
    assert(bind(duplicate, (struct sockaddr *)&target, size) == -1 && errno == EADDRINUSE);
    close(duplicate);
    if (type == SOCK_STREAM) assert(listen(srv, 2) == 0);
    int alias = dup(client);
    assert(alias >= 0 && connect(alias, (struct sockaddr *)&target, size) == 0);
    close(alias);
    struct sockaddr_storage peer = {0};
    socklen_t length = sizeof(peer);
    assert(getpeername(client, (struct sockaddr *)&peer, &length) == 0);
    assert(length == size && !memcmp(&target, &peer, size));
    if (type == SOCK_DGRAM) named_packets(client, srv, (void *)&target, size);
    assert(send(client, "hello", 5, 0) == 5);
    int receiver = type == SOCK_STREAM ? accept(srv, NULL, NULL) : srv;
    char data[5];
    assert(receiver >= 0 && recv(receiver, data, 5, MSG_WAITALL) == 5);
    assert(!memcmp(data, "hello", 5));
    assert(shutdown(client, SHUT_WR) == 0);
    if (receiver != srv) {
        assert(recv(receiver, data, 1, 0) == 0);
        close(receiver);
    }
    if (type == SOCK_DGRAM) {
        struct sockaddr reset = {.sa_family = AF_UNSPEC};
        assert(connect(client, &reset, sizeof(reset)) == 0);
        assert(getpeername(client, (struct sockaddr *)&peer, &length) == -1 && errno == ENOTCONN);
    }
    close(client);
    if (type == SOCK_STREAM) {
        /* Repeat with nonblocking clients through the cached worker. */
        for (int i = 0; i < 3; ++i) {
            int fd = socket(family, type | SOCK_NONBLOCK, 0);
            assert(fd >= 0);
            int rc = connect(fd, (struct sockaddr *)&target, size);
            assert(!rc || (rc == -1 && errno == EINPROGRESS));
            struct pollfd event = { .fd = fd, .events = POLLOUT };
            assert(poll(&event, 1, 2000) == 1 && (event.revents & POLLOUT));
            int error = -1;
            socklen_t len = sizeof(error);
            assert(getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) == 0 && !error);
            int child = accept(srv, NULL, NULL);
            assert(child >= 0);
            close(child);
            close(fd);
        }
    }
    close(srv);
}

/* A connected datagram receive carries no peer pointer. Exercise both
 * immediate and blocked deliveries while another descriptor stays open. */
static void bridge_datagrams(void) {
    int reader = socket(AF_INET, SOCK_DGRAM, 0);
    int peer = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family=AF_INET, .sin_addr={htonl(INADDR_LOOPBACK)}};
    int sockets[] = {reader, peer};
    struct sockaddr_in pair[2];
    for (size_t i = 0; i < 2; ++i) {
        socklen_t n = sizeof(pair[i]);
        assert(sockets[i] >= 0 && !bind(sockets[i], (void *)&addr, sizeof(addr)));
        assert(!getsockname(sockets[i], (void *)&pair[i], &n) && n == sizeof(addr));
    }
    assert(!connect(peer, (void *)&pair[0], sizeof(addr)));
    assert(!connect(reader, (void *)&pair[1], sizeof(addr)));
    int alias = dup(reader);
    assert(alias >= 0);
    char bytes[8192];
    assert(recv(alias, bytes, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(send(peer, "response", 8, 0) == 8);
    assert(recv(alias, bytes, 2, MSG_TRUNC | MSG_PEEK) == 8 && !memcmp(bytes, "re", 2));
    assert(recv(reader, bytes, sizeof(bytes), 0) == 8 && !memcmp(bytes, "response", 8));
    assert(!send(peer, "", 0, 0));
    assert(!recv(alias, bytes, 1, 0));
    assert(recv(reader, bytes, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    struct timeval timeout = {.tv_usec = 20000};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    assert(recv(alias, bytes, sizeof(bytes), 0) == -1 && errno == EAGAIN);
    timeout = (struct timeval){.tv_sec = 2};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        close(reader);
        close(alias);
        usleep(25000);
        memset(bytes, 0x4A, sizeof(bytes));
        _exit(send(peer, bytes, sizeof(bytes), 0) == sizeof(bytes) ? 0 : 1);
    }
    close(peer);
    assert(recv(alias, bytes, sizeof(bytes), 0) == sizeof(bytes));
    for (size_t i = 0; i < sizeof(bytes); ++i) assert(bytes[i] == 0x4A);
    int status = 1;
    assert(waitpid(child, &status, 0) == child && !status);
    assert(!shutdown(reader, SHUT_RD));
    assert(!recv(alias, bytes, sizeof(bytes), 0));
    close(alias);
    close(reader);
}

int main(int argc, char **argv) {
    alarm(20);
    int hold = argc == 2 && !strcmp(argv[1], "hold");
    for (int family = AF_INET; family <= AF_INET6; family += AF_INET6 - AF_INET) {
        socket_controls(family, SOCK_STREAM);
        socket_controls(family, SOCK_DGRAM);
        if (!hold) {
            local_exchange(family, SOCK_STREAM);
            local_exchange(family, SOCK_DGRAM);
        }
    }
    if (!hold) bridge_datagrams();
    puts("Docker socket checks passed");
    if (hold) {
        int fd = open("/tmp/addresses-ready", O_WRONLY | O_CREAT | O_EXCL, 0600);
        assert(fd >= 0);
        close(fd);
        alarm(0);
        sleep(90);
    }
    return 0;
}
