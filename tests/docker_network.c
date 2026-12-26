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
#include <sys/socket.h>
#include <sys/stat.h>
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
    close(alias);
    close(client);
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
