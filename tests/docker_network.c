/* Exercise IP bind and connect on a Docker bridge with no external destinations. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdio.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Verify a carrier through the current descriptor, including aliases
 * and short option lengths. Replacing the number changes identity. */
static void ip_description(int fd, int family, int type) {
    int protocol = type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP;
    int keys[] = {SO_DOMAIN, SO_TYPE, SO_PROTOCOL};
    int values[] = {family, type, protocol};
    for (int i = 0; i < 3; ++i) {
        int result = -1;
        socklen_t n = sizeof(result);
        assert(!getsockopt(fd, SOL_SOCKET, keys[i], &result, &n));
        assert(n == sizeof(result) && result == values[i]);
        n = 1;
        unsigned char prefix[2] = {0, 0xa5};
        assert(!getsockopt(fd, SOL_SOCKET, keys[i], prefix, &n));
        assert(n == 1 && prefix[0] == values[i] && prefix[1] == 0xa5);
        n = 0;
        assert(!getsockopt(fd, SOL_SOCKET, keys[i], NULL, &n) && n == 0);
    }
}

/* Existing sockets can outlive their creator's credentials. Never
 * reuse a mutation worker with the creator's identity for a child. */
static void inherited_socket(void) {
    int client = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    assert(client >= 0);
    int alias = dup(client);
    assert(alias >= 0);
    ip_description(alias, AF_INET, SOCK_DGRAM);
    int ttl = 15;
    assert(!setsockopt(alias, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)));
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        if (!geteuid()) {
            assert(!setgid(456) && !setuid(123));
            assert(geteuid() == 123 && getegid() == 456);
        }
        close(alias);
        ip_description(client, AF_INET, SOCK_DGRAM);
        int value = 18;
        assert(!setsockopt(client, IPPROTO_IP, IP_TTL, &value, sizeof(value)));
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && !status);
    socklen_t n = sizeof(ttl);
    assert(!getsockopt(alias, IPPROTO_IP, IP_TTL, &ttl, &n) && ttl == 18);
    int stream = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP);
    assert(stream >= 0 && dup2(stream, alias) == alias);
    close(stream);
    ip_description(alias, AF_INET, SOCK_STREAM);
    ip_description(client, AF_INET, SOCK_DGRAM);
    close(alias);
    close(client);
}

/* No bind or connect happens here. The host-side check verifies that
 * even these operations ran under a confined address worker. */
static void socket_controls(int family, int type) {
    int client = socket(family, type | SOCK_CLOEXEC, 0);
    if (family == AF_INET6 && client < 0 && errno == EAFNOSUPPORT) return;
    assert(client >= 0);
    int alias = dup(client);
    assert(alias >= 0);
    ip_description(client, family, type);
    ip_description(alias, family, type);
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
static void named_receives(int sender, int reader, const struct sockaddr *target, socklen_t len) {
    char data[8];
    struct sockaddr_storage self = {0}, source;
    socklen_t self_len = sizeof(self);
    assert(!getsockname(sender, (struct sockaddr *)&self, &self_len));
    assert(self_len == len);
    int high = fcntl(reader, F_DUPFD_CLOEXEC, 512);
    assert(high >= 512 && high < 1024);
    for (int i = 0; i < 8; ++i) {
        int fd = (i & 1) ? high : reader;
        int flags = (i & 2) ? MSG_DONTWAIT : 0;
        assert(sendto(sender, "abcd", 4, flags, target, len) == 4);
        socklen_t n = (i & 4) ? 0 : 2;
        memset(&source, 0xA5, sizeof(source));
        assert(recvfrom(fd, data, 1, flags | MSG_TRUNC | MSG_PEEK, (void *)&source, &n) == 4);
        assert(data[0] == 'a' && n == self_len);
        if (!(i & 4)) assert(source.ss_family == target->sa_family);
        assert(((unsigned char *)&source)[(i & 4) ? 0 : 2] == 0xA5);
        n = sizeof(source);
        assert(recvfrom(fd, data, sizeof(data), flags, (void *)&source, &n) == 4);
        assert(n == self_len && !memcmp(data, "abcd", 4) && !memcmp(&source, &self, n));
        assert(recvfrom(fd, data, 1, MSG_DONTWAIT, (void *)&source, &n) == -1 && errno == EAGAIN);
    }
    assert(sendto(sender, "", 0, 0, target, len) == 0);
    socklen_t n = sizeof(source);
    assert(recvfrom(high, data, sizeof(data), 0, (void *)&source, &n) == 0);
    assert(n == self_len && !memcmp(&source, &self, n));
    close(high);
}

static void named_packets(int sender, int reader, const struct sockaddr *target, socklen_t len) {
    char data[8];
    /* A real bridge socket can share a numeric range with a private
     * endpoint. A high alias still uses the same caller-bound sender. */
    int high = fcntl(sender, F_DUPFD_CLOEXEC, 512);
    assert(high >= 512 && high < 1024);
    for (int i = 0; i < 8; ++i) {
        int source = i % 2 ? high : sender;
        int flags = (i & 2) ? MSG_DONTWAIT : 0;
        char value = (char)('a' + i);
        assert(sendto(source, &value, 1, flags, target, len) == 1);
        assert(recv(reader, data, sizeof(data), 0) == 1 && data[0] == value);
    }
    assert(sendto(high, "addr", 4, 0, target, len) == 4);
    assert(recv(reader, data, sizeof(data), 0) == 4 && !memcmp(data, "addr", 4));
    assert(sendto(high, "bad", 3, 0, target, 3) == -1 && errno == EINVAL);
    close(high);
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

/* The guest's TCP write can still raise SIGPIPE unless explicitly
 * suppressed. Keep the source address absent for connected sends. */
static void connected_scalar(int sender, int reader, int kind) {
    unsigned char payload[4097], data[4098];
    for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = (unsigned char)(i * 7 + 17);
    int old = fcntl(reader, F_GETFL);
    assert(old >= 0 && !(old & O_NONBLOCK));
    struct pollfd ready = {.fd=reader, .events=POLLIN};
    int high = fcntl(reader, F_DUPFD_CLOEXEC, 512);
    assert(high >= 512 && high < 1024);
    for (int i = 0; i < 8; ++i) {
        int fd = i < 4 ? reader : high;
        int mode = (i & 1) ? MSG_DONTWAIT : 0;
        if (i == 4) assert(!fcntl(high, F_SETFL, old));
        size_t size = i < 2 ? 73 : sizeof(payload);
        if (i % 4 == 2) assert(!fcntl(reader, F_SETFL, old | O_NONBLOCK));
        assert(recv(reader, data, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        int flags = kind == SOCK_STREAM ? mode | MSG_NOSIGNAL : mode;
        assert(send(sender, payload, size, flags) == (ssize_t)size);
        assert(poll(&ready, 1, 2000) == 1 && ready.revents & POLLIN);
        size_t limit = size - (kind == SOCK_DGRAM && !i);
        memset(data, 0xfd, sizeof(data));
        assert(recv(fd, data, limit, mode) == (ssize_t)limit);
        assert(!!(fcntl(reader, F_GETFL) & O_NONBLOCK) == (i % 4 >= 2));
        assert(!memcmp(data, payload, limit) && data[limit] == 0xfd);
        assert(recv(reader, data, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    }
    close(high);
    assert(!fcntl(reader, F_SETFL, old));
    struct timeval timeout = {.tv_usec=25000};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    assert(recv(reader, data, 1, 0) == -1 && errno == EAGAIN);
    timeout.tv_usec = 0;
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    void *page = mmap(NULL, 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(page != MAP_FAILED);
    assert(send(sender, page, 1, MSG_NOSIGNAL) == -1 && errno == EFAULT);
    assert(recv(reader, data, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    if (kind == SOCK_STREAM) {
        assert(send(sender, payload, 1, 0) == 1);
        assert(poll(&ready, 1, 2000) == 1 && ready.revents & POLLIN);
        assert(recv(reader, page, 1, MSG_DONTWAIT) == -1 && errno == EFAULT);
        assert(recv(reader, data, 1, MSG_DONTWAIT) == 1 && data[0] == payload[0]);
    }
    assert(!munmap(page, 4096));
}

/* The sender transmits a bounded stream prefix. A larger number of
 * guest bytes can remain even when the whole copied prefix fit. */
static void stream_prefix(int sender, int receiver) {
    unsigned char payload[90000], result[65535];
    for (size_t i = 0; i < sizeof(payload); ++i) payload[i] = (unsigned char)(29*i + 13);
    struct iovec vectors[] = {{payload, 64001}, {payload+64001, sizeof(payload)-64001}};
    struct mmsghdr batch[2] = {
        {.msg_hdr={.msg_iov=vectors, .msg_iovlen=2}},
        {.msg_hdr={.msg_iov=vectors, .msg_iovlen=1}, .msg_len=0xbad},
    };
    assert(sendmmsg(sender, batch, 2, MSG_NOSIGNAL) == 1);
    unsigned int n = batch[0].msg_len;
    assert(n > 0 && n <= sizeof(result) && batch[1].msg_len == 0xbad);
    assert(recv(receiver, result, n, MSG_WAITALL) == n && !memcmp(payload, result, n));
    assert(recv(receiver, result, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    vectors[0].iov_len = sizeof(payload);
    batch[0].msg_hdr.msg_iovlen = 1;
    ssize_t sent = sendmsg(sender, &batch[0].msg_hdr, MSG_NOSIGNAL | MSG_DONTWAIT);
    assert(sent > 0 && sent <= (ssize_t)sizeof(result));
    assert(recv(receiver, result, sent, MSG_WAITALL) == sent && !memcmp(payload, result, sent));
    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    assert(bad != MAP_FAILED);
    vectors[1] = (struct iovec){bad, 1};
    vectors[0].iov_len = 65535;
    batch[0].msg_hdr.msg_iovlen = 2;
    /* Faults beyond the first prefix are deferred to a later send. */
    sent = sendmsg(sender, &batch[0].msg_hdr, MSG_NOSIGNAL);
    assert(sent > 0 && sent <= (ssize_t)sizeof(result));
    assert(recv(receiver, result, sent, MSG_WAITALL) == sent && !memcmp(payload, result, sent));
    /* A fault inside the prefix must not submit a truncated packet. */
    vectors[0].iov_len = 12;
    assert(sendmsg(sender, &batch[0].msg_hdr, MSG_NOSIGNAL) == -1 && errno == EFAULT);
    assert(!munmap(bad, 4096));
    assert(recv(receiver, result, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
}

/* Both the first and later headers in mmsg calls can describe a full
 * iovec table. An oversized list must not consume a pending packet. */
static void wide_messages(int sender, int receiver, int kind) {
    struct iovec src[1025] = {0}, dst[1025] = {0};
    unsigned char a[1024], b[2048];
    for (int i = 0; i < 1024; ++i) {
        a[i] = (i * 31 + 71) & 255;
        src[i] = (struct iovec){a+i, 1};
        dst[i] = (struct iovec){b+2*i, 1};
    }
    struct msghdr msg = {.msg_iov = src, .msg_iovlen = 1025};
    assert(sendmsg(sender, &msg, MSG_NOSIGNAL) == -1 && errno == EMSGSIZE);
    msg.msg_iovlen = 1024;
    assert(sendmsg(sender, &msg, MSG_NOSIGNAL) == 1024);
    msg.msg_iov = dst;
    msg.msg_iovlen = 1025;
    assert(recvmsg(receiver, &msg, 0) == -1 && errno == EMSGSIZE);
    msg.msg_iovlen = 1024;
    memset(b, 0x35, sizeof(b));
    assert(recvmsg(receiver, &msg, MSG_WAITALL) == 1024);
    for (int i = 0; i < 1024; ++i) assert(b[2*i] == a[i] && b[2*i+1] == 0x35);
    if (kind != SOCK_DGRAM) return;
    struct mmsghdr out[2] = {
        {.msg_hdr={.msg_iov=src, .msg_iovlen=65}},
        {.msg_hdr={.msg_iov=src, .msg_iovlen=1024}},
    };
    struct mmsghdr in[2] = {
        {.msg_hdr={.msg_iov=dst, .msg_iovlen=65}},
        {.msg_hdr={.msg_iov=dst, .msg_iovlen=1024}},
    };
    memset(b, 0x46, sizeof(b));
    assert(sendmmsg(sender, out, 2, 0) == 2);
    assert(out[0].msg_len == 65 && out[1].msg_len == 1024);
    assert(recvmmsg(receiver, in, 2, 0, NULL) == 2);
    assert(in[0].msg_len == 65 && in[1].msg_len == 1024);
    for (int i = 0; i < 1024; ++i) assert(b[2*i] == a[i] && b[2*i+1] == 0x46);
    out[1].msg_hdr.msg_iovlen = 1025;
    out[1].msg_len = 0x111;
    assert(sendmmsg(sender, out, 2, 0) == 1);
    assert(out[0].msg_len == 65 && out[1].msg_len == 0x111);
    assert(recv(receiver, b, 1, MSG_TRUNC) == 65);
    assert(recv(receiver, b, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
}

/* Verify full-size descriptor tables, sparse output order and the
 * one-datagram boundary while preserving the caller's sentinel bytes. */
static void wide_vectors(int sender, int receiver, int type) {
    struct iovec src[1025], dst[1025];
    unsigned char payload[65420], out[2048], byte;
    for (int i = 0; i < 1024; ++i) {
        payload[i] = (i * 73 + 1) & 255;
        src[i] = (struct iovec){payload + i, 1};
        dst[i] = (struct iovec){out + 2046 - 2*i, 1};
    }
    assert(writev(sender, src, 1025) == -1 && errno == EINVAL);
    assert(readv(receiver, dst, 1025) == -1 && errno == EINVAL);
    int widths[] = {1, 65, 1024};
    for (unsigned int j = 0; j < sizeof(widths)/sizeof(*widths); ++j) {
        int n = widths[j];
        memset(out, 0xA5, sizeof(out));
        assert(writev(sender, src, n) == n);
        assert(readv(receiver, dst, n) == n);
        for (int i = 0; i < 1024; ++i) {
            assert(out[2046 - 2*i] == (i < n ? payload[i] : 0xA5));
            assert(out[2047 - 2*i] == 0xA5);
        }
    }
    if (type != SOCK_DGRAM) return;
    src[1023].iov_base = NULL;
    assert(writev(sender, src, 1024) == -1 && errno == EFAULT);
    assert(recv(receiver, &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    memset(payload + 1024, 0x36, sizeof(payload) - 1024);
    src[1023] = (struct iovec){payload + 1023, sizeof(payload) - 1023};
    assert(writev(sender, src, 1024) == sizeof(payload));
    memset(out, 0xA5, sizeof(out));
    assert(readv(receiver, dst, 1024) == 1024);
    for (int i = 0; i < 1024; ++i) {
        assert(out[2046 - 2*i] == payload[i]);
        assert(out[2047 - 2*i] == 0xA5);
    }
    assert(recv(receiver, &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    /* A final read-only VMA cannot be written by the supervisor. A
     * failed native copy may still consume this one datagram. */
    void *page = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(page != MAP_FAILED);
    dst[64].iov_base = page;
    assert(writev(sender, src, 65) == 65);
    assert(readv(receiver, dst, 65) == -1 && errno == EFAULT);
    assert(!*(const unsigned char *)page);
    assert(recv(receiver, &byte, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(!munmap(page, 4096));
}

static int outgoing_bytes(int fd, unsigned long command) {
    int pair[2] = {-1, 1234};
    assert(!ioctl(fd, command, pair));
    assert(pair[0] >= 0 && pair[1] == 1234);
    return pair[0];
}

static int queued_bytes(int fd) {
    int n = -1;
    assert(!ioctl(fd, FIONREAD, &n));
    return n;
}

/* A scalar read with count zero leaves the entire UDP datagram queued.
 * A successful UDP write with count zero still sends an empty packet. */
static void socket_readwrite(int writer, int reader, int type) {
    unsigned char tx[65535], rx[65536];
    for (size_t i = 0; i < sizeof(tx); ++i) tx[i] = (unsigned char)(i + 1);
    struct pollfd ready = {.fd = reader, .events = POLLIN};
    int old = fcntl(reader, F_GETFL);
    assert(old >= 0 && !fcntl(reader, F_SETFL, old | O_NONBLOCK));
    assert(read(reader, rx, 1) == -1 && errno == EAGAIN);
    assert(write(writer, tx, 37) == 37);
    assert(poll(&ready, 1, 2000) == 1 && ready.revents & POLLIN);
    assert(!read(reader, rx, 0));
    assert(read(reader, rx, 37) == 37 && !memcmp(rx, tx, 37));
    assert(!fcntl(reader, F_SETFL, old));
    assert(write(writer, tx, 61) == 61);
    assert(poll(&ready, 1, 2000) == 1 && ready.revents & POLLIN);
    assert(read(reader, rx, sizeof(rx)) == 61 && !memcmp(rx, tx, 61));
    if (type != SOCK_DGRAM) return;
    assert(!write(writer, tx, 0));
    assert(poll(&ready, 1, 2000) == 1 && ready.revents & POLLIN);
    assert(!read(reader, rx, 1));
    assert(write(writer, tx, sizeof(tx)) == -1 && errno == EMSGSIZE);
    size_t lengths[] = {8193, 16384, 65507};
    for (size_t i = 0; i < sizeof(lengths)/sizeof(lengths[0]); ++i) {
        size_t length = lengths[i];
        size_t limit = i == 0 ? length-1 : length;
        assert(write(writer, tx, length) == (ssize_t)length);
        assert(poll(&ready, 1, 2000) == 1 && ready.revents & POLLIN);
        memset(rx, 0, sizeof(rx));
        assert(read(reader, rx, limit) == (ssize_t)limit);
        assert(!memcmp(tx, rx, limit) && !rx[limit]);
        assert(recv(reader, rx, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    }
    void *bad = mmap(NULL, 4096, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    assert(bad != MAP_FAILED);
    assert(write(writer, bad, 1) == -1 && errno == EFAULT);
    assert(!munmap(bad, 4096));
    assert(recv(reader, rx, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
}

/* A traced IP send can use both an ordinary descriptor and an alias
 * in the virtual range. Exercise explicit and inherited nonblocking mode. */
static void stopped_messages(int writer, int reader) {
    int high = fcntl(writer, F_DUPFD_CLOEXEC, 512);
    assert(high >= 512 && high < 1024);
    int flags = fcntl(writer, F_GETFL);
    assert(flags >= 0);
    int other = fcntl(reader, F_DUPFD_CLOEXEC, 512);
    assert(other >= 512 && other < 1024);
    unsigned char tx[97], rx[128];
    struct iovec parts[] = {{tx, 1}, {tx + 1, 31}, {tx + 32, sizeof(tx) - 32}};
    struct msghdr msg = {.msg_iov = parts, .msg_iovlen = 3};
    for (int i = 0; i < 8; ++i) {
        int inherited = i >= 4;
        assert(!fcntl(high, F_SETFL, flags | (inherited ? O_NONBLOCK : 0)));
        memset(tx, 'a' + i, sizeof(tx));
        int mode = MSG_NOSIGNAL | (inherited ? 0 : MSG_DONTWAIT);
        assert(sendmsg(i % 2 ? high : writer, &msg, mode) == sizeof(tx));
        assert(recv(reader, rx, sizeof(tx), MSG_WAITALL) == sizeof(tx));
        assert(!memcmp(tx, rx, sizeof(tx)));

        /* Check both low and high slots against the very same packet.
         * A single-entry receive must update msg_len only on success. */
        assert(sendmsg(i % 2 ? writer : high, &msg, mode) == sizeof(tx));
        struct pollfd p = {.fd = reader, .events = POLLIN};
        assert(poll(&p, 1, 2000) == 1 && p.revents & POLLIN);
        struct iovec pieces[] = {{rx + 1, 19}, {NULL, 0}, {rx + 20, sizeof(tx) - 19}};
        struct mmsghdr got = {.msg_hdr = {.msg_iov = pieces, .msg_iovlen = 3}, .msg_len = 0xfeed};
        memset(rx, 0xdb, sizeof(rx));
        assert(recvmsg(i % 2 ? reader : other, &got.msg_hdr, MSG_PEEK | MSG_DONTWAIT) == sizeof(tx));
        assert(!memcmp(tx, rx + 1, sizeof(tx)) && rx[0] == 0xdb && rx[98] == 0xdb);
        memset(rx, 0xfa, sizeof(rx));
        assert(recvmmsg(i % 2 ? other : reader, &got, 1, inherited ? MSG_DONTWAIT : 0, NULL) == 1);
        assert(got.msg_len == sizeof(tx) && !memcmp(tx, rx + 1, sizeof(tx)));
        assert(rx[0] == 0xfa && rx[98] == 0xfa);
        got.msg_len = 0xfeed;
        assert(recvmmsg(reader, &got, 1, MSG_DONTWAIT, NULL) == -1 && errno == EAGAIN);
        assert(got.msg_len == 0xfeed);
    }
    close(other);
    msg.msg_iovlen = 1025;
    assert(sendmsg(high, &msg, MSG_DONTWAIT) == -1 && errno == EMSGSIZE);
    assert(recv(reader, rx, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    assert(!fcntl(writer, F_SETFL, flags));
    close(high);
}

/* Both a client alias and an accepted description can write. A bad
 * first buffer must leave the stream untouched for the next call. */
static void stream_vectors(int writer, int reader) {
    unsigned char tx[12289], rx[sizeof(tx)];
    for (size_t i = 0; i < sizeof(tx); ++i) tx[i] = (unsigned char)(i * 23);
    struct iovec parts[] = {{tx, 3072}, {NULL, 0}, {tx + 3072, sizeof(tx) - 3072}};
    struct iovec bad[] = {{NULL, 1}, {tx, 16}};
    assert(writev(writer, bad, 2) == -1 && errno == EFAULT);
    assert(recv(reader, rx, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    for (int vector = 0; vector < 2; ++vector) {
        ssize_t sent = vector ? writev(writer, parts, 3) : write(writer, tx, sizeof(tx));
        assert(sent > 0 && sent <= (ssize_t)sizeof(tx));
        assert(recv(reader, rx, sent, MSG_WAITALL) == sent);
        assert(!memcmp(tx, rx, sent));
        assert(recv(reader, rx, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    }
}

/* The first and last bytes of this scatter lie outside the payload.
 * Aliases share O_NONBLOCK, even if a different fd set it. */
static void socket_vectors(int sender, int receiver, int type) {
    int reader = dup(receiver), writer = dup(sender);
    assert(reader >= 0 && writer >= 0);
    int rf = fcntl(receiver, F_GETFL), wf = fcntl(sender, F_GETFL);
    assert(rf >= 0 && wf >= 0);
    assert(!fcntl(receiver, F_SETFL, rf | O_NONBLOCK));
    assert(!fcntl(sender, F_SETFL, wf | O_NONBLOCK));
    char data[9] = "--------";
    struct iovec in[] = {{data + 1, 3}, {NULL, 0}, {data + 4, 3}};
    struct iovec out[] = {{"ab", 2}, {"cde", 3}, {"f", 1}};
    assert(queued_bytes(receiver) == 0);
    assert(outgoing_bytes(reader, TIOCOUTQ) == 0);
    assert(outgoing_bytes(receiver, TIOCOUTQ) == 0);
    assert(ioctl(reader, TIOCOUTQ, NULL) == -1 && errno == EFAULT);
    if (type == SOCK_STREAM) {
        assert(outgoing_bytes(reader, SIOCOUTQNSD) == 0);
        assert(ioctl(receiver, SIOCOUTQNSD, NULL) == -1 && errno == EFAULT);
    } else {
        int n = -1;
        assert(ioctl(receiver, SIOCOUTQNSD, &n) == -1 && errno == ENOTTY && n == -1);
    }
    assert(readv(reader, in, 3) == -1 && errno == EAGAIN);
    assert(writev(writer, out, 3) == 6);
    struct pollfd wait = {.fd=reader, .events=POLLIN};
    assert(poll(&wait, 1, 2000) == 1 && wait.revents & POLLIN);
    char prefix[3];
    assert(recv(reader, prefix, sizeof(prefix), MSG_PEEK | MSG_DONTWAIT) == 3);
    assert(!memcmp(prefix, "abc", 3));
    assert(ioctl(reader, FIONREAD, NULL) == -1 && errno == EFAULT);
    assert(queued_bytes(reader) == 6);
    assert(readv(reader, in, 3) == 6);
    assert(queued_bytes(receiver) == 0);
    assert(!memcmp(data, "-abcdef-", 8));
    assert(readv(receiver, in, 3) == -1 && errno == EAGAIN);
    if (type == SOCK_DGRAM) {
        /* A fault in the last fragment cannot transmit a prefix. */
        out[2].iov_base = NULL;
        assert(writev(sender, out, 3) == -1 && errno == EFAULT);
        assert(readv(reader, in, 3) == -1 && errno == EAGAIN);
        memset(data, '-', 8);
        out[2].iov_base = "finish";
        out[2].iov_len = 6;
        assert(writev(sender, out, 3) == 11);
        assert(readv(receiver, in, 3) == 6);
        assert(!memcmp(data, "-abcdef-", 8));
        assert(readv(reader, in, 3) == -1 && errno == EAGAIN);
    }
    assert(!fcntl(reader, F_SETFL, rf) && !fcntl(writer, F_SETFL, wf));
    assert(!((rf | wf) & O_NONBLOCK));
    wide_vectors(writer, reader, type);
    wide_messages(writer, reader, type);
    socket_readwrite(writer, reader, type);
    connected_scalar(writer, reader, type);
    stopped_messages(writer, reader);
    if (type == SOCK_STREAM) {
        stream_vectors(writer, reader);
        stream_vectors(reader, writer);
        stream_prefix(writer, reader);
    }
    if (type == SOCK_DGRAM) {
        /* Ready blocking vectors must deliver one packet on a connected
         * alias. A bad final fragment cannot deliver a partial packet. */
        out[2].iov_base = NULL;
        assert(writev(writer, out, 3) == -1 && errno == EFAULT);
        assert(recv(reader, data, 8, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        out[2].iov_base = "f";
        out[2].iov_len = 1;
        for (int i = 0; i < 3; ++i) {
            memset(data, '-', 8);
            assert(writev(i % 2 ? writer : sender, out, 3) == 6);
            wait.revents = 0;
            assert(poll(&wait, 1, 2000) == 1 && wait.revents & POLLIN);
            assert(readv(reader, in, 3) == 6 && !memcmp(data, "-abcdef-", 8));
            assert(recv(receiver, data, 8, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        }
    }
    memset(data, '-', 8);
    assert(send(writer, "ready!", 6, MSG_NOSIGNAL) == 6);
    wait.revents = 0;
    assert(poll(&wait, 1, 2000) == 1 && wait.revents & POLLIN);
    assert(readv(reader, in, 3) == 6 && !memcmp(data, "-ready!-", 8));
    struct timeval timeout = {.tv_usec=25000};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    assert(readv(reader, in, 3) == -1 && errno == EAGAIN);
    timeout.tv_usec = 0;
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    close(reader);
    close(writer);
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
    if (type == SOCK_STREAM) {
        assert(listen(srv, 2) == 0);
        int n = -1;
        assert(ioctl(srv, TIOCOUTQ, &n) == -1 && errno == EINVAL && n == -1);
        assert(ioctl(srv, SIOCOUTQNSD, &n) == -1 && errno == EINVAL && n == -1);
    }
    int alias = dup(client);
    assert(alias >= 0 && connect(alias, (struct sockaddr *)&target, size) == 0);
    close(alias);
    struct sockaddr_storage peer = {0};
    socklen_t length = sizeof(peer);
    assert(getpeername(client, (struct sockaddr *)&peer, &length) == 0);
    assert(length == size && !memcmp(&target, &peer, size));
    if (type == SOCK_DGRAM) {
        named_packets(client, srv, (void *)&target, size);
        named_receives(client, srv, (void *)&target, size);
    }
    assert(send(client, "hello", 5, 0) == 5);
    int receiver = type == SOCK_STREAM ? accept(srv, NULL, NULL) : srv;
    char data[5];
    assert(receiver >= 0 && recv(receiver, data, 5, MSG_WAITALL) == 5);
    assert(!memcmp(data, "hello", 5));
    ip_description(client, family, type);
    ip_description(receiver, family, type);
    socket_vectors(client, receiver, type);
    assert(shutdown(client, SHUT_WR) == 0);
    if (receiver != srv) {
        assert(recv(receiver, data, 1, 0) == 0);
        close(receiver);
    }
    if (type == SOCK_DGRAM) {
        struct iovec parts[] = {{"drop", 4}, {"!", 1}};
        assert(writev(client, parts, 2) == -1 && errno == EPIPE);
        assert(write(client, "!", 1) == -1 && errno == EPIPE);
        assert(recv(srv, data, sizeof(data), MSG_DONTWAIT) == -1 && errno == EAGAIN);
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

/* Read into a low descriptor and an explicit high alias. An empty
 * datagram is still a successful receive. Leave the gap between
 * nonempty slices and both sentinel bytes untouched. */
static ssize_t bridge_read_bytes(int fd, int vector, char *out) {
    struct iovec v[] = {{out + 1, 2}, {NULL, 0}, {out + 4, 5}};
    if (vector) return readv(fd, v, 3);
    return read(fd, out + 1, 7);
}

static void blocking_bytes(int sender, int reader, int datagram) {
    int low = dup(reader), high = fcntl(reader, F_DUPFD_CLOEXEC, 512);
    assert(low >= 0 && low < 512 && high >= 512 && high < 1024);
    int flags = fcntl(reader, F_GETFL);
    assert(flags >= 0 && !(flags & O_NONBLOCK));
    struct timeval limit = {.tv_usec = 20000};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)));
    char out[11] = "----------";
    for (int i = 0; i < 4; ++i) {
        assert(bridge_read_bytes(i & 1 ? high : low, i & 2, out) == -1 && errno == EAGAIN);
        assert(!memcmp(out, "----------", 10));
    }
    limit = (struct timeval){.tv_sec = 2};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)));
    for (int i = 0; i < (datagram ? 8 : 4); ++i) {
        int fd = i & 1 ? high : low, vector = i & 2;
        size_t size = i >= 4 ? 0 : 7;
        memset(out, '-', 10);
        pid_t child = fork();
        assert(child >= 0);
        if (!child) {
            usleep(25000);
            _exit(send(sender, "abcdefg", size, MSG_NOSIGNAL) == (ssize_t)size ? 0 : 1);
        }
        ssize_t n = bridge_read_bytes(fd, vector, out);
        if (n != (ssize_t)size)
            fprintf(stderr, "bridge read round %d type %d fd %d returned %zd errno %d\\n",
                    i, datagram, fd, n, errno);
        assert(n == (ssize_t)size);
        const char *expected = vector ? "-ab-cdefg-" : "-abcdefg--";
        assert(!memcmp(out, size ? expected : "----------", 10));
        int status;
        assert(waitpid(child, &status, 0) == child && !status);
        assert(recv(reader, out, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        assert(fcntl(reader, F_GETFL) == flags);
    }
    limit = (struct timeval){0};
    assert(!setsockopt(high, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit)));
    close(high);
    close(low);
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
    blocking_bytes(peer, reader, 1);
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
    /* A successful receive must survive the sender's SIGCHLD,
     * including a consumed zero-length packet. Reuse both aliases. */
    for (int i = 0; i < 8; ++i) {
        size_t size = i % 3 == 2 ? 0 : sizeof(bytes);
        memset(bytes, 0, sizeof(bytes));
        pid_t child = fork();
        assert(child >= 0);
        if (child == 0) {
            close(reader);
            close(alias);
            usleep(25000);
            memset(bytes, 0x4A, sizeof(bytes));
            _exit(send(peer, bytes, size, 0) == (ssize_t)size ? 0 : 1);
        }
        ssize_t n = recv(i % 2 ? reader : alias, bytes, sizeof(bytes), 0);
        int error = errno;
        if (n != (ssize_t)size)
            fprintf(stderr, "UDP recv round %d returned %zd expected %zu errno %d\n", i, n, size, error);
        assert(n == (ssize_t)size);
        for (size_t j = 0; j < sizeof(bytes); ++j) assert(bytes[j] == (size ? 0x4A : 0));
        int status = 1;
        assert(waitpid(child, &status, 0) == child && !status);
        assert(recv(reader, bytes, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    }
    close(peer);
    assert(!shutdown(reader, SHUT_RD));
    assert(!recv(alias, bytes, sizeof(bytes), 0));
    close(alias);
    close(reader);
}

static void interrupt_message(int sig) {
    (void)sig;
}

/* Fill the receive window completely, including delayed ACKs, then
 * verify timeout, interruption, alias flags and a successful retry.
 * The peer sends as another caller while the first request sleeps. */
static void blocked_messages(int client, int peer, const char *payload, size_t sent, int scalar) {
    struct iovec piece = {(void *)payload, 5};
    struct msghdr msg = {.msg_iov=&piece, .msg_iovlen=1};
    int full = 0;
    for (int i = 0; i < 32; i++) {
        usleep(100000);
        ssize_t n = send(client, payload, 65535, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0) {
            assert(errno == EAGAIN);
            full = 1;
            break;
        }
        assert(n > 0);
        sent += n;
    }
    assert(full);
    int alias = scalar ? fcntl(client, F_DUPFD_CLOEXEC, 512) : dup(client);
    int flags = fcntl(client, F_GETFL);
    assert(alias >= 0 && flags >= 0);
    if (scalar) assert(alias >= 512 && alias < 1024);
    assert(!fcntl(alias, F_SETFL, flags | O_NONBLOCK));
    if (scalar) assert(send(client, payload, 5, MSG_NOSIGNAL) == -1 && errno == EAGAIN);
    else assert(sendmsg(client, &msg, MSG_NOSIGNAL) == -1 && errno == EAGAIN);
    assert(!fcntl(alias, F_SETFL, flags));
    struct timeval timeout = {.tv_usec = 80000};
    assert(!setsockopt(alias, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)));
    struct timespec begin, end;
    assert(!clock_gettime(CLOCK_MONOTONIC, &begin));
    if (scalar) assert(send(alias, payload, 5, MSG_NOSIGNAL) == -1 && errno == EAGAIN);
    else assert(sendmsg(client, &msg, MSG_NOSIGNAL) == -1 && errno == EAGAIN);
    assert(!clock_gettime(CLOCK_MONOTONIC, &end));
    assert((end.tv_sec - begin.tv_sec)*1000000000L + end.tv_nsec - begin.tv_nsec >= 40000000L);
    timeout = (struct timeval){.tv_sec = 4};
    assert(!setsockopt(alias, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)));

    struct sigaction action = {.sa_handler=interrupt_message}, old;
    if (scalar) action.sa_flags = SA_RESTART;
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGALRM, &action, &old));
    ualarm(100000, 0);
    if (scalar) assert(send(client, payload, 5, MSG_NOSIGNAL) == -1 && errno == EINTR);
    else assert(sendmsg(client, &msg, MSG_NOSIGNAL) == -1 && errno == EINTR);
    assert(!sigaction(SIGALRM, &old, NULL));
    alarm(20);

    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        close(alias);
        close(client);
        if (!geteuid()) assert(!setgid(456) && !setuid(123));
        usleep(80000);
        assert(sendmsg(peer, &msg, MSG_NOSIGNAL) == 5);
        char data[4096];
        while (sent) {
            size_t need = sent < sizeof(data) ? sent : sizeof(data);
            ssize_t n = recv(peer, data, need, 0);
            assert(n > 0 && !memcmp(data, payload, (size_t)n));
            sent -= n;
        }
        assert(recv(peer, data, 5, MSG_WAITALL) == 5 && !memcmp(data, "final", 5));
        _exit(0);
    }
    piece.iov_base = "final";
    struct mmsghdr batch = {.msg_hdr=msg, .msg_len=0xfeed};
    if (scalar) assert(send(alias, "final", 5, MSG_NOSIGNAL) == 5);
    else assert(sendmmsg(alias, &batch, 1, MSG_NOSIGNAL) == 1 && batch.msg_len == 5);
    close(alias);
    char marker[5];
    assert(recv(client, marker, sizeof(marker), MSG_WAITALL) == 5 && !memcmp(marker, "ppppp", 5));
    int status;
    assert(waitpid(child, &status, 0) == child && !status);
}

/* A private nonblocking recvmsg must still honor the caller's
 * blocking thresholds. A duplicate may read a short prefix directly. */
static void stream_threshold(int sender, int reader) {
    int alias = dup(reader);
    assert(alias >= 0);
    int threshold = 4;
    struct timeval timeout = {.tv_sec=2};
    assert(!setsockopt(alias, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    assert(!setsockopt(alias, SOL_SOCKET, SO_RCVLOWAT, &threshold, sizeof(threshold)));
    assert(send(sender, "ab", 2, MSG_NOSIGNAL) == 2);
    char data[4] = {0};
    struct iovec items[] = {{data, 1}, {data + 1, 3}};
    struct msghdr header = {.msg_iov=items, .msg_iovlen=2};
    assert(recvmsg(alias, &header, MSG_PEEK | MSG_DONTWAIT) == 2 && !memcmp(data, "ab", 2));
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        usleep(60000);
        assert(send(sender, "cd", 2, MSG_NOSIGNAL) == 2);
        _exit(0);
    }
    struct mmsghdr entry = {.msg_hdr=header};
    assert(recvmmsg(reader, &entry, 1, MSG_PEEK | MSG_WAITALL, NULL) == 1);
    assert(entry.msg_len == 4 && !memcmp(data, "abcd", 4));
    memset(data, 0, sizeof(data));
    assert(recvmsg(alias, &header, 0) == 4 && !memcmp(data, "abcd", 4));
    int status;
    assert(waitpid(child, &status, 0) == child && !status);
    assert(send(sender, "ef", 2, MSG_NOSIGNAL) == 2);
    assert(recv(alias, data, 4, MSG_PEEK | MSG_DONTWAIT) == 2 && !memcmp(data, "ef", 2));
    child = fork();
    assert(child >= 0);
    if (!child) {
        usleep(60000);
        assert(send(sender, "gh", 2, MSG_NOSIGNAL) == 2);
        _exit(0);
    }
    assert(recv(alias, data, 4, MSG_PEEK) == 4 && !memcmp(data, "efgh", 4));
    assert(recv(reader, data, 4, 0) == 4 && !memcmp(data, "efgh", 4));
    assert(waitpid(child, &status, 0) == child && !status);
    threshold = 1;
    timeout.tv_sec = 0;
    assert(!setsockopt(alias, SOL_SOCKET, SO_RCVLOWAT, &threshold, sizeof(threshold)));
    assert(!setsockopt(alias, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    close(alias);
}

static volatile sig_atomic_t receive_signals;

static void record_receive(int sig) {
    if (sig == SIGUSR1) receive_signals++;
}

/* Signal only after the last byte is visible in the second vector.
 * The task cannot retry an already consumed prefix after the signal. */
static void interrupt_receive(int writer, int reader) {
    char *data = mmap(NULL, 8, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    assert(data != MAP_FAILED);
    struct sigaction saved, action = {.sa_handler = record_receive};
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGUSR1, &action, &saved));
    struct iovec items[] = {{data, 2}, {data + 2, 6}};
    struct msghdr msg = {.msg_iov=items, .msg_iovlen=2};
    assert(send(writer, "abc", 3, MSG_NOSIGNAL) == 3);
    pid_t parent = getpid(), child = fork();
    assert(child >= 0);
    if (!child) {
        for (int i = 0; i < 2000 && ((volatile char *)data)[2] != 'c'; i++) usleep(1000);
        assert(data[2] == 'c' && !kill(parent, SIGUSR1));
        _exit(0);
    }
    assert(recvmsg(reader, &msg, MSG_WAITALL) == 3 && !memcmp(data, "abc", 3));
    int status;
    assert(waitpid(child, &status, 0) == child && !status);
    assert(receive_signals == 1);
    assert(recv(reader, data, 8, MSG_DONTWAIT) < 0 && errno == EAGAIN);
    assert(!sigaction(SIGUSR1, &saved, NULL));

    /* A timeout on this open description keeps SA_RESTART from
     * extending an empty receive after delivery of a caught signal. */
    struct timeval timeout = {.tv_sec = 2};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    action.sa_handler = interrupt_message;
    action.sa_flags = SA_RESTART;
    assert(!sigaction(SIGALRM, &action, &saved));
    ualarm(150000, 0);
    assert(recvmsg(reader, &msg, MSG_WAITALL) == -1 && errno == EINTR);
    assert(!sigaction(SIGALRM, &saved, NULL));
    alarm(20);
    timeout = (struct timeval){0};
    assert(!setsockopt(reader, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)));
    assert(!munmap(data, 8));
}

static volatile sig_atomic_t pipe_signals;

static void record_pipe(int sig) {
    if (sig == SIGPIPE) pipe_signals++;
}

/* A short stream write must leave the next vector untouched. Keep
 * buffers small and drain only after the writer shuts down. */
static void stream_messages(void) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    int client = socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0 && client >= 0);
    int small = 4096;
    assert(!setsockopt(listener, SOL_SOCKET, SO_RCVBUF, &small, sizeof(small)));
    assert(!setsockopt(client, SOL_SOCKET, SO_SNDBUF, &small, sizeof(small)));
    struct sockaddr_in dst = {.sin_family=AF_INET, .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t n = sizeof(dst);
    assert(!bind(listener, (void *)&dst, n));
    assert(!getsockname(listener, (void *)&dst, &n) && !listen(listener, 1));
    assert(!connect(client, (void *)&dst, n));
    int peer = accept(listener, NULL, NULL);
    assert(peer >= 0);
    close(listener);
    blocking_bytes(client, peer, 0);
    stream_threshold(client, peer);
    interrupt_receive(client, peer);
    struct iovec pieces[2] = {{"he", 2}, {"llo", 3}};
    struct msghdr message = {.msg_iov=pieces, .msg_iovlen=2};
    assert(sendmsg(client, &message, MSG_NOSIGNAL) == 5);
    char data[4096] = {0};
    assert(recv(peer, data, 1, MSG_TRUNC | MSG_PEEK) == 1 && !data[0]);
    assert(recv(peer, data, 1, MSG_TRUNC) == 1 && !data[0]);
    assert(recv(peer, data, 4, MSG_WAITALL) == 4 && !memcmp(data, "ello", 4));
    struct mmsghdr pair[2] = {{.msg_hdr=message}, {.msg_hdr=message}};
    pair[1].msg_hdr.msg_iov = NULL;
    assert(sendmmsg(client, pair, 2, MSG_NOSIGNAL) == 1 && pair[0].msg_len == 5);
    assert(recv(peer, data, 5, MSG_WAITALL) == 5 && !memcmp(data, "hello", 5));

    static char payload[65535];
    memset(payload, 'p', sizeof(payload));
    struct iovec body = {payload, sizeof(payload)};
    struct msghdr packet = {.msg_iov=&body, .msg_iovlen=1};
    size_t sent = 0;
    int partial = 0, blocked = 0;
    for (int i = 0; i < 64; ++i) {
        struct mmsghdr batch[2] = {{.msg_hdr=packet}, {.msg_hdr=packet, .msg_len=0xfeed}};
        int count = sendmmsg(client, batch, 2, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (count < 0) {
            assert(errno == EAGAIN);
            blocked = 1;
            break;
        }
        assert(count == 1 || count == 2);
        for (int j = 0; j < count; ++j) {
            assert(batch[j].msg_len && batch[j].msg_len <= sizeof(payload));
            sent += batch[j].msg_len;
            if (batch[j].msg_len != sizeof(payload)) {
                assert(j + 1 == count);
                if (!j) assert(batch[1].msg_len == 0xfeed);
                partial = 1;
            }
        }
    }
    assert(partial && blocked && sent > 0);
    int pending = outgoing_bytes(client, TIOCOUTQ);
    int unsent = outgoing_bytes(client, SIOCOUTQNSD);
    assert(pending > 0 && pending >= unsent && (size_t)pending <= sent);
    blocked_messages(client, peer, payload, sent, 0);
    /* Fill the connection again for scalar send on a high alias.
     * The peer drains the old bytes after changing credentials. */
    blocked_messages(client, peer, payload, 0, 1);
    assert(!shutdown(client, SHUT_WR));
    assert(!recv(peer, data, sizeof(data), 0));
    struct sigaction action = {.sa_handler=record_pipe}, old;
    sigemptyset(&action.sa_mask);
    assert(!sigaction(SIGPIPE, &action, &old));
    assert(sendmsg(client, &message, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    assert(sendmmsg(client, pair, 2, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    assert(send(client, "x", 1, MSG_NOSIGNAL) == -1 && errno == EPIPE);
    assert(!pipe_signals);
    assert(send(client, "x", 1, 0) == -1 && errno == EPIPE);
    assert(pipe_signals == 1);
    assert(write(client, "x", 1) == -1 && errno == EPIPE);
    assert(pipe_signals == 2);
    sigset_t pipe_mask, before;
    sigemptyset(&pipe_mask);
    sigaddset(&pipe_mask, SIGPIPE);
    assert(!sigprocmask(SIG_BLOCK, &pipe_mask, &before));
    struct iovec broken[] = {{"x", 1}, {"y", 1}};
    assert(writev(client, broken, 2) == -1 && errno == EPIPE);
    struct timespec immediate = {0};
    assert(sigtimedwait(&pipe_mask, NULL, &immediate) == SIGPIPE);
    assert(sigtimedwait(&pipe_mask, NULL, &immediate) == -1 && errno == EAGAIN);
    assert(!sigprocmask(SIG_SETMASK, &before, NULL) && pipe_signals == 2);
    assert(!sigaction(SIGPIPE, &old, NULL));
    close(client);
    close(peer);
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
    if (!hold) {
        inherited_socket();
        stream_messages();
        bridge_datagrams();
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
