// Runs in an offline Docker guest. The creator, owner, group member and
// unrelated user are different identities of the same process.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <mqueue.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/inotify.h>
#include <sys/mman.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/sem.h>
#include <sys/select.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

// A failed check must end the guest even when it is PID 1.
#define CHECK(condition) do { \
    if (!(condition)) { \
        dprintf(2, "credentials.c %d failed %s (errno %d)\n", __LINE__, #condition, errno); \
        _exit(1); \
    } \
} while (0)

static void identity(uid_t real, uid_t effective, gid_t group, gid_t egid) {
    uid_t r, e, s;
    gid_t gr, ge, gs;
    CHECK(getresuid(&r, &e, &s) == 0);
    CHECK(r == real && e == effective && s == real);
    CHECK(getuid() == r && geteuid() == e);
    CHECK(getresgid(&gr, &ge, &gs) == 0);
    CHECK(gr == group && ge == egid && gs == group);
    CHECK(getgid() == gr && getegid() == ge);
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[2];
    CHECK(syscall(SYS_capget, &h, caps) == 0);
    if (e) CHECK(caps[0].effective == 0 && caps[1].effective == 0);
    else CHECK(caps[0].effective & (1u << CAP_SETUID));
    h.pid = getpid();
    h.version = _LINUX_CAPABILITY_VERSION_1;
    struct __user_cap_data_struct low;
    CHECK(syscall(SYS_capget, &h, &low) == 0);
    CHECK(caps[0].effective == low.effective && caps[0].permitted == low.permitted);
}

static void change(uid_t user, gid_t group, int keep_groups) {
    CHECK(seteuid(0) == 0);
    if (!keep_groups) CHECK(setgroups(0, NULL) == 0);
    CHECK(setegid(group) == 0);
    CHECK(seteuid(user) == 0);
    identity(0, user, 0, group);
}

static void test_shm_pids(void) {
    struct shminfo limits = {0};
    CHECK(shmctl(0, IPC_INFO, (struct shmid_ds *)&limits) >= 0);
    CHECK(limits.shmmni > 0 && limits.shmmni <= 256);
    int id = shmget(IPC_PRIVATE, 4096, 0600);
    CHECK(id >= 0);
    struct shmid_ds ds;
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_cpid == getpid() && ds.shm_lpid == 0);
    void *addr = shmat(id, NULL, 0);
    CHECK(addr != (void *)-1);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) _exit(0);
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_nattch == 1);
    CHECK(ds.shm_cpid == getpid() && ds.shm_lpid == child);
    CHECK(shmdt(addr) == 0 && shmctl(id, IPC_RMID, NULL) == 0);
}

// A connected socket preserves its original peer's supplementary
// groups across changes to the peer's identity and process exit.
enum first_peer_query { LIVE_CREDENTIALS, LIVE_NAME, WAITABLE_GROUPS, REAPED_GROUPS };

static void test_reaped_peer(enum first_peer_query first) {
    int listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(listener >= 0);
    struct sockaddr_un address = { .sun_family = AF_UNIX };
    snprintf(address.sun_path + 1, sizeof(address.sun_path) - 1, "group-peer-%d-%d", (int)getpid(), first);
    CHECK(bind(listener, (struct sockaddr *)&address, sizeof(address)) == 0);
    CHECK(listen(listener, 1) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        gid_t ids[] = {901, 451, 451};
        CHECK(setgroups(3, ids) == 0);
        change(123, 456, 1);
        int client = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(client >= 0 && connect(client, (struct sockaddr *)&address, sizeof(address)) == 0);
        change(124, 457, 0);
        char byte;
        CHECK(read(client, &byte, 1) == 1 && byte == 'x');
        _exit(0);
    }
    int server = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
    CHECK(server >= 0 && close(listener) == 0);
    struct ucred peer;
    socklen_t size;
    if (first == LIVE_CREDENTIALS) {
        size = sizeof(peer);
        CHECK(getsockopt(server, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0);
        CHECK(size == sizeof(peer) && peer.pid == child && peer.uid == 123 && peer.gid == 456);
    } else if (first == LIVE_NAME) {
        size = sizeof(address);
        CHECK(getpeername(server, (struct sockaddr *)&address, &size) == 0);
        CHECK(size == sizeof(sa_family_t) && address.sun_family == AF_UNIX);
    }
    int alias = dup(server);
    CHECK(alias >= 0 && write(server, "x", 1) == 1 && close(server) == 0);
    gid_t groups[4] = {0, 0, 0, 222};
    if (first == WAITABLE_GROUPS) {
        siginfo_t info = {0};
        CHECK(waitid(P_PID, child, &info, WEXITED | WNOWAIT) == 0 && info.si_pid == child);
        size = sizeof(gid_t);
        CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == -1 && errno == ERANGE);
        CHECK(size == 3 * sizeof(gid_t) && groups[0] == 0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    if (first == REAPED_GROUPS) {
        size = sizeof(gid_t);
        CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == -1 && errno == ERANGE);
        CHECK(size == 3 * sizeof(gid_t) && groups[0] == 0 && groups[3] == 222);
    }
    size = sizeof(peer);
    CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0);
    CHECK(size == sizeof(peer) && peer.pid == child && peer.uid == 123 && peer.gid == 456);
    size = sizeof(groups);
    CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == 0);
    CHECK(size == 3 * sizeof(gid_t) && groups[0] == 451 && groups[1] == 451 &&
          groups[2] == 901 && groups[3] == 222);
    CHECK(close(alias) == 0);
}

static void test_peer_credentials(void) {
    int root = geteuid() == 0;
    static gid_t groups[65536], expected[65536];
    if (root) {
        for (int i = 0; i < 65536; i++) groups[i] = 65535 - i;
        CHECK(setgroups(65536, groups) == 0);
        change(123, 456, 1);
    }
    int n = getgroups(65536, expected);
    CHECK(n >= 0 && (!root || n == 65536));
    int fds[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0);
    if (root) change(124, 457, 0);
    int alias = dup(fds[0]);
    CHECK(alias >= 0 && close(fds[0]) == 0);
    struct ucred peer;
    socklen_t size = sizeof(peer);
    CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERCRED, &peer, &size) == 0);
    CHECK(size == sizeof(peer) && peer.pid == getpid() && peer.uid == 123 && peer.gid == 456);
    for (int round = 0; round < 3; round++) {
        if (n > 0) {
            size = n * sizeof(gid_t) - 1;
            groups[0] = 777;
            CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == -1 && errno == ERANGE);
            CHECK(size == n * sizeof(gid_t) && groups[0] == 777);
        }
        memset(groups, 0xff, sizeof(groups));
        size = sizeof(groups);
        CHECK(getsockopt(alias, SOL_SOCKET, SO_PEERGROUPS, groups, &size) == 0);
        CHECK(size == n * sizeof(gid_t) && memcmp(groups, expected, size) == 0);
        CHECK(n == 65536 || groups[n] == (gid_t)-1);
    }
    CHECK(close(alias) == 0 && close(fds[1]) == 0);
    if (root) change(0, 0, 0);
}

static void unchanged_credentials(uid_t user, gid_t group) {
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct before[2], after[2];
    CHECK(syscall(SYS_capget, &header, before) == 0);
    for (int i = 0; i < 4; ++i) {
        CHECK(syscall(SYS_setuid, user) == 0 && syscall(SYS_setgid, group) == 0);
        CHECK(syscall(SYS_setreuid, -1, user) == 0 && syscall(SYS_setregid, group, -1) == 0);
        CHECK(syscall(SYS_setresuid, user, -1, user) == 0);
        CHECK(syscall(SYS_setresgid, -1, group, -1) == 0);
        CHECK(setfsuid(user) == (int)user && setfsgid(group) == (int)group);
        CHECK(syscall(SYS_capset, &header, before) == 0);
    }
    header.pid = (int)syscall(SYS_gettid);
    CHECK(syscall(SYS_capset, &header, before) == 0);
    header.pid++;
    CHECK(syscall(SYS_capset, &header, before) == -1 && errno == EPERM);
    header.pid = 0;
    CHECK(syscall(SYS_capget, &header, after) == 0);
    CHECK(memcmp(before, after, sizeof(before)) == 0);
    identity(user, user, group, group);
}

static void thread_limits(void) {
    pid_t tid = (pid_t)syscall(SYS_gettid);
    for (int id = 0; id < RLIM_NLIMITS; ++id) {
        struct rlimit by_tid, by_zero, by_self;
        CHECK(syscall(SYS_prlimit64, tid, id, NULL, &by_tid) == 0);
        CHECK(syscall(SYS_prlimit64, 0, id, NULL, &by_zero) == 0);
        CHECK(syscall(SYS_getrlimit, id, &by_self) == 0);
        CHECK(by_zero.rlim_cur == by_tid.rlim_cur && by_self.rlim_cur == by_tid.rlim_cur);
        CHECK(by_zero.rlim_max == by_tid.rlim_max && by_self.rlim_max == by_tid.rlim_max);
    }
    // The leader retains its original credentials until this worker
    // execs. An explicit leader target uses the caller's permission check.
    struct rlimit leader;
    long rc = syscall(SYS_prlimit64, getpid(), RLIMIT_NOFILE, NULL, &leader);
    if (getpid() == tid) {
        CHECK(rc == 0);
    } else {
        CHECK(rc == -1 && errno == EPERM);
    }
}

static void thread_ids(uid_t saved, gid_t saved_group) {
    uid_t r, e, s;
    gid_t gr, ge, gs, groups[3];
    CHECK(getuid() == 123 && geteuid() == 123 && getgid() == 456 && getegid() == 456);
    CHECK(getresuid(&r, &e, &s) == 0 && r == 123 && e == 123 && s == saved);
    CHECK(getresgid(&gr, &ge, &gs) == 0 && gr == 456 && ge == 456 && gs == saved_group);
    uid_t users[3], last;
    CHECK(getresuid(users, users + 1, users + 2) == 0);
    CHECK(users[0] == 123 && users[1] == 123 && users[2] == saved);
    CHECK(getresuid(&last, &last, &last) == 0 && last == saved);
    CHECK(getgroups(0, NULL) == 3 && getgroups(3, groups) == 3);
    CHECK(groups[0] == 9 && groups[1] == 22 && groups[2] == 22);
    CHECK(getgroups(2, groups) == -1 && errno == EINVAL);
    // A full UID drop clears capabilities but preserves the immutable
    // bound and securebits. Before exec, capget(getpid) must still read
    // the unmodified leader's capabilities rather than this thread's.
    CHECK(prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) == 2);
    CHECK(prctl(PR_CAPBSET_READ, CAP_SETUID, 0, 0, 0) == 1);
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[2];
    CHECK(syscall(SYS_capget, &header, caps) == 0);
    CHECK(!caps[0].effective && !caps[0].permitted);
    header.pid = (int)syscall(SYS_gettid);
    CHECK(syscall(SYS_capget, &header, caps) == 0);
    CHECK(!caps[0].effective && !caps[0].permitted);
    CHECK(syscall(SYS_capset, &header, caps) == 0);
    if (header.pid != getpid()) {
        header.pid = getpid();
        CHECK(syscall(SYS_capset, &header, caps) == -1 && errno == EPERM);
    }
    header.pid = getpid();
    CHECK(syscall(SYS_capget, &header, caps) == 0);
    CHECK(!!(caps[0].effective & (1u << CAP_SETUID)) == (saved == 124));
    header.pid = 0;
    CHECK(syscall(SYS_capget, &header, caps) == 0 && !caps[0].effective);
    char status[8192], field[64];
    int fd = open("/proc/thread-self/status", O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0);
    ssize_t n = read(fd, status, sizeof(status) - 1);
    CHECK(n > 0 && close(fd) == 0);
    status[n] = 0;
    snprintf(field, sizeof(field), "\nUid:\t123\t123\t%u\t%d\n", saved, setfsuid(-1));
    CHECK(strstr(status, field));
    snprintf(field, sizeof(field), "\nGid:\t456\t456\t%u\t%d\n", saved_group, setfsgid(-1));
    CHECK(strstr(status, field));
    CHECK(strstr(status, "\nGroups:\t9 22 22 "));
}

static pthread_barrier_t changed;

static void *credential_thread(void *unused) {
    (void)unused;
    gid_t groups[] = {22, 9, 22};
    gid_t inherited[2];
    CHECK(getgroups(2, inherited) == 2 && inherited[0] == 456 && inherited[1] == 789);
    // libc coordinates setters across all threads. These raw syscalls
    // deliberately affect this worker only. Keep real and effective IDs
    // equal so no_new_privs will preserve them at exec.
    CHECK(syscall(SYS_setgroups, 3, groups) == 0);
    CHECK(syscall(SYS_setresgid, 456, 456, 457) == 0);
    CHECK(syscall(SYS_setresuid, 123, 123, 124) == 0);
    CHECK(setfsuid(124) == 123 && setfsuid(-1) == 124);
    CHECK(setfsgid(457) == 456 && setfsgid(-1) == 457);
    thread_ids(124, 457);
    thread_limits();
    pthread_barrier_wait(&changed);
    pthread_barrier_wait(&changed);
    // Non-leader exec replaces the leader's TID and resets the saved
    // IDs. Neither the worker's old record nor the leader's can survive.
    execl("/bin/credentials", "credentials", "after-thread-exec", (char *)NULL);
    CHECK(0);
}

static void test_unix_caller(pid_t expected);

static void test_thread_credentials(void) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        gid_t groups[] = {789, 456};
        CHECK(setgroups(2, groups) == 0);
        identity(0, 0, 0, 0);
        CHECK(pthread_barrier_init(&changed, NULL, 2) == 0);
        pthread_t worker;
        CHECK(pthread_create(&worker, NULL, credential_thread, NULL) == 0);
        pthread_barrier_wait(&changed);
        identity(0, 0, 0, 0);
        CHECK(getgroups(2, groups) == 2 && groups[0] == 456 && groups[1] == 789);
        // The sibling shares the table but has different credentials.
        // Contiguous sends must identify this process and this thread's IDs.
        test_unix_caller(getpid());
        pthread_barrier_wait(&changed);
        CHECK(pthread_join(worker, NULL) == 0);
        CHECK(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    identity(0, 0, 0, 0);
}

static void test_virtual_files(void) {
    // Include an untouched, inaccessible middle page. Residency is a
    // property of the guest mapping, independent of backing pages.
    char *area = mmap(NULL, 3 * 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(area != MAP_FAILED);
    CHECK(mprotect(area + 4096, 4096, PROT_NONE) == 0);
    unsigned char vec[3] = {0};
    CHECK(mincore(area, 3 * 4096, vec) == 0);
    CHECK(vec[0] == 1 && vec[1] == 1 && vec[2] == 1);
    CHECK(munlock(area + 17, 4096) == 0);
    CHECK(munmap(area, 3 * 4096) == 0);

    struct statfs fs;
    int fd = open("/tmp", O_DIRECTORY | O_PATH | O_CLOEXEC);
    CHECK(fd >= 0 && fstatfs(fd, &fs) == 0);
    CHECK(fs.f_bsize > 0 && fs.f_fsid.__val[0] == 0 && fs.f_fsid.__val[1] == 0);
    CHECK(close(fd) == 0);

    char file[96], value[32];
    snprintf(file, sizeof(file), "/tmp/attr-%u-%d", getuid(), getpid());
    fd = open(file, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, 0600);
    CHECK(fd >= 0);
    struct iovec parts[] = { { (void *)"AB", 2 }, { (void *)"C", 1 } };
    CHECK(write(fd, "xyz", 3) == 3 && lseek(fd, 1, SEEK_SET) == 1);
    CHECK(pwritev2(fd, parts, 2, 0, RWF_APPEND) == 3 && lseek(fd, 0, SEEK_CUR) == 1);
    CHECK(fcntl(fd, F_SETFL, O_APPEND) == 0);
    CHECK(pwritev2(fd, parts, 2, -1, 0x20 /* RWF_NOAPPEND */) == 3);
    CHECK((fcntl(fd, F_GETFL) & O_APPEND) && lseek(fd, 0, SEEK_CUR) == 4);
    CHECK(pread(fd, value, sizeof(value), 0) == 6 && !memcmp(value, "xABCBC", 6));
    CHECK(fsetxattr(fd, "user.sample", "abc", 3, XATTR_CREATE) == 0);
    CHECK(getxattr(file, "user.sample", value, sizeof(value)) == 3 && !memcmp(value, "abc", 3));
    CHECK(listxattr(file, value, sizeof(value)) == 12 && !strcmp(value, "user.sample"));
    CHECK(setxattr(file, "user.sample", "four", 4, XATTR_REPLACE) == 0);
    CHECK(unlink(file) == 0);
    CHECK(fgetxattr(fd, "user.sample", value, sizeof(value)) == 4 && !memcmp(value, "four", 4));
    CHECK(fremovexattr(fd, "user.sample") == 0 && close(fd) == 0);
}

static void test_files(void) {
    const char *dir = "/tmp/actor";
    const char *file = "/tmp/actor/file";
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        gid_t shared = 456;
        CHECK(setgroups(1, &shared) == 0);
        change(123, 456, 1);
        umask(0027);
        CHECK(mkdir(dir, 0777) == 0);
        struct stat st;
        CHECK(stat(dir, &st) == 0 && (st.st_mode & 0777) == 0750);
        int fd = open("/tmp/actor/new", O_CREAT | O_EXCL | O_RDWR, 0666);
        CHECK(fd >= 0 && write(fd, "a", 1) == 1);
        CHECK(fstat(fd, &st) == 0 && st.st_uid == 123 && st.st_gid == 456);
        CHECK((st.st_mode & 0777) == 0640 && close(fd) == 0);
        CHECK(setxattr("/tmp/actor/new", "user.mode", "abc", 3, XATTR_CREATE) == 0);
        CHECK(rename("/tmp/actor/new", file) == 0);
        CHECK(symlink("file", "/tmp/actor/link") == 0);
        int directory = open(dir, O_DIRECTORY | O_RDONLY);
        CHECK(directory >= 0);
        unsigned char entries[512];
        CHECK(syscall(SYS_getdents64, directory, entries, sizeof(entries)) > 0);
        CHECK(syscall(SYS_getdents64, directory, entries, sizeof(entries)) == 0);
        CHECK(lseek(directory, 0, SEEK_SET) == 0);
        CHECK(syscall(SYS_getdents, directory, entries, sizeof(entries)) > 0);
        CHECK(close(directory) == 0);
        int anchor = open(dir, O_DIRECTORY | O_PATH | O_CLOEXEC);
        CHECK(anchor >= 0 && fstatat(anchor, "../actor/file", &st, 0) == 0 && st.st_uid == 123);
        int source[2], sink[2];
        CHECK(pipe2(source, O_CLOEXEC) == 0 && pipe2(sink, O_CLOEXEC) == 0);
        CHECK(write(source[1], "copy", 4) == 4);
        CHECK(tee(source[0], sink[1], 4, SPLICE_F_NONBLOCK) == 4);
        int sym = open("/tmp/actor/link", O_PATH | O_NOFOLLOW);
        CHECK(sym >= 0);
        char target[16];
        CHECK(readlinkat(sym, "", target, sizeof(target)) == 4 && !memcmp(target, "file", 4));
        CHECK(fstatat(sym, "", &st, AT_EMPTY_PATH) == 0 && S_ISLNK(st.st_mode));
        struct statx sx;
        CHECK(statx(sym, "", AT_EMPTY_PATH, STATX_TYPE, &sx) == 0 && S_ISLNK(sx.stx_mode));
        CHECK(close(sym) == 0);
        CHECK(readlink(file, target, sizeof(target)) == -1 && errno == EINVAL);
        change(124, 457, 1);
        CHECK(fstatat(anchor, "../actor/file", &st, 0) == 0 && st.st_uid == 123);
        CHECK(splice(source[0], NULL, sink[1], NULL, 4, SPLICE_F_NONBLOCK) == 4);
        CHECK(close(source[1]) == 0 && close(sink[1]) == 0);
        CHECK(read(sink[0], target, 8) == 8 && !memcmp(target, "copycopy", 8));
        CHECK(read(source[0], target, 1) == 0 && read(sink[0], target, 1) == 0);
        CHECK(close(source[0]) == 0 && close(sink[0]) == 0);
        CHECK(readlink("/tmp/actor/link", target, 2) == 2 && !memcmp(target, "fi", 2));
        CHECK(faccessat(AT_FDCWD, file, R_OK, AT_EACCESS) == 0);
        CHECK(getxattr("/tmp/actor/link", "user.mode", target, sizeof(target)) == 3);
        CHECK(!memcmp(target, "abc", 3));
        CHECK(setxattr(file, "user.mode", "xyz", 3, 0) == -1 && errno == EACCES);
        CHECK(faccessat(AT_FDCWD, file, W_OK, AT_EACCESS) == -1 && errno == EACCES);
        CHECK(access(file, W_OK) == 0);
        fd = open(file, O_RDONLY);
        CHECK(fd >= 0);
        CHECK(open(file, O_WRONLY) == -1 && errno == EACCES);
        CHECK(unlink(file) == -1 && errno == EACCES);
        CHECK(fgetxattr(fd, "user.mode", target, sizeof(target)) == 3);
        CHECK(fremovexattr(fd, "user.mode") == -1 && errno == EACCES);
        change(124, 457, 0);
        CHECK(fstatat(anchor, "..", &st, 0) == -1 && errno == EACCES);
        CHECK(openat(anchor, "../actor/file", O_RDONLY) == -1 && errno == EACCES);
        CHECK(close(anchor) == 0);
        CHECK(fgetxattr(fd, "user.mode", target, sizeof(target)) == -1 && errno == EACCES);
        CHECK(getxattr(file, "user.mode", target, sizeof(target)) == -1 && errno == EACCES);
        CHECK(listxattr(file, target, sizeof(target)) == -1 && errno == EACCES);
        CHECK(open(file, O_RDONLY) == -1 && errno == EACCES);
        CHECK(stat(file, &st) == -1 && errno == EACCES);
        CHECK(readlink("/tmp/actor/link", target, 2) == -1 && errno == EACCES);
        CHECK(faccessat(AT_FDCWD, file, R_OK, AT_EACCESS) == -1 && errno == EACCES);
        CHECK(access(file, R_OK) == 0);
        char c;
        CHECK(read(fd, &c, 1) == 1 && c == 'a' && close(fd) == 0);
        change(0, 0, 0);
        CHECK(setfsuid(124) == 0);
        CHECK(open(file, O_RDONLY) == -1 && errno == EACCES);
        CHECK(getxattr(file, "user.mode", target, sizeof(target)) == -1 && errno == EACCES);
        CHECK(setfsuid(123) == 124);
        CHECK(getxattr(file, "user.mode", target, sizeof(target)) == 3 && !memcmp(target, "abc", 3));
        CHECK(removexattr(file, "user.mode") == 0);
        fd = open(file, O_WRONLY);
        CHECK(fd >= 0 && close(fd) == 0);
        CHECK(setfsuid(0) == 123);
        change(123, 456, 0);
        CHECK(unlink("/tmp/actor/link") == 0);
        CHECK(unlink(file) == 0 && rmdir(dir) == 0);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

static void check_owner(struct ipc_perm *p, uid_t user, gid_t group) {
    CHECK(p->uid == user && p->gid == group);
    CHECK(p->cuid == 123 && p->cgid == 456);
}

static void test_queues(int mixed) {
    const char *name = "/docker-credentials";
    struct mq_attr limits = { .mq_maxmsg = 2, .mq_msgsize = 16 };
    int flags = O_CREAT | O_EXCL | O_RDWR;
    struct rlimit limit, saved;
    CHECK(getrlimit(RLIMIT_MSGQUEUE, &saved) == 0);
    limit = saved;
    limit.rlim_cur = 0;
    CHECK(setrlimit(RLIMIT_MSGQUEUE, &limit) == 0);
    CHECK(mq_open(name, flags, 0666, &limits) == -1 && errno == EMFILE);
    CHECK(setrlimit(RLIMIT_MSGQUEUE, &saved) == 0);
    mode_t previous = umask(0027);
    mqd_t q = mq_open(name, flags, 0666, &limits);
    umask(previous);
    CHECK(q >= 0 && (fcntl(q, F_GETFD) & FD_CLOEXEC));
    struct stat st;
    CHECK(fstat(q, &st) == 0 && (st.st_mode & 0777) == 0640);
    CHECK(st.st_uid == 123 && st.st_gid == 456);
    CHECK(mq_send(q, "ready", 5, 9) == 0);
    // Opening an existing queue with TRUNC leaves the payload alone.
    int status = O_RDONLY | O_NONBLOCK | O_SYNC | O_NOFOLLOW | O_CLOEXEC;
    mqd_t extra = mq_open(name, status | O_TRUNC);
    CHECK(extra >= 0 && fcntl(extra, F_GETFL) == status);
    CHECK(fcntl(extra, F_GETFD) == 1);
    int alias = dup(extra);
    CHECK(alias >= 0 && fcntl(alias, F_GETFD) == 0);
    CHECK(fcntl(extra, F_SETFD, 0) == 0 && fcntl(extra, F_GETFD) == 0);
    CHECK(fcntl(alias, F_GETFL) == status);
    struct mq_attr change_flags = {0}, old_flags;
    CHECK(mq_setattr(alias, &change_flags, &old_flags) == 0);
    CHECK(old_flags.mq_flags == O_NONBLOCK && old_flags.mq_curmsgs == 1);
    CHECK(fcntl(extra, F_GETFL) == (status & ~O_NONBLOCK));
    change_flags.mq_flags = O_NONBLOCK;
    CHECK(syscall(SYS_mq_getsetattr, extra, &change_flags, (void *)1) == -1 && errno == EFAULT);
    CHECK(fcntl(alias, F_GETFL) == status && close(alias) == 0);
    CHECK(mq_getattr(q, &old_flags) == 0 && old_flags.mq_flags == 0);
    CHECK(mq_close(extra) == 0);
    mqd_t reader = q;
    if (mixed) {
        change(124, 457, 1);
        CHECK(mq_open(name, O_WRONLY) == -1 && errno == EACCES);
        reader = mq_open(name, O_RDONLY);
        CHECK(reader >= 0);
        change(123, 456, 1);
    }
    CHECK(mq_unlink(name) == 0);
    struct mq_attr state;
    CHECK(mq_getattr(reader, &state) == 0 && state.mq_curmsgs == 1);
    char buf[16];
    unsigned rank = 0;
    CHECK(mq_receive(reader, buf, sizeof(buf), &rank) == 5 && rank == 9 && buf[0] == 'r');
    if (reader != q) CHECK(mq_close(reader) == 0);
    CHECK(mq_close(q) == 0);
    status = O_ACCMODE | O_NONBLOCK | O_APPEND;
    mqd_t metadata = mq_open(name, O_CREAT | O_EXCL | status, 0600, &limits);
    CHECK(metadata >= 0 && fcntl(metadata, F_GETFL) == status);
    CHECK(mq_getattr(metadata, &state) == 0 && state.mq_curmsgs == 0);
    CHECK(mq_send(metadata, "x", 1, 0) == -1 && errno == EBADF);
    CHECK(mq_receive(metadata, buf, sizeof(buf), NULL) == -1 && errno == EBADF);
    CHECK(mq_unlink(name) == 0 && mq_close(metadata) == 0);
}

static void queue_mode(mode_t mode) {
    const char *name = "/credential-mask";
    struct mq_attr limits = { .mq_maxmsg = 2, .mq_msgsize = 16 };
    mqd_t queue = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0666, &limits);
    CHECK(queue >= 0 && mq_unlink(name) == 0);
    struct stat st;
    CHECK(fstat(queue, &st) == 0 && (st.st_mode & 0777) == mode);
    CHECK(st.st_uid == geteuid() && st.st_gid == getegid());
    CHECK(mq_close(queue) == 0);
}

static void *queue_mask_writer(void *unused) {
    (void)unused;
    CHECK(umask(0077) == 0027);
    return NULL;
}

static void test_watch_instances(void) {
    CHECK(inotify_init1(IN_NONBLOCK | 1) == -1 && errno == EINVAL);
    for (int i = 0; i < 2; i++) {
        change(123 + i, 456 + i, 0);
        int legacy = inotify_init();
        CHECK(legacy >= 0 && fcntl(legacy, F_GETFD) == 0);
        CHECK(!(fcntl(legacy, F_GETFL) & O_NONBLOCK));
        CHECK(close(legacy) == 0);
        int fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
        CHECK(fd >= 0 && fcntl(fd, F_GETFD) == FD_CLOEXEC);
        CHECK(fcntl(fd, F_GETFL) & O_NONBLOCK);
        int other = dup(fd);
        CHECK(other >= 0 && close(fd) == 0);
        struct inotify_event event;
        CHECK(read(other, &event, sizeof(event)) == -1 && errno == EAGAIN);
        int wd = inotify_add_watch(other, "/tmp", IN_OPEN | IN_ONLYDIR);
        CHECK(wd >= 0);
        int dir = open("/tmp", O_DIRECTORY | O_RDONLY);
        CHECK(dir >= 0 && close(dir) == 0);
        CHECK(read(other, &event, sizeof(event)) == sizeof(event));
        CHECK(event.wd == wd && event.mask == (IN_OPEN | IN_ISDIR));
        CHECK(inotify_rm_watch(other, wd) == 0);
        CHECK(close(other) == 0);
    }
    // An FS identity change must not transfer an instance charge.
    change(0, 0, 0);
    CHECK(setfsuid(123) == 0 && setfsuid(-1) == 123);
    int fd = inotify_init1(IN_CLOEXEC);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(setfsuid(0) == 123);
}

static void queue_ready(mqd_t queue, int readable, int writable) {
    CHECK(queue >= 0 && queue < FD_SETSIZE);
    for (int mode = 0; mode < 2; ++mode) {
        struct timespec ts = {0};
        struct timeval tv = {0};
        fd_set rd, wr;
        FD_ZERO(&rd);
        FD_ZERO(&wr);
        FD_SET(queue, &rd);
        FD_SET(queue, &wr);
        int count = mode ? pselect(queue + 1, &rd, &wr, NULL, &ts, NULL)
                         : select(queue + 1, &rd, &wr, NULL, &tv);
        CHECK(count == readable + writable);
        CHECK(!!FD_ISSET(queue, &rd) == readable && !!FD_ISSET(queue, &wr) == writable);
    }
}

static void test_queue_metadata(void) {
    const char *name = "/credential-status";
    const char *path = "/dev/mqueue/credential-status";
    struct mq_attr attr = { .mq_maxmsg = 2, .mq_msgsize = 16 };
    struct sigevent none = { .sigev_notify = SIGEV_NONE };
    change(123, 456, 0);
    mqd_t queue = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    CHECK(queue >= 0 && mq_notify(queue, &none) == 0);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
    int alias = dup(fd);
    CHECK(alias >= 0);
    change(124, 457, 0);
    CHECK(open(path, O_RDONLY) == -1 && errno == EACCES);
    // The descriptor remains readable after switching to a user that
    // cannot open a new description of this queue.
    char buf[80], expected[80];
    int n = snprintf(expected, sizeof(expected),
                     "QSIZE:0          NOTIFY:1     SIGNO:0     NOTIFY_PID:%-6d\n", (int)getpid());
    CHECK(n > 7 && n < (int)sizeof(buf));
    CHECK(read(fd, buf, 7) == 7);
    CHECK(read(alias, buf + 7, sizeof(buf) - 7) == n - 7 && !memcmp(buf, expected, (size_t)n));
    CHECK(pread(queue, buf, sizeof(buf), 0) == n && !memcmp(buf, expected, (size_t)n));
    CHECK(close(alias) == 0 && mq_notify(queue, &none) == 0);
    change(123, 456, 0);
    CHECK(mq_unlink(name) == 0);
    change(124, 457, 0);
    struct iovec iov[] = {{buf, 7}, {buf + 7, sizeof(buf) - 7}};
    memset(buf, 0, sizeof(buf));
    CHECK(syscall(SYS_preadv2, queue, iov, 2, 0L, 1L, RWF_HIPRI) == n);
    CHECK(!memcmp(buf, expected, (size_t)n));
    CHECK(mq_send(queue, "old", 3, 1) == 0);
    CHECK(mq_send(queue, "urgent", 6, 8) == 0);
    // The original notice fired. Both descriptors refer to the same
    // unlinked queue even under a different filesystem identity.
    const char plain[] = "QSIZE:9          NOTIFY:0     SIGNO:0     NOTIFY_PID:0     \n";
    for (int i = 0; i < 24; ++i) {
        memset(buf, 0, sizeof(buf));
        CHECK(preadv(i % 2 ? fd : queue, iov, 2, 0) == (ssize_t)sizeof(plain) - 1);
        CHECK(!memcmp(buf, plain, sizeof(plain)));
    }
    CHECK(mq_notify(queue, &none) == 0);
    change(123, 456, 0);
    struct mq_attr state;
    CHECK(mq_getattr(queue, &state) == 0 && state.mq_curmsgs == 2);
    queue_ready(queue, 1, 0);
    CHECK(state.mq_msgsize == 16 && state.mq_maxmsg == 2 && state.mq_flags == 0);
    expected[6] = '9';
    CHECK(pread(fd, buf, sizeof(buf), 0) == n && !memcmp(buf, expected, (size_t)n));
    unsigned rank = 0;
    CHECK(mq_receive(queue, buf, 16, &rank) == 6 && rank == 8 && !memcmp(buf, "urgent", 6));
    CHECK(mq_getattr(queue, &state) == 0 && state.mq_curmsgs == 1);
    queue_ready(queue, 1, 1);
    expected[6] = '3';
    CHECK(pread(fd, buf, sizeof(buf), 0) == n && !memcmp(buf, expected, (size_t)n));
    CHECK(mq_receive(queue, buf, 16, &rank) == 3 && rank == 1 && !memcmp(buf, "old", 3));
    CHECK(mq_getattr(queue, &state) == 0 && state.mq_curmsgs == 0);
    queue_ready(queue, 0, 1);
    CHECK(close(fd) == 0 && mq_close(queue) == 0);
    mode_t previous = umask(0027);
    queue_mode(0640);
    queue_mode(0640);
    // pthreads share CLONE_FS. The creating thread must forget its
    // prior mask even when a different thread made the change.
    pthread_t writer;
    CHECK(pthread_create(&writer, NULL, queue_mask_writer, NULL) == 0);
    CHECK(pthread_join(writer, NULL) == 0);
    queue_mode(0600);
    queue_mode(0600);
    change(124, 457, 0);
    queue_mode(0600);
    CHECK(umask(previous) == 0077);
    change(0, 0, 0);
}

static volatile sig_atomic_t queue_received;

static void queue_handler(int signo, siginfo_t *event, void *context) {
    (void)context;
    queue_received = (signo == SIGUSR2 && event->si_code == SI_MESGQ && event->si_pid == 0 &&
                      event->si_uid == 123 && event->si_value.sival_int == 0x12345678) ? 1 : -1;
}

static void *queue_thread(void *argument) {
    // Change only this sender's real UID. Both its effective UID and
    // the leader's real UID stay at zero.
    CHECK(syscall(SYS_setresuid, 125, 0, 0) == 0);
    CHECK(getuid() == 125 && geteuid() == 0);
    CHECK(mq_send(*(mqd_t *)argument, "thread", 6, 1) == 0);
    return NULL;
}

static void test_queue_signals(void) {
    const char *name = "/cross-user-signal";
    struct mq_attr limits = { .mq_maxmsg = 2, .mq_msgsize = 16 };
    mqd_t queue = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0600, &limits);
    CHECK(queue >= 0 && mq_unlink(name) == 0);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR2);
    CHECK(sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
    struct sigevent armed = { .sigev_notify = SIGEV_SIGNAL, .sigev_signo = SIGUSR2,
                               .sigev_value.sival_int = 0x12345678 };
    CHECK(mq_notify(queue, &armed) == 0);
    pthread_t sender;
    CHECK(pthread_create(&sender, NULL, queue_thread, &queue) == 0);
    CHECK(pthread_join(sender, NULL) == 0 && getuid() == 0);
    siginfo_t thread_event;
    struct timespec thread_timeout = { .tv_sec = 2 };
    CHECK(sigtimedwait(&mask, &thread_event, &thread_timeout) == SIGUSR2);
    CHECK(thread_event.si_code == SI_MESGQ && thread_event.si_pid == 0 && thread_event.si_uid == 125);
    CHECK(thread_event.si_value.sival_int == 0x12345678);
    char received[16];
    CHECK(mq_receive(queue, received, sizeof(received), NULL) == 6 && !memcmp(received, "thread", 6));
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t writer = fork();
    CHECK(writer >= 0);
    if (!writer) {
        close(ready[1]);
        CHECK(setgroups(0, NULL) == 0 && setgid(457) == 0 && setuid(124) == 0);
        char token;
        CHECK(read(ready[0], &token, 1) == 1);
        CHECK(kill(getppid(), 0) == -1 && errno == EPERM);
        // The inherited description permits posting but cannot alter
        // the other process's registration or select a signal target.
        CHECK(mq_notify(queue, NULL) == 0);
        CHECK(mq_notify(queue, &armed) == -1 && errno == EBUSY);
        CHECK(mq_send(queue, "child", 5, 1) == 0);
        _exit(0);
    }
    close(ready[0]);
    CHECK(setgroups(0, NULL) == 0 && setgid(456) == 0 && setuid(123) == 0);
    CHECK(mq_notify(queue, &armed) == 0);
    CHECK(write(ready[1], "r", 1) == 1);
    close(ready[1]);
    int status;
    CHECK(waitpid(writer, &status, 0) == writer && status == 0);
    struct timespec timeout = { .tv_sec = 2 };
    siginfo_t event;
    CHECK(sigtimedwait(&mask, &event, &timeout) == SIGUSR2);
    // Linux hides the ancestor supervisor's PID. It still reports
    // the real guest sender UID and the receiver's own payload.
    CHECK(event.si_code == SI_MESGQ && event.si_pid == 0 && event.si_uid == 124);
    CHECK(event.si_value.sival_int == 0x12345678);
    char buf[16];
    CHECK(mq_receive(queue, buf, sizeof(buf), NULL) == 5 && !memcmp(buf, "child", 5));
    CHECK(mq_notify(queue, &armed) == 0 && mq_notify(queue, NULL) == 0);
    struct sigaction action = { .sa_sigaction = queue_handler, .sa_flags = SA_SIGINFO };
    sigemptyset(&action.sa_mask);
    CHECK(sigaction(SIGUSR2, &action, NULL) == 0);
    CHECK(mq_notify(queue, &armed) == 0 && mq_send(queue, "self", 4, 1) == 0);
    CHECK(sigprocmask(SIG_UNBLOCK, &mask, NULL) == 0);
    for (int i = 0; i < 200 && !queue_received; ++i) usleep(10000);
    CHECK(queue_received == 1);
    CHECK(mq_receive(queue, buf, sizeof(buf), NULL) == 4 && !memcmp(buf, "self", 4));
    CHECK(mq_close(queue) == 0);
}

static void empty_caps(int keep) {
    CHECK(prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) == keep);
    CHECK(prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) == (keep ? 19 : 3));
    CHECK(prctl(PR_CAPBSET_READ, CAP_SETUID, 0, 0, 0) == 0);
    struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct data[2];
    CHECK(syscall(SYS_capget, &hdr, data) == 0);
    for (int i = 0; i < 2; ++i) {
        CHECK(!data[i].effective && !data[i].permitted && !data[i].inheritable);
    }
}

static void *clear_keep_caps(void *arg) {
    empty_caps(1);
    uid_t users[3];
    gid_t groups[3];
    CHECK(getresuid(users, users + 1, users + 2) == 0);
    CHECK(getresgid(groups, groups + 1, groups + 2) == 0);
    for (int i = 0; i < 3; ++i) {
        CHECK(users[i] == getuid() && groups[i] == getgid());
    }
    users[0] = users[2] = (uid_t)-1;
    CHECK(syscall(SYS_getresuid, users, NULL, users + 2) == -1 && errno == EFAULT);
    CHECK(users[0] == getuid() && users[2] == (uid_t)-1);
    CHECK(syscall(SYS_getresuid, users, users, users) == 0 && users[0] == getuid());
    int count = getgroups(0, NULL);
    CHECK(count >= 0 && count <= 65536);
    gid_t *extra = calloc(count + 1, sizeof(*extra));
    CHECK(extra && getgroups(count + 1, extra) == count);
    free(extra);
    struct __user_cap_header_struct hdr = {0};
    struct __user_cap_data_struct data[2];
    CHECK(syscall(SYS_capget, &hdr, NULL) == 0 && hdr.version == _LINUX_CAPABILITY_VERSION_3);
    hdr.pid = getpid();
    CHECK(syscall(SYS_capget, &hdr, data) == 0 && !data[0].effective && !data[1].effective);
    hdr.pid = -1;
    CHECK(syscall(SYS_capget, &hdr, data) == -1 && errno == EINVAL);
    CHECK(syscall(SYS_capget, NULL, data) == -1 && errno == EFAULT);
    CHECK(prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) == 0);
    empty_caps(0);
    return arg;
}

static void test_keep_caps(void) {
    empty_caps(0);
    CHECK(prctl(PR_SET_KEEPCAPS, 2, 0, 0, 0) == -1 && errno == EINVAL);
    CHECK(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) == 0);
    CHECK(prctl(PR_SET_SECUREBITS, 0, 0, 0, 0) == -1 && errno == EPERM);
    empty_caps(1);
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, clear_keep_caps, NULL) == 0);
    CHECK(pthread_join(thread, NULL) == 0);
    empty_caps(1);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        empty_caps(1);
        execl("/bin/credentials", "credentials", "empty-after-exec", (char *)NULL);
        _exit(1);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    empty_caps(1);
    CHECK(prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) == 0);
    empty_caps(0);
}

// Credentials are per-thread. Exercise mapped changes on a child and
// ensure a permanent drop cannot be reversed through another setter.
static void test_transitions(void) {
    CHECK(prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) == 0);
    CHECK(prctl(PR_SET_KEEPCAPS, 0, 0, 0, 0) == 0);
    CHECK(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) == -1 && errno == EPERM);
    CHECK(prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) == 0);
    CHECK(prctl(PR_CAPBSET_READ, CAP_SETUID, 0, 0, 0) == 1);
    CHECK(prctl(PR_CAPBSET_READ, CAP_SYS_ADMIN, 0, 0, 0) == 0);
    CHECK(prctl(PR_CAPBSET_READ, 1UL << 32, 0, 0, 0) == -1 && errno == EINVAL);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(setuid(65536) == -1 && errno == EINVAL);
        CHECK(setgid(65536) == -1 && errno == EINVAL);
        CHECK(setresuid(-1, -1, 65536) == -1 && errno == EINVAL);
        CHECK(setresgid(-1, 65536, -1) == -1 && errno == EINVAL);
        CHECK(setfsgid(65535) == 0);
        CHECK(setfsgid(65536) == 65535);
        CHECK(setfsgid(0) == 65535);
        CHECK(setfsuid(65535) == 0);
        CHECK(setfsuid(65536) == 65535);
        CHECK(setfsuid(0) == 65535);
        CHECK(syscall(SYS_setgid, (1UL << 32) | 456) == 0);
        CHECK(syscall(SYS_setuid, (1UL << 32) | 123) == 0);
        CHECK(setreuid(-1, 123) == 0 && setregid(456, -1) == 0);
        CHECK(setuid(0) == -1 && errno == EPERM);
        CHECK(setgid(0) == -1 && errno == EPERM);
        CHECK(setreuid(0, -1) == -1 && errno == EPERM);
        CHECK(setregid(-1, 0) == -1 && errno == EPERM);
        CHECK(setresuid(-1, -1, 0) == -1 && errno == EPERM);
        CHECK(setresgid(-1, 0, -1) == -1 && errno == EPERM);
        CHECK(setfsuid(0) == 123 && setfsuid(-1) == 123);
        CHECK(setfsgid(0) == 456 && setfsgid(-1) == 456);
        identity(123, 123, 456, 456);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    identity(0, 0, 0, 0);
}

// Both readers have 2,048 groups. Only the first has the creator's
// group, the highest mapped GID. The reader never gains owner rights.
static void test_large_group_access(gid_t *groups) {
    const char *file = "/tmp/large-groups";
    const char *name = "/large-groups";
    struct mq_attr limits = { .mq_maxmsg = 2, .mq_msgsize = 16 };
    change(123, 65535, 1);
    mode_t old = umask(0);
    int fd = open(file, O_CREAT | O_EXCL | O_WRONLY, 0640);
    CHECK(fd >= 0 && close(fd) == 0);
    mqd_t q = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0640, &limits);
    CHECK(q >= 0 && mq_close(q) == 0);
    umask(old);
    int sem = semget(IPC_PRIVATE, 1, 0640);
    CHECK(sem >= 0 && semctl(sem, 0, SETVAL, 7) == 0);

    change(124, 457, 1);
    fd = open(file, O_RDONLY);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(open(file, O_WRONLY) == -1 && errno == EACCES);
    q = mq_open(name, O_RDONLY);
    CHECK(q >= 0 && mq_close(q) == 0);
    CHECK(mq_open(name, O_WRONLY) == -1 && errno == EACCES);
    CHECK(semctl(sem, 0, GETVAL) == 7);
    CHECK(semctl(sem, 0, IPC_RMID) == -1 && errno == EPERM);

    // A child replacing the last group with a duplicate loses access.
    // Its parent retains the original list and the queue permission.
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        change(0, 0, 1);
        groups[2047] = groups[2046];
        CHECK(setgroups(2048, groups) == 0);
        change(124, 457, 1);
        CHECK(getgroups(2048, groups) == 2048);
        CHECK(groups[2046] == 65534 && groups[2047] == 65534);
        CHECK(semctl(sem, 0, GETVAL) == -1 && errno == EACCES);
        CHECK(mq_open(name, O_RDONLY) == -1 && errno == EACCES);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(semctl(sem, 0, GETVAL) == 7);
    q = mq_open(name, O_RDONLY);
    CHECK(q >= 0 && mq_close(q) == 0);
    CHECK(getgroups(2048, groups) == 2048 && groups[2047] == 65535);

    change(0, 0, 1);
    CHECK(groups[2047] == 65535);
    groups[2047] = 17;
    CHECK(setgroups(2048, groups) == 0);
    change(124, 457, 1);
    CHECK(open(file, O_RDONLY) == -1 && errno == EACCES);
    CHECK(mq_open(name, O_RDONLY) == -1 && errno == EACCES);
    CHECK(semctl(sem, 0, GETVAL) == -1 && errno == EACCES);
    change(123, 65535, 1);
    CHECK(unlink(file) == 0 && mq_unlink(name) == 0);
    CHECK(semctl(sem, 0, IPC_RMID) == 0);
    change(0, 0, 1);
}

static void expect_caps(unsigned effective, unsigned permitted, unsigned inheritable) {
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[2];
    CHECK(syscall(SYS_capget, &h, caps) == 0);
    CHECK(caps[0].effective == effective && caps[0].permitted == permitted);
    CHECK(caps[0].inheritable == inheritable);
    CHECK(!caps[1].effective && !caps[1].permitted && !caps[1].inheritable);
}

static void test_saved_ids(void) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        // The requested effective IDs already match. While privileged,
        // setuid and setgid must also overwrite real and saved IDs.
        CHECK(setresgid(456, 0, 457) == 0 && setgid(0) == 0);
        CHECK(setresuid(123, 0, 124) == 0 && setuid(0) == 0);
        identity(0, 0, 0, 0);
        CHECK(setresgid(456, 456, 0) == 0 && setresuid(123, 123, 0) == 0);
        // The same setters now lack SETUID and SETGID. Neither may
        // replace the saved IDs. Supplying the real ID to setreuid
        // and setregid does replace them, even if no other ID moves.
        CHECK(setuid(123) == 0 && setgid(456) == 0);
        CHECK(setreuid(-1, 123) == 0 && setregid(-1, 456) == 0);
        uid_t u, e, s;
        gid_t g, eg, sg;
        CHECK(getresuid(&u, &e, &s) == 0 && u == 123 && e == 123 && s == 0);
        CHECK(getresgid(&g, &eg, &sg) == 0 && g == 456 && eg == 456 && sg == 0);
        CHECK(setreuid(123, -1) == 0 && setregid(456, -1) == 0);
        identity(123, 123, 456, 456);
        CHECK(setuid(0) == -1 && errno == EPERM);
        CHECK(setgid(0) == -1 && errno == EPERM);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

// A pidfd becomes readable at exit. The child still has a queryable
// credential set until its real parent consumes the wait status.
static void test_peer_caps(void) {
    struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct before[2], after[2], empty[2] = {0};
    CHECK(syscall(SYS_capget, &h, before) == 0);
    CHECK(before[0].permitted != 0);
    for (int drop = 0; drop < 2; ++drop) {
        pid_t peer = fork();
        CHECK(peer >= 0);
        if (!peer) {
            h.pid = 0;
            if (drop) CHECK(syscall(SYS_capset, &h, empty) == 0);
            _exit(0);
        }
        siginfo_t info = {0};
        CHECK(waitid(P_PID, peer, &info, WEXITED | WNOWAIT) == 0);
        CHECK(info.si_pid == peer && info.si_code == CLD_EXITED && !info.si_status);
        h.pid = peer;
        CHECK(syscall(SYS_capget, &h, after) == 0);
        CHECK(!memcmp(after, drop ? empty : before, sizeof(after)));
        int status;
        CHECK(waitpid(peer, &status, 0) == peer && !status);
        CHECK(syscall(SYS_capget, &h, after) == -1 && errno == ESRCH);
    }
}

static void test_cap_transitions(void) {
    test_peer_caps();
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        struct __user_cap_header_struct h = { .version = _LINUX_CAPABILITY_VERSION_3 };
        struct __user_cap_data_struct caps[2];
        CHECK(syscall(SYS_capget, &h, caps) == 0);
        unsigned all = caps[0].permitted;
        unsigned fs = all & ((1u << CAP_CHOWN) | (1u << CAP_DAC_OVERRIDE) |
                             (1u << CAP_FOWNER) | (1u << CAP_FSETID));
        CHECK(fs && (all & (1u << CAP_SETUID)));
        expect_caps(all, all, 0);
        CHECK(setfsuid(123) == 0 && setfsgid(456) == 0);
        expect_caps(all & ~fs, all, 0);
        CHECK(setfsgid(0) == 456 && setegid(456) == 0);
        expect_caps(all & ~fs, all, 0);
        CHECK(setfsuid(0) == 123);
        expect_caps(all, all, 0);

        // Retain a saved root ID, then recover only the filesystem bits.
        CHECK(setresuid(123, 123, 0) == 0);
        expect_caps(0, all, 0);
        CHECK(setfsuid(0) == 123 && setfsuid(-1) == 0);
        expect_caps(fs, all, 0);
        CHECK(setfsuid(123) == 0 && seteuid(0) == 0);
        expect_caps(all, all, 0);
        CHECK(seteuid(123) == 0);
        expect_caps(0, all, 0);
        CHECK(setresuid(-1, -1, 123) == 0);
        expect_caps(0, 0, 0);
        CHECK(seteuid(0) == -1 && errno == EPERM);
        expect_caps(0, 0, 0);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

struct ipc_access {
    key_t key;
    int queue, inverse, sem, shm;
};

static void check_ipc_access(struct ipc_access a, int member) {
    struct msqid_ds q;
    struct shmid_ds s;
    CHECK(geteuid() == 124 && getegid() == 457);
    if (member) {
        CHECK(msgget(a.key, 0400) == a.queue);
        CHECK(msgctl(a.queue, IPC_STAT, &q) == 0 && q.msg_perm.gid == 456);
        CHECK(msgctl(a.inverse, IPC_STAT, &q) == -1 && errno == EACCES);
        CHECK(semget(a.key, 1, 0400) == a.sem && semctl(a.sem, 0, GETVAL) == 0);
        CHECK(shmget(a.key, 0, 0400) == a.shm);
        CHECK(shmctl(a.shm, IPC_STAT, &s) == 0 && s.shm_perm.gid == 456);
        void *alias = shmat(a.shm, NULL, SHM_RDONLY);
        CHECK(alias != (void *)-1 && shmdt(alias) == 0);
        CHECK(shmat(a.shm, NULL, 0) == (void *)-1 && errno == EACCES);
    } else {
        CHECK(msgget(a.key, 0400) == -1 && errno == EACCES);
        CHECK(msgctl(a.queue, IPC_STAT, &q) == -1 && errno == EACCES);
        CHECK(msgctl(a.inverse, IPC_STAT, &q) == 0);
        CHECK(semget(a.key, 1, 0400) == -1 && errno == EACCES);
        CHECK(semctl(a.sem, 0, GETVAL) == -1 && errno == EACCES);
        CHECK(shmget(a.key, 0, 0400) == -1 && errno == EACCES);
        CHECK(shmctl(a.shm, IPC_STAT, &s) == -1 && errno == EACCES);
        CHECK(shmat(a.shm, NULL, SHM_RDONLY) == (void *)-1 && errno == EACCES);
    }
}

static void test_ipc_membership(void) {
    // A restrictive group mode must override a more permissive other
    // mode. Change only the filesystem GID, then only the group list.
    struct ipc_access a = { .key = 4749 };
    change(123, 456, 0);
    a.queue = msgget(a.key, IPC_CREAT | IPC_EXCL | 0640);
    a.inverse = msgget(IPC_PRIVATE, 0604);
    a.sem = semget(a.key, 1, IPC_CREAT | IPC_EXCL | 0640);
    a.shm = shmget(a.key, 4096, IPC_CREAT | IPC_EXCL | 0640);
    CHECK(a.queue >= 0 && a.inverse >= 0 && a.sem >= 0 && a.shm >= 0);
    change(124, 457, 0);
    check_ipc_access(a, 0);
    CHECK(seteuid(0) == 0 && setfsgid(456) == 457 && seteuid(124) == 0);
    CHECK(setfsgid(-1) == 456);
    check_ipc_access(a, 1);
    CHECK(setfsgid(457) == 456);
    check_ipc_access(a, 0);

    gid_t groups[] = {456, 6, 456};
    CHECK(seteuid(0) == 0 && setgroups(3, groups) == 0 && seteuid(124) == 0);
    check_ipc_access(a, 1);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        check_ipc_access(a, 1);
        change(124, 457, 0);
        check_ipc_access(a, 0);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    check_ipc_access(a, 1);
    change(123, 456, 0);
    CHECK(msgctl(a.queue, IPC_RMID, NULL) == 0 && msgctl(a.inverse, IPC_RMID, NULL) == 0);
    CHECK(semctl(a.sem, 0, IPC_RMID) == 0 && shmctl(a.shm, IPC_RMID, NULL) == 0);
    change(0, 0, 0);
}

static void test_shm_transfer(void) {
    change(123, 456, 0);
    int id = shmget(IPC_PRIVATE, 4096, 0600);
    CHECK(id >= 0);
    struct shmid_ds st;
    CHECK(shmctl(id, IPC_STAT, &st) == 0);
    CHECK(st.shm_perm.cuid == 123 && st.shm_perm.cgid == 456);
    st.shm_perm.uid = 65536;
    CHECK(shmctl(id, IPC_SET, &st) == -1 && errno == EINVAL);
    CHECK(shmctl(id, IPC_STAT, &st) == 0 && st.shm_perm.uid == 123);
    st.shm_perm.uid = 124;
    st.shm_perm.gid = 457;
    CHECK(shmctl(id, IPC_SET, &st) == 0);
    change(125, 458, 0);
    CHECK(shmat(id, NULL, SHM_RDONLY) == (void *)-1 && errno == EACCES);
    CHECK(shmctl(id, IPC_RMID, NULL) == -1 && errno == EPERM);
    change(124, 457, 0);
    CHECK(shmctl(id, IPC_STAT, &st) == 0);
    CHECK(st.shm_perm.cuid == 123 && st.shm_perm.cgid == 456);
    CHECK(st.shm_perm.uid == 124 && st.shm_perm.gid == 457);
    char *data = shmat(id, NULL, 0);
    CHECK(data != (void *)-1);
    *data = 'x';
    CHECK(shmdt(data) == 0);
    change(123, 456, 0);
    const char *alias = shmat(id, NULL, SHM_RDONLY);
    CHECK(alias != (void *)-1 && *alias == 'x');
    CHECK(shmctl(id, IPC_RMID, NULL) == 0 && shmdt(alias) == 0);
    change(0, 0, 0);
}

static void test_group_and_capability_changes(void) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        // This list is longer than the supervisor's first status read.
        gid_t groups[2048];
        for (int i = 0; i < 2048; ++i) groups[i] = 65535 - i;
        CHECK(setgroups(2048, groups) == 0);
        CHECK(setgroups(2048, groups) == 0);
        CHECK(getgroups(2048, groups) == 2048);
        for (int i = 0; i < 2048; ++i) CHECK(groups[i] == (gid_t)(65535 - 2047 + i));
        test_large_group_access(groups);
        groups[1] = 65536;
        CHECK(setgroups(2, groups) == -1 && errno == EINVAL);
        CHECK(syscall(SYS_setgroups, 65537, NULL) == -1 && errno == EINVAL);
        CHECK(syscall(SYS_setgroups, 1, NULL) == -1 && errno == EFAULT);
        CHECK(getgroups(0, NULL) == 2048);

        struct __user_cap_header_struct h = {0};
        struct __user_cap_data_struct caps[2];
        CHECK(syscall(SYS_capset, &h, NULL) == -1 && errno == EINVAL);
        CHECK(h.version == _LINUX_CAPABILITY_VERSION_3);
        CHECK(syscall(SYS_capget, &h, caps) == 0);
        h.pid = 0x7fffffff;
        CHECK(syscall(SYS_capset, &h, caps) == -1 && errno == EPERM);
        h.pid = syscall(SYS_gettid);
        CHECK(syscall(SYS_capset, &h, NULL) == -1 && errno == EFAULT);
        const unsigned int group = 1u << CAP_SETGID;
        CHECK((caps[0].effective & group) && (caps[0].permitted & group));
        caps[0].effective &= ~group;
        CHECK(syscall(SYS_capset, &h, caps) == 0);
        CHECK(setgroups(0, NULL) == -1 && errno == EPERM);
        CHECK(getgroups(0, NULL) == 2048);
        CHECK(getgroups(2048, groups) == 2048);
        CHECK(setgroups(2048, groups) == -1 && errno == EPERM);
        CHECK(syscall(SYS_capget, &h, caps) == 0);
        CHECK(!(caps[0].effective & group) && (caps[0].permitted & group));
        caps[0].effective |= group;
        h.version = _LINUX_CAPABILITY_VERSION_1;
        CHECK(syscall(SYS_capset, &h, caps) == 0);
        CHECK(setgroups(0, NULL) == 0);
        CHECK(getgroups(0, NULL) == 0);
        h.version = _LINUX_CAPABILITY_VERSION_2;
        caps[0].permitted &= ~group;
        CHECK(syscall(SYS_capset, &h, caps) == -1 && errno == EPERM);
        caps[0].effective &= ~group;
        CHECK(syscall(SYS_capset, &h, caps) == 0);
        caps[0].permitted |= group;
        CHECK(syscall(SYS_capset, &h, caps) == -1 && errno == EPERM);
        CHECK(setgroups(0, NULL) == -1 && errno == EPERM);
        CHECK(syscall(SYS_capget, &h, caps) == 0);
        CHECK(!(caps[0].effective & group) && !(caps[0].permitted & group));
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

// A reader initially owns the queue. After a second transfer it has
// group access only through a supplementary GID, or no access at all.
// The empty queue ensures a receive cannot finish before the transfer.
static void test_queue_transfer(int member) {
    int queue = msgget(IPC_PRIVATE, 0600);
    struct msqid_ds state;
    CHECK(queue >= 0 && msgctl(queue, IPC_STAT, &state) == 0);
    state.msg_perm.uid = 124;
    state.msg_perm.gid = 457;
    CHECK(msgctl(queue, IPC_SET, &state) == 0);
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    struct { long type; char payload[4]; } message = {1, "msg"};
    if (child == 0) {
        CHECK(close(ready[0]) == 0);
        gid_t groups[] = {456, 789};
        CHECK(setgroups(2, groups) == 0);
        change(124, 457, 1);
        CHECK(getgroups(0, NULL) == 2);
        CHECK(msgctl(queue, IPC_STAT, &state) == 0 && state.msg_perm.uid == 124);
        memset(&message, 0, sizeof(message));
        CHECK(write(ready[1], "!", 1) == 1);
        ssize_t got = msgrcv(queue, &message, 4, 0, 0);
        if (member) CHECK(got == 4 && message.type == 1 && !memcmp(message.payload, "msg", 4));
        else CHECK(got == -1 && errno == EACCES);
        _exit(0);
    }
    char marker;
    CHECK(close(ready[1]) == 0);
    CHECK(read(ready[0], &marker, 1) == 1 && marker == '!');
    CHECK(close(ready[0]) == 0);
    state.msg_perm.uid = 125;
    state.msg_perm.gid = member ? 789 : 788;
    state.msg_perm.mode = 0240;
    CHECK(msgctl(queue, IPC_SET, &state) == 0);
    CHECK(msgsnd(queue, &message, 4, IPC_NOWAIT) == 0);
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    CHECK(msgctl(queue, IPC_RMID, NULL) == 0);
}

// A fork gets a fresh adjustment list. CLONE_SYSVSEM shares it even
// across different process IDs, until the last participant exits.
static void test_sem_undo(int semid) {
    pid_t child = fork();
    CHECK(child >= 0);
    int status;
    if (!child) {
        struct sembuf adjust = {0, 1, SEM_UNDO};
        CHECK(semop(semid, &adjust, 1) == 0);
        pid_t peer = syscall(SYS_clone, CLONE_SYSVSEM | SIGCHLD, NULL, NULL, NULL, 0);
        CHECK(peer >= 0);
        if (!peer) {
            adjust.sem_op = 2;
            CHECK(semop(semid, &adjust, 1) == 0);
            _exit(0);
        }
        CHECK(waitpid(peer, &status, 0) == peer && status == 0);
        CHECK(semctl(semid, 0, GETVAL) == 3);
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    struct sembuf empty = {0, 0, 0};
    struct timespec limit = {.tv_sec = 2};
    CHECK(semtimedop(semid, &empty, 1, &limit) == 0);
    CHECK(semctl(semid, 0, GETVAL) == 0);
}

static void check_death_signal(int expected) {
    int current = -1;
    CHECK(prctl(PR_GET_PDEATHSIG, &current, 0, 0, 0) == 0);
    CHECK(current == expected);
}

// The worker is the child's parent thread. The process leader
// survives to reap the child and check the signal sender's PID.
struct parent_worker {
    pid_t child;
    int ready[2];
};

static void *parent_thread(void *arg) {
    struct parent_worker *state = arg;
    pid_t parent = getpid();
    state->child = fork();
    CHECK(state->child >= 0);
    if (state->child) {
        char byte;
        CHECK(read(state->ready[0], &byte, 1) == 1 && byte == 'x');
        return NULL;
    }
    check_death_signal(0);
    CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0) == 0);
    check_death_signal(SIGUSR1);
    CHECK(prctl(PR_SET_PDEATHSIG, 65, 0, 0, 0) == -1 && errno == EINVAL);
    check_death_signal(SIGUSR1);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(write(state->ready[1], "x", 1) == 1);
    struct timespec limit = {.tv_sec = 4};
    siginfo_t info = {0};
    CHECK(sigtimedwait(&mask, &info, &limit) == SIGUSR1);
    CHECK(info.si_pid == parent && info.si_uid == getuid() && getppid() == parent);
    check_death_signal(SIGUSR1);
    CHECK(prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) == 0);
    check_death_signal(0);
    _exit(0);
}

static void test_parent_thread(void) {
    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &mask, &old) == 0);
    struct parent_worker state = {0};
    CHECK(pipe(state.ready) == 0);
    pthread_t worker;
    CHECK(pthread_create(&worker, NULL, parent_thread, &state) == 0);
    CHECK(pthread_join(worker, NULL) == 0);
    int status;
    CHECK(waitpid(state.child, &status, 0) == state.child && status == 0);
    close(state.ready[0]);
    close(state.ready[1]);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
}

static void test_timers(void) {
    struct sigevent silent = {.sigev_notify = SIGEV_NONE};
    struct itimerspec value = {.it_interval.tv_nsec = 51, .it_value.tv_sec = 60};
    struct itimerspec old;
    int timer = -1;
    CHECK(syscall(SYS_timer_create, CLOCK_MONOTONIC, &silent, &timer) == 0);
    CHECK(syscall(SYS_timer_settime, timer, 0, &value, &old) == 0);
    CHECK(old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0);
    CHECK(syscall(SYS_timer_gettime, timer, &old) == 0);
    CHECK(old.it_value.tv_sec > 0 && old.it_value.tv_sec <= 60 && old.it_interval.tv_nsec == 51);
    CHECK(syscall(SYS_timer_settime, timer, 0, &(struct itimerspec){0}, NULL) == 0);
    CHECK(syscall(SYS_timer_gettime, timer, &old) == 0);
    // Linux backports differ on whether the sampled expiry survives
    // a disarm. Both queries must agree and the interval must be zero.
    int retained = old.it_value.tv_sec > 0;
    CHECK(old.it_interval.tv_sec == 0 && old.it_interval.tv_nsec == 0);
    CHECK(retained ? old.it_value.tv_sec <= 60 :
          (old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0));
    CHECK(syscall(SYS_timer_settime, timer, 0, &value, &old) == 0);
    CHECK(old.it_interval.tv_sec == 0 && old.it_interval.tv_nsec == 0);
    CHECK(retained ? (old.it_value.tv_sec > 0 && old.it_value.tv_sec <= 60) :
          (old.it_value.tv_sec == 0 && old.it_value.tv_nsec == 0));
    CHECK(syscall(SYS_timer_getoverrun, timer) == 0);
    CHECK(syscall(SYS_timer_delete, timer) == 0);
    CHECK(syscall(SYS_timer_gettime, timer, &old) == -1 && errno == EINVAL);

    // Delayed readers must get the timer ID, payload and overrun
    // from the same event, through either signal consumption API.
    int sig = SIGRTMIN + 2;
    sigset_t mask, saved;
    sigemptyset(&mask);
    sigaddset(&mask, sig);
    CHECK(sigprocmask(SIG_BLOCK, &mask, &saved) == 0);
    int fd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    CHECK(fd >= 0);
    struct sigevent event = {.sigev_notify = SIGEV_SIGNAL, .sigev_signo = sig,
                              .sigev_value.sival_int = 0x54ab};
    struct itimerspec periodic = {.it_interval.tv_nsec = 1000000, .it_value.tv_nsec = 1};
    CHECK(syscall(SYS_timer_create, CLOCK_MONOTONIC, &event, &timer) == 0 && timer > 0);
    CHECK(syscall(SYS_timer_settime, timer, 0, &periodic, NULL) == 0);
    CHECK(usleep(30000) == 0);
    CHECK(syscall(SYS_timer_getoverrun, timer) == 0);
    siginfo_t info;
    CHECK(sigtimedwait(&mask, &info, &(struct timespec){.tv_sec = 1}) == sig);
    CHECK(info.si_code == SI_TIMER && info.si_timerid == timer && info.si_value.sival_int == 0x54ab);
    CHECK(info.si_overrun > 0 && syscall(SYS_timer_getoverrun, timer) == info.si_overrun);
    CHECK(usleep(30000) == 0);
    struct signalfd_siginfo record;
    CHECK(read(fd, &record, sizeof(record)) == sizeof(record));
    CHECK(record.ssi_signo == (unsigned)sig && record.ssi_code == SI_TIMER);
    CHECK(record.ssi_tid == (unsigned)timer && record.ssi_int == 0x54ab);
    CHECK(record.ssi_overrun > 0 && syscall(SYS_timer_getoverrun, timer) == record.ssi_overrun);
    // A further expiration can arrive before deletion. Its pending
    // signal would terminate a docker exec task on mask restoration.
    CHECK(syscall(SYS_timer_delete, timer) == 0);
    ssize_t n = read(fd, &record, sizeof(record));
    if (n == sizeof(record)) {
        CHECK(record.ssi_signo == (unsigned)sig && record.ssi_code == SI_TIMER);
        CHECK(record.ssi_tid == (unsigned)timer && record.ssi_int == 0x54ab);
        n = read(fd, &record, sizeof(record));
    }
    CHECK(n == -1 && errno == EAGAIN);
    CHECK(close(fd) == 0);
    CHECK(sigprocmask(SIG_SETMASK, &saved, NULL) == 0);
}

// WNOWAIT reports the child's real UID, including after a change in
// Docker's mapped range. Repeated observations must leave it reapable.
static void test_wait_uid(void) {
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        if (!getuid()) CHECK(setresuid(123, 0, 0) == 0);
        _exit(39);
    }
    for (int i = 0; i < 3; ++i) {
        siginfo_t info = {0};
        int flags = WNOWAIT | WEXITED | (i ? WNOHANG : 0);
        CHECK(waitid(P_PID, child, &info, flags) == 0);
        CHECK(info.si_signo == SIGCHLD && info.si_code == CLD_EXITED && info.si_status == 39);
        CHECK(info.si_pid == child && info.si_uid == 123);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == (39 << 8));
}

// A worker changes only its own IDs and virtual parent signal.
static void *init_parent_worker(void *unused) {
    (void)unused;
    check_death_signal(0);
    CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) == 0);
    CHECK(setfsuid(0) == 0);
    check_death_signal(SIGUSR2);
    CHECK(setfsuid(123) == 0);
    check_death_signal(0);
    CHECK(setfsuid(0) == 123);
    CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) == 0);
    CHECK(setfsgid(456) == 0);
    check_death_signal(0);
    CHECK(setfsgid(0) == 456);
    return NULL;
}

// A group still accepts signals after its leader exits. A member's
// own PID is not the process group while it belongs to that job.
static void test_signal_job(void) {
    sigset_t set, old;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    sigaddset(&set, SIGUSR2);
    CHECK(sigprocmask(SIG_BLOCK, &set, &old) == 0);
    pid_t parent = getpid();
    uid_t uid = getuid();
    pid_t job[2];
    for (int i = 0; i < 2; ++i) {
        job[i] = fork();
        CHECK(job[i] >= 0);
        if (job[i] == 0) {
            for (int n = 0; n <= i; ++n) {
                siginfo_t info = {0};
                struct timespec limit = {.tv_sec = 4};
                int wanted = n == 0 ? SIGUSR1 : SIGUSR2;
                sigset_t one;
                sigemptyset(&one);
                sigaddset(&one, wanted);
                CHECK(sigtimedwait(&one, &info, &limit) == wanted);
                CHECK(info.si_pid == parent && info.si_uid == uid);
            }
            _exit(0);
        }
        CHECK(job[i] > 1 && setpgid(job[i], job[0]) == 0);
    }
    CHECK(kill(-job[1], 0) == -1 && errno == ESRCH);
    for (int i = 0; i < 2; ++i) {
        CHECK(kill(-job[0], i == 0 ? SIGUSR1 : SIGUSR2) == 0);
        int status;
        CHECK(waitpid(job[i], &status, 0) == job[i] && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    CHECK(kill(-job[0], 0) == -1 && errno == ESRCH);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
}

// The sender's effective UID can match only the receiver's saved UID.
// Once the receiver drops that saved ID, every positive selector must
// observe the new credentials. SIGCONT still uses the shared session.
static void test_saved_signal_id(void) {
    pid_t sender = fork();
    CHECK(sender >= 0);
    int status;
    if (sender) {
        CHECK(waitpid(sender, &status, 0) == sender && status == 0);
        return;
    }
    sender = getpid();
    int ready[2], release[2];
    CHECK(pipe(ready) == 0 && pipe(release) == 0);
    pid_t child = fork();
    CHECK(child >= 0);
    char token;
    if (!child) {
        close(ready[0]);
        close(release[1]);
        sigset_t mask;
        sigemptyset(&mask);
        sigaddset(&mask, SIGUSR1);
        CHECK(sigprocmask(SIG_BLOCK, &mask, NULL) == 0);
        CHECK(setresuid(124, 124, 123) == 0);
        CHECK(write(ready[1], "a", 1) == 1);
        siginfo_t event = {0};
        struct timespec timeout = {.tv_sec = 5};
        CHECK(sigtimedwait(&mask, &event, &timeout) == SIGUSR1);
        CHECK(event.si_pid == sender && event.si_uid == 125);
        CHECK(setresuid(-1, -1, 124) == 0);
        CHECK(write(ready[1], "b", 1) == 1);
        CHECK(read(release[0], &token, 1) == 1 && token == 'c');
        _exit(0);
    }
    close(ready[1]);
    close(release[0]);
    CHECK(read(ready[0], &token, 1) == 1 && token == 'a');
    int fd = syscall(SYS_pidfd_open, child, 0);
    CHECK(fd >= 0);
    struct __user_cap_header_struct header = { .version = _LINUX_CAPABILITY_VERSION_3 };
    struct __user_cap_data_struct caps[2];
    CHECK(syscall(SYS_capget, &header, caps) == 0);
    if (caps[0].effective & (1U << CAP_KILL)) {
        CHECK(kill(child, 0) == 0);
    } else {
        CHECK(kill(child, 0) == -1 && errno == EPERM);
    }
    CHECK(setresuid(125, 123, 125) == 0);
    CHECK(syscall(SYS_tgkill, child, child, 0) == 0);
    CHECK(syscall(SYS_pidfd_send_signal, fd, 0, NULL, 0) == 0);
    CHECK(kill(child, SIGUSR1) == 0);
    CHECK(read(ready[0], &token, 1) == 1 && token == 'b');
    CHECK(kill(child, 0) == -1 && errno == EPERM);
    CHECK(syscall(SYS_tgkill, child, child, 0) == -1 && errno == EPERM);
    CHECK(syscall(SYS_pidfd_send_signal, fd, 0, NULL, 0) == -1 && errno == EPERM);
    CHECK(kill(child, SIGCONT) == 0);
    CHECK(write(release[1], "c", 1) == 1);
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    _exit(0);
}

// A sender's real UID is visible to the recipient even when the
// effective UID authorizes the send. Dropping all three IDs revokes it.
static void test_signals(void) {
    test_saved_signal_id();
    CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0) == 0);
    pthread_t worker;
    CHECK(pthread_create(&worker, NULL, init_parent_worker, NULL) == 0);
    CHECK(pthread_join(worker, NULL) == 0);
    check_death_signal(SIGUSR1);
    CHECK(prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) == 0);
    check_death_signal(0);
    sigset_t mask, old;
    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);
    CHECK(sigprocmask(SIG_BLOCK, &mask, &old) == 0);
    pid_t parent = getpid();
    int fd = syscall(SYS_pidfd_open, parent, 0);
    CHECK(fd >= 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        CHECK(getppid() == parent);
        check_death_signal(0);
        CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) == 0);
        check_death_signal(SIGUSR2);
        CHECK(setfsuid(123) == 0);
        check_death_signal(0);
        CHECK(setfsuid(0) == 123);
        CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) == 0);
        CHECK(setfsgid(456) == 0);
        check_death_signal(0);
        CHECK(setfsgid(0) == 456);
        CHECK(setresuid(123, 0, 0) == 0);
        CHECK(kill(parent, SIGUSR1) == 0);
        CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) == 0);
        CHECK(setresuid(123, 123, 123) == 0);
        check_death_signal(0);
        CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR2, 0, 0, 0) == 0);
        CHECK(seteuid(0) == -1 && errno == EPERM);
        check_death_signal(SIGUSR2);
        CHECK(prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) == 0);
        check_death_signal(0);
        CHECK(kill(parent, 0) == -1 && errno == EPERM);
        CHECK(syscall(SYS_tgkill, parent, parent, 0) == -1 && errno == EPERM);
        CHECK(syscall(SYS_pidfd_send_signal, fd, 0, NULL, 0) == -1 && errno == EPERM);
        CHECK(kill(parent, SIGCONT) == 0);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    siginfo_t event;
    struct timespec timeout = {.tv_sec = 1};
    CHECK(sigtimedwait(&mask, &event, &timeout) == SIGUSR1);
    CHECK(event.si_pid == child && event.si_uid == 123);
    CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
    close(fd);
}

static void check_unix_sender(int fd, pid_t expected) {
    char data[6] = {0};
    struct iovec vector = { .iov_base = data, .iov_len = sizeof(data) };
    union { struct cmsghdr align; char buf[CMSG_SPACE(sizeof(struct ucred))]; } c;
    struct msghdr m = {
        .msg_iov = &vector, .msg_iovlen = 1,
        .msg_control = c.buf, .msg_controllen = sizeof(c.buf)
    };
    CHECK(recvmsg(fd, &m, MSG_DONTWAIT) == 6 && !memcmp(data, "theirs", 6));
    CHECK(!(m.msg_flags & MSG_CTRUNC));
    struct cmsghdr *hdr = CMSG_FIRSTHDR(&m);
    CHECK(hdr && hdr->cmsg_level == SOL_SOCKET && hdr->cmsg_type == SCM_CREDENTIALS);
    CHECK(hdr->cmsg_len == CMSG_LEN(sizeof(struct ucred)) && !CMSG_NXTHDR(&m, hdr));
    struct ucred credentials;
    memcpy(&credentials, CMSG_DATA(hdr), sizeof(credentials));
    CHECK(credentials.uid == getuid() && credentials.gid == getgid());
    if (credentials.pid != expected)
        dprintf(2, "Unix sender PID %d expected %d for guest %d\n", credentials.pid, expected, getpid());
    CHECK(credentials.pid == expected);
}

static void test_unix_caller(pid_t expected) {
    int kinds[] = {SOCK_DGRAM, SOCK_STREAM, SOCK_SEQPACKET};
    for (unsigned i = 0; i < sizeof(kinds)/sizeof(kinds[0]); ++i) {
        int pair[2], on = 1;
        CHECK(socketpair(AF_UNIX, kinds[i] | SOCK_CLOEXEC, 0, pair) == 0);
        CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
        struct iovec part = { .iov_base = "theirs", .iov_len = 6 };
        struct msghdr msg = { .msg_iov = &part, .msg_iovlen = 1 };
        CHECK(sendmsg(pair[0], &msg, MSG_NOSIGNAL) == 6);
        check_unix_sender(pair[1], expected);
        char body[] = "theirs";
        struct iovec parts[] = { { body, 2 }, { NULL, 0 }, { body + 2, 4 } };
        msg.msg_iov = parts;
        msg.msg_iovlen = 3;
        CHECK(sendmsg(pair[0], &msg, MSG_DONTWAIT) == 6);
        check_unix_sender(pair[1], expected);
        CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
    }
}

// The joining thread still shares the table. Only sends whose scalar
// form is unconditional can run in the sender with this table.
static void *shared_unix_sender(void *argument) {
    pid_t direct = *(pid_t *)argument;
    int pair[2], on = 1;
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) == 0);
    CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
    struct iovec part = { .iov_base = "theirs", .iov_len = 6 };
    struct msghdr msg = { .msg_iov = &part, .msg_iovlen = 1 };
    int modes[] = { MSG_NOSIGNAL, MSG_NOSIGNAL | MSG_DONTWAIT, MSG_DONTWAIT };
    for (size_t i = 0; i < sizeof(modes) / sizeof(*modes); ++i) {
        CHECK(sendmsg(pair[0], &msg, modes[i]) == 6);
        check_unix_sender(pair[1], (modes[i] & MSG_NOSIGNAL) ? 0 : direct);
        CHECK(send(pair[0], "theirs", 6, modes[i]) == 6);
        check_unix_sender(pair[1], getpid());
    }
    CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
    return NULL;
}

static void test_completion_sender(void) {
    int pair[2], on = 1;
    CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) == 0);
    CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
    // A shared vector must keep the copied-message path even in the
    // sole traced init task, including after a credential transition.
    struct iovec *parts = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(parts != MAP_FAILED);
    parts[0] = (struct iovec){ "the", 3 };
    parts[1] = (struct iovec){ "irs", 3 };
    struct msghdr msg = { .msg_iov = parts, .msg_iovlen = 2 };
    for (int i = 0; i < 2; ++i) {
        CHECK(sendmsg(pair[0], &msg, 0) == 6);
        check_unix_sender(pair[1], 0);
    }
    CHECK(munmap(parts, 4096) == 0);
    CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
}

static void test_unix_wait(int kind, pid_t expected) {
    int pair[2], size = 4096, on = 1;
    CHECK(socketpair(AF_UNIX, kind | SOCK_CLOEXEC, 0, pair) == 0);
    CHECK(setsockopt(pair[0], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0);
    CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
    struct timeval timeout = { .tv_sec = 3 };
    CHECK(setsockopt(pair[0], SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) == 0);
    char bytes[8192] = {0};
    size_t sent = 0;
    while (sent < 1024 * 1024) {
        ssize_t count = send(pair[0], bytes, 1024, MSG_DONTWAIT);
        if (count == -1 && errno == EAGAIN) break;
        CHECK(count > 0);
        sent += count;
    }
    CHECK(sent && sent < 1024 * 1024);
    struct iovec part = { .iov_base = "theirs", .iov_len = 6 };
    struct mmsghdr item = { .msg_hdr = { .msg_iov = &part, .msg_iovlen = 1 } };
    CHECK(sendmmsg(pair[0], &item, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        usleep(100000);
        while (sent) {
            ssize_t n = recv(pair[1], bytes, sent < sizeof(bytes) ? sent : sizeof(bytes), 0);
            CHECK(n > 0);
            sent -= n;
        }
        _exit(0);
    }
    CHECK(sendmmsg(pair[0], &item, 1, 0) == 1 && item.msg_len == 6);
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
    check_unix_sender(pair[1], expected);
    CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
}

static void test_unix_payload(pid_t expected) {
    CHECK(getuid() == 123 && getgid() == 456);
    test_unix_wait(SOCK_STREAM, expected);
    test_unix_wait(SOCK_SEQPACKET, expected);
    // A traced exec task has a private vector in its own address space.
    pid_t vector_pid = expected;
    int kinds[] = {SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET};
    for (unsigned i = 0; i < sizeof(kinds)/sizeof(kinds[0]); ++i) {
        int pair[2], on = 1;
        CHECK(socketpair(AF_UNIX, kinds[i] | SOCK_CLOEXEC, 0, pair) == 0);
        CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
        struct iovec parts[] = { { "the", 3 }, { NULL, 0 }, { "irs", 3 } };
        struct msghdr msg = { .msg_iov = parts, .msg_iovlen = 3 };
        sigset_t old, mask;
        CHECK(sigemptyset(&mask) == 0 && sigaddset(&mask, SIGPIPE) == 0);
        CHECK(sigprocmask(SIG_BLOCK, &mask, &old) == 0);
        CHECK(sendmsg(pair[0], &msg, MSG_DONTWAIT | MSG_NOSIGNAL) == 6);
        CHECK(sigprocmask(SIG_SETMASK, &old, NULL) == 0);
        // A blocked SIGPIPE requires the copied path to honor NOSIGNAL.
        check_unix_sender(pair[1], 0);
        CHECK(sendmsg(pair[0], &msg, MSG_DONTWAIT) == 6);
        check_unix_sender(pair[1], vector_pid);
        struct mmsghdr batch[2] = { { .msg_hdr = msg }, { .msg_hdr = msg } };
        CHECK(sendmmsg(pair[0], batch, 2, MSG_DONTWAIT) == 2);
        CHECK(batch[0].msg_len == 6 && batch[1].msg_len == 6);
        check_unix_sender(pair[1], 0);
        check_unix_sender(pair[1], 0);
        // The ordinary direct syscall still reports the guest PID.
        CHECK(sendto(pair[0], "theirs", 6, 0, NULL, 0) == 6);
        check_unix_sender(pair[1], getpid());
        struct iovec many[1025] = {0};
        many[0] = parts[0];
        many[1023] = parts[2];
        struct msghdr wide = { .msg_iov = many, .msg_iovlen = 1024 };
        CHECK(sendmsg(pair[0], &wide, 0) == 6);
        check_unix_sender(pair[1], vector_pid);
        wide.msg_iovlen = 1025;
        CHECK(sendmsg(pair[0], &wide, 0) == -1 && errno == EMSGSIZE);
        CHECK(sendmsg(pair[0], &msg, MSG_OOB) == -1 && errno == EOPNOTSUPP);
        struct sockaddr name = { .sa_family = AF_UNIX };
        msg.msg_name = &name;
        msg.msg_namelen = sizeof(name);
        CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EOPNOTSUPP);
        msg.msg_name = NULL;
        msg.msg_namelen = 0;
        union { struct cmsghdr align; char buf[CMSG_SPACE(sizeof(struct ucred))]; } c = {0};
        msg.msg_control = c.buf;
        msg.msg_controllen = sizeof(c.buf);
        struct cmsghdr *hdr = CMSG_FIRSTHDR(&msg);
        hdr->cmsg_level = SOL_SOCKET;
        hdr->cmsg_type = SCM_CREDENTIALS;
        hdr->cmsg_len = CMSG_LEN(sizeof(struct ucred));
        struct ucred self = { .pid = getpid(), .uid = getuid(), .gid = getgid() };
        memcpy(CMSG_DATA(hdr), &self, sizeof(self));
        if (vector_pid) {
            CHECK(sendmsg(pair[0], &msg, 0) == 6);
            check_unix_sender(pair[1], vector_pid);
            self.pid++;
            memcpy(CMSG_DATA(hdr), &self, sizeof(self));
        }
        CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EPERM);
        hdr->cmsg_type = SCM_RIGHTS;
        hdr->cmsg_len = CMSG_LEN(sizeof(int));
        msg.msg_controllen = CMSG_SPACE(sizeof(int));
        memcpy(CMSG_DATA(hdr), &pair[1], sizeof(int));
        CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EPERM);
        msg.msg_control = NULL;
        msg.msg_controllen = 0;
        parts[2] = (struct iovec){ .iov_base = NULL, .iov_len = 1 };
        CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EFAULT);
        static char more[65533], received[65535];
        memset(more, 'x', sizeof(more));
        parts[2] = (struct iovec){ .iov_base = more, .iov_len = sizeof(more) };
        if (kinds[i] == SOCK_STREAM) {
            struct mmsghdr large[2] = { { .msg_hdr = msg }, { .msg_hdr = msg, .msg_len = 99 } };
            CHECK(sendmmsg(pair[0], large, 2, MSG_DONTWAIT) == 1);
            CHECK(large[0].msg_len == sizeof(received) && large[1].msg_len == 99);
            CHECK(recv(pair[1], received, sizeof(received), MSG_WAITALL) == sizeof(received));
            CHECK(!memcmp(received, "the", 3) && !memcmp(received + 3, more, sizeof(received) - 3));
        } else {
            CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EMSGSIZE);
        }
        char empty;
        CHECK(recv(pair[1], &empty, 1, MSG_DONTWAIT) == -1 && errno == EAGAIN);
        CHECK(close(pair[0]) == 0 && close(pair[1]) == 0);
    }
}

// Send through the same descriptor before and after changes to the
// primary IDs and group list. No callback may keep a previous identity.
static void test_unix_transitions(int direct) {
    test_completion_sender();
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        int pair[2], on = 1;
        CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair) == 0);
        CHECK(setsockopt(pair[1], SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) == 0);
        struct iovec parts[] = { { "the", 3 }, { "irs", 3 } };
        struct msghdr msg = { .msg_iov = parts, .msg_iovlen = 2 };
        CHECK(setresgid(456, 456, 456) == 0);
        CHECK(sendmsg(pair[0], &msg, 0) == 6);
        check_unix_sender(pair[1], direct ? getpid() : 0);
        CHECK(setegid(457) == 0);
        CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EPERM);
        msg.msg_iovlen = 1;
        CHECK(sendmsg(pair[0], &msg, 0) == -1 && errno == EPERM);
        msg.msg_iovlen = 2;
        CHECK(setegid(456) == 0);
        gid_t groups[2048];
        for (unsigned i = 0; i < 2048; ++i) groups[i] = 1000 + i;
        CHECK(setgroups(2048, groups) == 0);
        CHECK(sendmsg(pair[0], &msg, 0) == 6);
        check_unix_sender(pair[1], direct ? getpid() : 0);
        CHECK(setresgid(457, 457, 457) == 0);
        CHECK(sendmsg(pair[0], &msg, 0) == 6);
        check_unix_sender(pair[1], direct ? getpid() : 0);
        CHECK(setresuid(123, 123, 123) == 0);
        for (int i = 0; i < 8; ++i) {
            CHECK(sendmsg(pair[0], &msg, 0) == 6);
            check_unix_sender(pair[1], direct ? getpid() : 0);
        }
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && status == 0);
}

// A non-root docker exec owns its proc memory file even on the notify
// platform. Exercise the synchronous and parked reply paths, including
// ranges for which the sender's mappings are unrelated to the receiver.
static void test_ipc_output(void) {
    char *pages = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(pages != MAP_FAILED);
    int q = msgget(IPC_PRIVATE, 0600);
    int s = semget(IPC_PRIVATE, 3, 0600);
    CHECK(q >= 0 && s >= 0);
    struct msqid_ds *m = (struct msqid_ds *)(pages + 4096 - 32);
    CHECK(msgctl(q, IPC_STAT, m) == 0 && m->msg_perm.uid == geteuid());
    struct msginfo mi;
    CHECK(msgctl(0, IPC_INFO, (struct msqid_ds *)&mi) >= 0 && mi.msgmni > 0);
    struct semid_ds ss;
    struct seminfo si;
    CHECK(semctl(s, 0, IPC_STAT, &ss) == 0 && ss.sem_nsems == 3);
    CHECK(semctl(0, 0, IPC_INFO, &si) >= 0 && si.semmni > 0);
    unsigned short values[] = {7, 22, 3};
    unsigned short *out = (unsigned short *)(pages + 4094);
    CHECK(semctl(s, 0, SETALL, values) == 0);
    CHECK(semctl(s, 0, GETALL, out) == 0 && !memcmp(out, values, sizeof(values)));
    CHECK(mprotect(pages + 4096, 4096, PROT_READ) == 0);
    CHECK(semctl(s, 0, GETALL, out) == -1 && errno == EFAULT);
    CHECK(msgctl(q, IPC_STAT, m) == -1 && errno == EFAULT);
    CHECK(mprotect(pages + 4096, 4096, PROT_READ | PROT_WRITE) == 0);
    CHECK(semctl(s, 0, IPC_RMID) == 0);

    const char *name = "/ipc-output";
    struct mq_attr attr = {.mq_maxmsg = 2, .mq_msgsize = 16};
    mqd_t posix = mq_open(name, O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
    CHECK(posix >= 0 && mq_unlink(name) == 0);
    struct mq_attr *state = (struct mq_attr *)(pages + 4096 - 16);
    CHECK(mq_getattr(posix, state) == 0 && state->mq_msgsize == 16);
    state->mq_flags = O_NONBLOCK;
    CHECK(syscall(SYS_mq_getsetattr, posix, state, state) == 0);
    CHECK(state->mq_flags == 0 && state->mq_maxmsg == 2 && state->mq_msgsize == 16);
    CHECK(mq_setattr(posix, &attr, state) == 0 && state->mq_flags == O_NONBLOCK);
    struct record { long type; char bytes[8]; };
    struct record payload = {7, "data"};
    struct record *record = (struct record *)(pages + 4096 - 8);
    for (int delayed = 0; delayed <= 1; ++delayed) {
        int done[2] = {-1, -1};
        pid_t child = -1;
        if (delayed) {
            CHECK(pipe(done) == 0);
            child = fork();
            CHECK(child >= 0);
        }
        if (child <= 0) {
            if (!child) {
                CHECK(close(done[1]) == 0 && munmap(pages, 8192) == 0);
                usleep(30000);
            }
            CHECK(msgsnd(q, &payload, 4, 0) == 0);
            if (!child) usleep(30000);
            CHECK(mq_send(posix, "data", 4, 59) == 0);
            if (!child) {
                char ok;
                CHECK(read(done[0], &ok, 1) == 1);
                _exit(0);
            }
        }
        memset(record, 0, sizeof(*record));
        CHECK(msgrcv(q, record, 8, 0, 0) == 4);
        CHECK(record->type == 7 && !memcmp(record->bytes, "data", 4));
        unsigned rank = 0;
        char *data = pages + 4094;
        CHECK(mq_receive(posix, data, 16, &rank) == 4 && rank == 59 && !memcmp(data, "data", 4));
        if (delayed) {
            int status;
            CHECK(close(done[0]) == 0 && write(done[1], "x", 1) == 1 && close(done[1]) == 0);
            CHECK(waitpid(child, &status, 0) == child && status == 0);
        }
    }
    CHECK(msgctl(q, IPC_RMID, NULL) == 0 && mq_close(posix) == 0);
    CHECK(munmap(pages, 8192) == 0);
}

static void test_fixed_groups(int count) {
    gid_t groups[2] = {0};
    CHECK(getuid() == 123 && getgid() == 456);
    CHECK(getgroups(0, NULL) == count && getgroups(2, groups) == count);
    for (int i = 0; i < count; ++i) CHECK(groups[i] == 456);
    FILE *status = fopen("/proc/self/status", "r");
    CHECK(status);
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), status)) {
        if (strncmp(line, "Groups:", 7) != 0) continue;
        unsigned int a, b, c;
        int n = sscanf(line + 7, "%u %u %u", &a, &b, &c);
        if (count) CHECK(n == 2 && a == 456 && b == 456);
        else CHECK(n == EOF);
        found = 1;
    }
    CHECK(found && fclose(status) == 0);
    CHECK(setgroups(0, NULL) == -1 && errno == EPERM);
    test_peer_credentials();
    test_completion_sender();
    int fd = open("/permit", O_RDONLY);
    CHECK(fd >= 0 && close(fd) == 0);
    CHECK(open("/deny", O_RDONLY) == -1 && errno == EACCES);
}

int main(int argc, char **argv) {
    if (argc == 2 && (!strcmp(argv[1], "unix-credentials") || !strcmp(argv[1], "unix-credentials-notify"))) {
        pid_t sender = !strcmp(argv[1], "unix-credentials") ? getpid() : 0;
        test_unix_caller(sender);
        test_unix_payload(sender);
        pthread_t peer;
        CHECK(pthread_create(&peer, NULL, shared_unix_sender, &sender) == 0);
        CHECK(pthread_join(peer, NULL) == 0);
        puts("Docker mapped Unix sender checks passed");
        return 0;
    }
    if (argc == 2 && (!strcmp(argv[1], "fixed-2") || !strcmp(argv[1], "fixed-0"))) {
        test_fixed_groups(argv[1][6] - '0');
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "pointer-changes") == 0) {
        test_unix_caller(0);
        // The notification-only backend cannot prove a bit's lifetime.
        CHECK(prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) == -1 && errno == EPERM);
        CHECK(prctl(PR_GET_KEEPCAPS, 0, 0, 0, 0) == 0);
        if (geteuid() == 0) {
            unchanged_credentials(0, 0);
            test_unix_transitions(0);
            test_ipc_membership();
            test_shm_transfer();
            test_cap_transitions();
            test_group_and_capability_changes();
            // The final ID lies well beyond one 64 KiB request buffer.
            static gid_t all[65536];
            for (int i = 0; i < 65536; ++i) all[i] = 65535 - i;
            CHECK(setgroups(65536, all) == 0);
            CHECK(setgroups(65536, all) == 0);
            all[65535] = 65536;
            CHECK(setgroups(65536, all) == -1 && errno == EINVAL);
            CHECK(getgroups(65536, all) == 65536);
            for (int i = 0; i < 65536; ++i) CHECK(all[i] == (gid_t)i);
            CHECK(setgroups(0, NULL) == 0);
        } else {
            unchanged_credentials(123, 456);
            test_unix_payload(0);
            CHECK(setgroups(0, NULL) == -1 && errno == EPERM);
        }
        struct __user_cap_header_struct header = {0};
        CHECK(syscall(SYS_capset, &header, NULL) == -1 && errno == EINVAL);
        CHECK(header.version == _LINUX_CAPABILITY_VERSION_3);
        test_peer_credentials();
        test_shm_pids();
        test_ipc_output();
        puts("Docker pointer credential checks passed");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "empty-after-exec") == 0) {
        empty_caps(0);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "empty-capabilities") == 0) {
        CHECK(getuid() == 0);
        test_keep_caps();
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "after-thread-exec") == 0) {
        thread_ids(123, 456);
        thread_limits();
        test_unix_caller(getpid());
        puts("Docker thread credentials passed");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "metadata") == 0) {
        test_watch_instances();
        test_queue_metadata();
        puts("Docker queue metadata passed");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "notify") == 0) {
        test_queue_signals();
        puts("Docker queue notifications passed");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "groups") == 0) {
        gid_t groups[2048];
        for (int i = 0; i < 2048; ++i) groups[i] = 65535 - i;
        CHECK(setgroups(2048, groups) == 0);
        change(124, 457, 1);
        struct mq_attr shape = { .mq_maxmsg = 1, .mq_msgsize = 16 };
        mqd_t actor = mq_open("/actor-wait", O_CREAT | O_EXCL | O_RDWR, 0600, &shape);
        CHECK(actor >= 0 && mq_unlink("/actor-wait") == 0);
        int fd = open("/tmp/actor-groups", O_CREAT | O_EXCL | O_RDWR, 0600);
        CHECK(fd >= 0);
        for (int i = 0; i < 3; ++i) {
            int repeated = open("/tmp/actor-groups", O_RDWR);
            CHECK(repeated >= 0 && close(repeated) == 0);
        }
        // Keep this identity active and an unlinked private receive
        // pending while Docker exec checks an independent queue.
        char msg[16];
        struct timespec until;
        CHECK(clock_gettime(CLOCK_REALTIME, &until) == 0);
        until.tv_sec += 60;
        CHECK(mq_timedreceive(actor, msg, sizeof(msg), NULL, &until) == -1 && errno == ETIMEDOUT);
        CHECK(mq_close(actor) == 0);
        return 0;
    }
    if (argc == 2) {
        identity(123, 123, 456, 456);
        test_unix_caller(getpid());
        test_unix_payload(getpid());
        CHECK(prctl(PR_SET_PDEATHSIG, SIGUSR1, 0, 0, 0) == 0);
        check_death_signal(SIGUSR1);
        CHECK(prctl(PR_SET_PDEATHSIG, 0, 0, 0, 0) == 0);
        check_death_signal(0);
        unchanged_credentials(123, 456);
        CHECK(prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) == 3);
        test_keep_caps();
        CHECK(prctl(PR_CAPBSET_READ, CAP_SETUID, 0, 0, 0) == 0);
        test_virtual_files();
        test_timers();
        test_parent_thread();
        test_signal_job();
        test_wait_uid();
        test_peer_credentials();
        test_shm_pids();
        test_ipc_output();
        test_queues(0);
        return 0;
    }
    identity(0, 0, 0, 0);
    CHECK(prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) == 2);
    unchanged_credentials(0, 0);
    test_unix_caller(getpid());
    test_unix_transitions(1);
    test_virtual_files();
    test_timers();
    test_parent_thread();
    test_signal_job();
    test_wait_uid();
    test_peer_credentials();
    test_reaped_peer(LIVE_CREDENTIALS);
    test_reaped_peer(LIVE_NAME);
    test_reaped_peer(WAITABLE_GROUPS);
    test_reaped_peer(REAPED_GROUPS);
    test_shm_pids();
    test_thread_credentials();
    test_queue_transfer(1);
    test_queue_transfer(0);
    test_files();
    test_signals();
    test_transitions();
    test_saved_ids();
    test_cap_transitions();
    test_ipc_membership();
    test_shm_transfer();
    test_group_and_capability_changes();
    gid_t groups[] = {789, 456, 456};
    CHECK(setgroups(3, groups) == 0);
    gid_t same[] = {456, 789, 456};
    CHECK(setgroups(3, same) == 0);
    CHECK(getgroups(0, NULL) == 3);
    CHECK(getgroups(2, groups) == -1 && errno == EINVAL);
    CHECK(getgroups(3, groups) == 3);
    CHECK(groups[0] == 456 && groups[1] == 456 && groups[2] == 789);
    change(123, 456, 1);
    test_queues(1);
    int q = msgget(IPC_PRIVATE, 0640);
    int s = semget(IPC_PRIVATE, 1, 0640);
    int mem = shmget(IPC_PRIVATE, 4096, 0640);
    CHECK(q >= 0 && s >= 0 && mem >= 0);
    test_sem_undo(s);
    struct msqid_ds queue;
    struct semid_ds sem;
    struct shmid_ds segment;
    CHECK(msgctl(q, IPC_STAT, &queue) == 0);
    CHECK(semctl(s, 0, IPC_STAT, &sem) == 0);
    CHECK(shmctl(mem, IPC_STAT, &segment) == 0);
    check_owner(&queue.msg_perm, 123, 456);
    check_owner(&sem.sem_perm, 123, 456);
    check_owner(&segment.shm_perm, 123, 456);
    char *mapping = shmat(mem, NULL, 0);
    CHECK(mapping != (void *)-1);
    mapping[0] = 'b';
    CHECK(shmdt(mapping) == 0);

    // Supplementary membership permits reads, never ownership changes.
    change(124, 457, 1);
    CHECK(msgctl(q, IPC_STAT, &queue) == 0);
    CHECK(semctl(s, 0, IPC_STAT, &sem) == 0);
    mapping = shmat(mem, NULL, SHM_RDONLY);
    CHECK(mapping != (void *)-1 && mapping[0] == 'b');
    CHECK(shmdt(mapping) == 0);
    CHECK(msgctl(q, IPC_SET, &queue) == -1 && errno == EPERM);
    segment.shm_perm.uid = 124;
    segment.shm_perm.gid = 457;
    CHECK(shmctl(mem, IPC_SET, &segment) == -1 && errno == EPERM);
    CHECK(shmctl(mem, IPC_STAT, &segment) == 0);
    check_owner(&segment.shm_perm, 123, 456);
    CHECK(semctl(s, 0, SETVAL, 7) == -1 && errno == EACCES);
    CHECK(shmat(mem, NULL, 0) == (void *)-1 && errno == EACCES);
    change(124, 457, 0);
    CHECK(getgroups(0, NULL) == 0);
    CHECK(msgctl(q, IPC_STAT, &queue) == -1 && errno == EACCES);
    CHECK(semctl(s, 0, IPC_STAT, &sem) == -1 && errno == EACCES);
    CHECK(shmctl(mem, IPC_STAT, &segment) == -1 && errno == EACCES);
    CHECK(msgctl(q, IPC_RMID, NULL) == -1 && errno == EPERM);
    CHECK(semctl(s, 0, IPC_RMID) == -1 && errno == EPERM);

    // shmat selects permissions by effective UID and filesystem GID.
    // An isolated root has no CAP_IPC_OWNER override.
    CHECK(shmat(mem, NULL, SHM_RDONLY) == (void *)-1 && errno == EACCES);
    change(0, 457, 0);
    CHECK(setfsgid(456) == 457);
    mapping = shmat(mem, NULL, SHM_RDONLY);
    CHECK(mapping != (void *)-1 && mapping[0] == 'b');
    CHECK(shmdt(mapping) == 0);
    CHECK(shmat(mem, NULL, 0) == (void *)-1 && errno == EACCES);
    CHECK(setfsgid(457) == 456);
    CHECK(shmat(mem, NULL, SHM_RDONLY) == (void *)-1 && errno == EACCES);

    // The owner can transfer to mapped IDs. Creator metadata survives.
    change(123, 456, 0);
    segment.shm_perm.uid = 65536;
    CHECK(shmctl(mem, IPC_SET, &segment) == -1 && errno == EINVAL);
    CHECK(shmctl(mem, IPC_STAT, &segment) == 0);
    check_owner(&segment.shm_perm, 123, 456);
    queue.msg_perm.uid = sem.sem_perm.uid = segment.shm_perm.uid = 125;
    queue.msg_perm.gid = sem.sem_perm.gid = segment.shm_perm.gid = 458;
    CHECK(msgctl(q, IPC_SET, &queue) == 0);
    CHECK(semctl(s, 0, IPC_SET, &sem) == 0);
    CHECK(shmctl(mem, IPC_SET, &segment) == 0);
    change(125, 458, 0);
    CHECK(msgctl(q, IPC_STAT, &queue) == 0);
    CHECK(semctl(s, 0, IPC_STAT, &sem) == 0);
    CHECK(shmctl(mem, IPC_STAT, &segment) == 0);
    check_owner(&queue.msg_perm, 125, 458);
    check_owner(&sem.sem_perm, 125, 458);
    check_owner(&segment.shm_perm, 125, 458);
    CHECK(semctl(s, 0, SETVAL, 7) == 0);
    mapping = shmat(mem, NULL, 0);
    CHECK(mapping != (void *)-1 && mapping[0] == 'b');
    mapping[0] = 'c';
    CHECK(shmdt(mapping) == 0);
    change(124, 457, 0);
    CHECK(shmat(mem, NULL, SHM_RDONLY) == (void *)-1 && errno == EACCES);
    // Creator rights remain effective after the owner and group change.
    change(123, 456, 0);
    mapping = shmat(mem, NULL, 0);
    CHECK(mapping != (void *)-1 && mapping[0] == 'c');
    CHECK(shmdt(mapping) == 0);
    CHECK(semctl(s, 0, GETVAL) == 7);
    CHECK(msgctl(q, IPC_RMID, NULL) == 0);
    CHECK(semctl(s, 0, IPC_RMID) == 0);
    CHECK(shmctl(mem, IPC_RMID, NULL) == 0);
    puts("Docker live credentials and IPC ownership passed");
}
