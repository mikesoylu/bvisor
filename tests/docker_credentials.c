// Runs in an offline Docker guest. The creator, owner, group member and
// unrelated user are different identities of the same process.
#define _GNU_SOURCE
#include <errno.h>
#include <grp.h>
#include <linux/capability.h>
#include <signal.h>
#include <stdio.h>
#include <sys/fsuid.h>
#include <sys/msg.h>
#include <sys/prctl.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/syscall.h>
#include <sys/wait.h>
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

static void check_owner(struct ipc_perm *p, uid_t user, gid_t group) {
    CHECK(p->uid == user && p->gid == group);
    CHECK(p->cuid == 123 && p->cgid == 456);
}

// Credentials are per-thread. Exercise mapped changes on a child and
// ensure a permanent drop cannot be reversed through another setter.
static void test_transitions(void) {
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

// A sender's real UID is visible to the recipient even when the
// effective UID authorizes the send. Dropping all three IDs revokes it.
static void test_signals(void) {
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
        CHECK(setresuid(123, 0, 0) == 0);
        CHECK(kill(parent, SIGUSR1) == 0);
        CHECK(setresuid(123, 123, 123) == 0);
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

int main(int argc, char **argv) {
    (void)argv;
    if (argc == 2) {
        identity(123, 123, 456, 456);
        return 0;
    }
    identity(0, 0, 0, 0);
    test_signals();
    test_transitions();
    gid_t groups[] = {789, 456, 456};
    CHECK(setgroups(3, groups) == 0);
    CHECK(getgroups(0, NULL) == 3);
    CHECK(getgroups(2, groups) == -1 && errno == EINVAL);
    CHECK(getgroups(3, groups) == 3);
    CHECK(groups[0] == 456 && groups[1] == 456 && groups[2] == 789);
    change(123, 456, 1);
    int q = msgget(IPC_PRIVATE, 0640);
    int s = semget(IPC_PRIVATE, 1, 0640);
    int mem = shmget(IPC_PRIVATE, 4096, 0640);
    CHECK(q >= 0 && s >= 0 && mem >= 0);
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
    CHECK(semctl(s, 0, SETVAL, 7) == -1 && errno == EACCES);
    CHECK(shmat(mem, NULL, 0) == (void *)-1 && errno == EACCES);
    change(124, 457, 0);
    CHECK(getgroups(0, NULL) == 0);
    CHECK(msgctl(q, IPC_STAT, &queue) == -1 && errno == EACCES);
    CHECK(semctl(s, 0, IPC_STAT, &sem) == -1 && errno == EACCES);
    CHECK(shmctl(mem, IPC_STAT, &segment) == -1 && errno == EACCES);
    CHECK(msgctl(q, IPC_RMID, NULL) == -1 && errno == EPERM);
    CHECK(semctl(s, 0, IPC_RMID) == -1 && errno == EPERM);

    // The owner can transfer to mapped IDs. Creator metadata survives.
    change(123, 456, 0);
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
    change(123, 456, 0);
    CHECK(semctl(s, 0, GETVAL) == 7);
    CHECK(msgctl(q, IPC_RMID, NULL) == 0);
    CHECK(semctl(s, 0, IPC_RMID) == 0);
    CHECK(shmctl(mem, IPC_RMID, NULL) == 0);
    puts("Docker live credentials and IPC ownership passed");
}
