/* A dynamically linked probe may need fstat before it reaches main.
 * Stay independent of metadata lookups while the outer policy blocks
 * every process_vm_writev in the runtime. */
#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

static unsigned char pages[8192] __attribute__((aligned(4096)));

static int verify(int offset) {
    void *out = pages + offset;
    if (syscall(SYS_uname, out) != -1 || errno != EFAULT) return 2;
    if (syscall(SYS_newfstatat, AT_FDCWD, "/", out, 0) != -1 || errno != EFAULT) return 3;
    if (syscall(SYS_fstat, STDOUT_FILENO, out) != -1 || errno != EFAULT) return 4;
    for (unsigned i = 0; i < sizeof pages; i++) if (pages[i]) return 5;
    return 0;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc > 1) for (;;) pause();
    int status = verify(8);
    return status ? status : verify(4080);
}
