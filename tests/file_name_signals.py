"""Returns from name mutations must survive delivery of a signal."""
import os
import signal

alarms = 0


def tick(*args):
    global alarms
    alarms += 1


signal.signal(signal.SIGALRM, tick)
signal.siginterrupt(signal.SIGALRM, False)
base = "/tmp/interrupt"
os.mkdir(base)
os.chdir(base)
fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
signal.setitimer(signal.ITIMER_REAL, .00075, .00075)
try:
    for step in range(384):
        at = fd if step & 1 else None
        os.mkdir("a", dir_fd=at)
        os.symlink("a", "b", dir_fd=at)
        os.rename("a", "c", src_dir_fd=at, dst_dir_fd=at)
        os.link("b", "d", src_dir_fd=at, dst_dir_fd=at, follow_symlinks=False)
        os.unlink("b", dir_fd=at)
        os.unlink("d", dir_fd=at)
        os.rmdir("c", dir_fd=at)
        os.mkfifo("pipe", dir_fd=at)
        os.unlink("pipe", dir_fd=at)
finally:
    signal.setitimer(signal.ITIMER_REAL, 0)

assert alarms and os.listdir(fd) == []
os.close(fd)
os.chdir("/")
os.rmdir(base)
print("name changes passed")
