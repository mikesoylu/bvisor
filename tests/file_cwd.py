"""Current directory identity before and after sharing the fs context."""
import errno
import os
import tempfile
import threading


def failure(number, fn, *args):
    try:
        fn(*args)
    except OSError as exc:
        assert exc.errno == number, (number, exc)
    else:
        raise AssertionError((fn, args))


def check(where, expected, parent=None):
    if parent is None:
        assert os.getcwd() == where
    for _ in range(4):
        fd = os.open("item", os.O_RDONLY, dir_fd=parent)
        try:
            assert os.read(fd, 100) == expected
            assert os.fstat(fd).st_ino == os.stat("item", dir_fd=parent).st_ino
        finally:
            os.close(fd)


home = os.open(".", os.O_RDONLY | os.O_DIRECTORY)
with tempfile.TemporaryDirectory(dir="/tmp") as base:
    a, b, renamed = [base + "/" + name for name in ("a", "b", "renamed")]
    for path in a, b:
        os.mkdir(path)
        with open(path + "/item", "wb") as out:
            out.write(os.fsencode(path))
    first = os.open(a, os.O_RDONLY | os.O_DIRECTORY)
    second = os.open(b, os.O_PATH | os.O_DIRECTORY)
    os.chdir(a)
    check(a, os.fsencode(a))
    os.rename(a, renamed)
    os.mkdir(a)
    check(renamed, os.fsencode(a))
    failure(errno.ENOENT, os.chdir, "missing")
    failure(errno.ENOTDIR, os.chdir, "item")
    failure(errno.EBADF, os.fchdir, 123456)
    with open("item") as ordinary:
        failure(errno.ENOTDIR, os.fchdir, ordinary.fileno())
    check(renamed, os.fsencode(a))
    os.fchdir(second)
    check(b, os.fsencode(b))
    check(renamed, os.fsencode(a), first)
    alias = os.dup(first)
    os.dup2(second, first)
    check(b, os.fsencode(b), first)
    os.fchdir(alias)
    check(renamed, os.fsencode(a))

    # The same descriptor table can be copied without sharing cwd.
    # Alternate child lookups and parent lookups at the same relative name.
    for _ in range(4):
        child = os.fork()
        if child == 0:
            check(renamed, os.fsencode(a))
            os.fchdir(second)
            check(b, os.fsencode(b))
            os._exit(0)
        assert os.waitpid(child, 0) == (child, 0)
        check(renamed, os.fsencode(a))

    # A sibling may update the directory without a call in the reader.
    turn = threading.Barrier(2, timeout=10)

    def change():
        for target in [second, alias] * 3:
            os.fchdir(target)
            turn.wait()
            turn.wait()

    peer = threading.Thread(target=change)
    peer.start()
    for path, original in [(b, b), (renamed, a)] * 3:
        turn.wait()
        check(path, os.fsencode(original))
        turn.wait()
    peer.join()
    os.chdir(a)
    os.rmdir(a)
    failure(errno.ENOENT, os.getcwd)
    os.fchdir(home)
    for fd in (first, second, alias, home):
        os.close(fd)
print("directory contexts passed")
