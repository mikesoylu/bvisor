"""Only a verified path in the caller's root may describe a proc magic link."""
import ctypes
import errno
import os
import select
import socket
import tempfile
import threading

lib = ctypes.CDLL(None, use_errno=True)
call = lib.syscall
call.restype = ctypes.c_long


def verify(alias, slot, expected):
    link = b"/proc/" + alias + b"/fd/" + str(slot).encode()
    assert os.readlink(link) == expected, (link, os.readlink(link), expected)
    dst = ctypes.create_string_buffer(8)
    assert call(267, -100, link, dst, 3) == 3
    assert dst.raw == expected[:3] + b"\0" * 5


with tempfile.TemporaryDirectory(dir=b"/tmp") as directory:
    os.chdir(directory)
    initial = directory + b"/file-\xff"
    moved = directory + b"/renamed-\xfe (deleted)"
    with open(initial, "wb") as stream:
        stream.write(b"first")
    fd = os.open(initial, os.O_RDONLY)
    os.rename(initial, moved)
    with open(initial, "wb") as stream:
        stream.write(b"second")
    os.symlink(b"absent", b"symbol")
    symlink = os.open("symbol", os.O_PATH | os.O_NOFOLLOW)
    group = b"%d" % os.getpid()
    task = group + b"/task/%d" % threading.get_native_id()
    aliases = (b"self", b"thread-self", group, task)
    for numeric in (group, task):
        directory_name = b"/proc/" + numeric
        assert os.stat(directory_name) == os.lstat(directory_name)
        try:
            os.readlink(directory_name)
        except OSError as exc:
            assert exc.errno == errno.EINVAL
        else:
            raise AssertionError("numeric process directory looked like a symlink")
    exe = os.readlink(b"/proc/%d/exe" % os.getpid())
    for _ in range(8):
        for alias in aliases:
            verify(alias, fd, moved)
            verify(alias, symlink, directory + b"/symbol")
            root = b"/proc/" + alias
            assert os.readlink(root + b"/cwd") == directory
            assert os.readlink(root + b"/root") == b"/"
            assert os.readlink(root + b"/exe") == exe
    finished = []

    def worker():
        assert call(436, fd, fd, 2) == 0
        other = os.open(initial, os.O_RDONLY)
        if other != fd:
            os.dup2(other, fd)
            os.close(other)
        verify(b"self", fd, moved)
        verify(b"thread-self", fd, initial)
        verify(group, fd, moved)
        verify(group + b"/task/%d" % threading.get_native_id(), fd, initial)
        os.close(fd)
        finished.append(True)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join()
    assert finished == [True]
    bad = b"/proc/self/fd/%d" % fd
    assert call(89, bad, None, 5) == -1 and ctypes.get_errno() == errno.EFAULT
    assert call(89, bad, None, 0) == -1 and ctypes.get_errno() == errno.EINVAL
    os.unlink(moved)
    verify(b"self", fd, moved + b" (deleted)")
    os.close(fd)
    os.close(symlink)
    os.chdir("/")

    # A FIFO can have the same inode type as a pipe and still
    # require a filesystem name instead of a pipefs label.
    fifo = directory + b"/named"
    os.mkfifo(fifo)
    named = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    verify(b"thread-self", named, fifo)
    os.close(named)

for alias in aliases:
    rd, wr = os.pipe2(os.O_NONBLOCK)
    for pin in (rd, wr):
        verify(alias, pin, b"pipe:[%d]" % os.fstat(pin).st_ino)
    os.close(wr)
    assert os.read(rd, 1) == b""
    os.close(rd)
    server, client = socket.socketpair()
    with server, client:
        for peer in (server, client):
            verify(alias, peer.fileno(), b"socket:[%d]" % os.fstat(peer.fileno()).st_ino)
        server.setblocking(False)
        client.close()
        assert server.recv(1) == b""
    event = os.eventfd(0)
    verify(alias, event, b"anon_inode:[eventfd]")
    os.close(event)
    with select.epoll() as poller:
        verify(alias, poller.fileno(), b"anon_inode:[eventpoll]")
print("process links passed")
