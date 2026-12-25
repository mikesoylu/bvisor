"""Time one READ_MULTISHOT submission on a prefilled pipe."""
import ctypes as c
import errno
import json
import os
import struct
import time

if "Ring" not in globals():
    from uring import Ring, addr


def measure(q, rd, wr, size, count):
    data = c.create_string_buffer((count+1)*size)
    loops = 128
    total = 0
    for batch in range(-12, loops):
        payload = b"".join(struct.pack("<ii", batch, i) + bytes(size-8) for i in range(count))
        assert os.write(wr, payload) == len(payload)
        q.push(31, 1, count+1, offset=10, length=size, buf=addr(data), buf_index=41)
        assert q.submit(1, 1) == 1
        tag, res, flags = q.pop()
        if res < 0:
            return "PROVIDE_BUFFERS returned " + errno.errorcode[-res]
        assert (tag, res, flags) == (1, 0, 0)
        q.push(49, 2, rd, flags=32, buf_index=41)
        start = time.perf_counter_ns()
        n = q.submit(1, count)
        elapsed = time.perf_counter_ns() - start
        if batch >= 0:
            total += elapsed
        assert n == 1
        for i in range(count):
            entry = q.pop()
            if entry[1] < 0:
                return "READ_MULTISHOT returned " + errno.errorcode[-entry[1]]
            assert entry == (2, size, ((10+i) << 16) | 3), entry
        assert data.raw[:len(payload)] == payload
        q.push(14, 3, buf=2)
        assert q.submit(1,2) == 1
        assert sorted((q.pop(),q.pop())) == [(2,-errno.ECANCELED,0),(3,0,0)]
        q.push(32, 4, 1, buf_index=41)
        assert q.submit(1, 1) == 1 and q.pop() == (4, 1, 0)
    return total / (1000 * loops * count)


def run():
    q = Ring(32)
    rd, wr = os.pipe()
    try:
        samples = {}
        for size, count in ((64,1),(64,8),(64,32),(1024,4)):
            value = measure(q, rd, wr, size, count)
            if isinstance(value, str):
                return {"error": value}
            samples[f"read_{size}_x{count}"] = value
        return samples
    finally:
        os.close(rd)
        os.close(wr)
        q.close()


if __name__ == "__main__":
    print(json.dumps(run()))
