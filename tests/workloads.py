"""Exercise the guest C toolchain and optional Node.js and OpenJDK workloads."""
import argparse
from pathlib import Path
import subprocess
import tempfile

from benchmark import add_filesystem_option, filesystem_flags


BUILD = r"""
mkdir src
printf '%s\n' '#include <stdio.h>' 'int main(void) { puts("guest build"); return 0; }' > src/app.c
tar czf project.tar.gz src
mkdir build
tar xzf project.tar.gz -C build
cmp src/app.c build/src/app.c
cc -O2 build/src/app.c -o build/app
./build/app
"""

SERVER = r"""
const { Worker } = require('node:worker_threads');
const { once } = require('node:events');
const http = require('node:http');
const fs = require('node:fs/promises');
const assert = require('node:assert/strict');

async function run() {
    const worker = new Worker(
        'require("node:worker_threads").parentPort.postMessage(process.pid)',
        { eval: true });
    const [pid] = await once(worker, 'message');
    assert.equal(pid, 1);

    const server = http.createServer((req, res) => res.end('reply ' + req.url));
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    try {
        const port = server.address().port;
        await Promise.all(Array.from({length: 32}, async (_, i) => {
            const response = await fetch('http://127.0.0.1:' + port + '/' + i);
            const data = await response.text();
            assert.equal(data, 'reply /' + i);
            const file = '/tmp/output' + i;
            await fs.writeFile(file, data);
            assert.equal(await fs.readFile(file, 'utf8'), data);
        }));
        console.log('32 requests');
    } finally {
        server.close();
    }
}
run().catch(e => { console.error(e); process.exitCode = 1; });
"""

JAVA = r"""
cat > Squares.java <<'JAVA'
import java.nio.channels.FileChannel;
import java.nio.file.Path;
import static java.nio.file.StandardOpenOption.*;
import java.util.ArrayList;
import java.util.concurrent.*;

public class Squares {
    public static void main(String[] args) throws Exception {
        var path = Path.of("squares.bin");
        int count = 512;
        if (args.length == 0) {
            try (var output = FileChannel.open(path, CREATE_NEW, READ, WRITE);
                 var pool = Executors.newVirtualThreadPerTaskExecutor()) {
                var map = output.map(FileChannel.MapMode.READ_WRITE, 0, count * 8);
                var work = new ArrayList<Future<?>>();
                for (int i = 0; i < count; i++) {
                    int index = i;
                    var view = map.duplicate();
                    work.add(pool.submit(() -> {
                        if (!Thread.currentThread().isVirtual()) throw new AssertionError();
                        Thread.sleep(1);
                        view.putLong(index * 8, (long) index * index);
                        return null;
                    }));
                }
                for (var result : work) result.get();
                map.force();
            }
        } else {
            try (var input = FileChannel.open(path, READ)) {
                if (input.size() != count * 8) throw new AssertionError();
                var map = input.map(FileChannel.MapMode.READ_ONLY, 0, input.size());
                for (int i = 0; i < count; i++) {
                    if (map.getLong() != (long) i * i) throw new AssertionError(i);
                }
            }
            System.out.println("512 virtual threads");
        }
    }
}
JAVA
/jdk/bin/javac -J-Xmx96m Squares.java
/jdk/bin/java -Xmx96m Squares
/jdk/bin/java -Xmx96m Squares verify
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", default="./runb")
    parser.add_argument("--node", type=Path, help="path to a standalone Node.js executable")
    parser.add_argument("--jdk", type=Path, help="path to a JDK 21+ home directory")
    parser.add_argument("--jdk-config", type=Path, help="external Debian JDK configuration directory")
    add_filesystem_option(parser)
    args = parser.parse_args()
    if args.jdk_config and not args.jdk:
        parser.error("--jdk-config requires --jdk")
    with tempfile.TemporaryDirectory(prefix="bvisor-apps-") as tmp:
        base = [args.runtime, "--root", tmp, *filesystem_flags(args.proxy), "do", "--cwd", "/tmp"]
        jobs = [(["/bin/sh", "-ec", BUILD], "guest build")]
        if args.node:
            node = args.node.resolve(strict=True)
            jobs.append((["--volume", f"{node}:/node:ro", "/node", "-e", SERVER], "32 requests"))
        if args.jdk:
            jdk = args.jdk.resolve(strict=True)
            mounts = ["--volume", f"{jdk}:/jdk:ro"]
            if args.jdk_config:
                config = args.jdk_config.resolve(strict=True)
                mounts += ["--volume", f"{config}:/etc/{config.name}:ro"]
            jobs.append(([*mounts, "/bin/sh", "-ec", JAVA], "512 virtual threads"))
        for command, expected in jobs:
            output = subprocess.check_output(base + command, text=True, timeout=45, stdin=subprocess.DEVNULL)
            if output != expected + "\n":
                raise RuntimeError((expected, output))
            print(args.proxy, expected, "passed")


if __name__ == "__main__":
    main()
