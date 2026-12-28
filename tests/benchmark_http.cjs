// Run both ends of a real loopback HTTP connection inside the same guest.
const assert = require('node:assert/strict');
const { once } = require('node:events');
const http = require('node:http');

const count = Number(process.argv[2]);
const concurrency = Math.min(count, 16);

async function main() {
    let served = 0;
    let connections = 0;
    const server = http.createServer((req, res) => {
        const id = Number(req.url.slice('/items/'.length));
        const body = JSON.stringify({ id, name: 'item-' + id, available: id % 2 === 0 });
        res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length });
        res.end(body);
        served++;
    });
    server.on('connection', () => connections++);
    const agent = new http.Agent({ keepAlive: true, maxSockets: concurrency });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const port = server.address().port;
    async function client(start) {
        for (let id = start; id < count; id += concurrency) {
            const request = http.get({ host: '127.0.0.1', port, path: '/items/' + id, agent });
            const [response] = await once(request, 'response');
            assert.equal(response.statusCode, 200);
            let body = '';
            for await (const chunk of response) body += chunk;
            assert.deepEqual(JSON.parse(body), { id, name: 'item-' + id, available: id % 2 === 0 });
        }
    }
    try {
        await Promise.all(Array.from({ length: concurrency }, (_, i) => client(i)));
        assert.equal(served, count);
        assert.equal(connections, concurrency);
    } finally {
        agent.destroy();
        server.close();
        await once(server, 'close');
    }
    console.log(served);
}

main().catch(error => {
    console.error(error);
    process.exitCode = 1;
});
