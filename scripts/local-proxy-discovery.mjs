import net from 'node:net';
import { once } from 'node:events';

const defaultPorts = [7890, 7897, 10808, 10809, 2080, 1080, 8080];

function handshake(port, message, inspect) {
  return new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port });
    let response = Buffer.alloc(0);
    const finish = result => { socket.destroy(); resolve(result); };
    socket.setTimeout(600, () => finish(null));
    socket.once('error', () => finish(null));
    socket.once('close', () => finish(null));
    socket.once('connect', () => socket.write(message));
    socket.on('data', chunk => {
      response = Buffer.concat([response, chunk]);
      const result = inspect(response);
      if (result !== undefined || response.length > 2048) finish(result ?? null);
    });
  });
}

export async function scanLocalProxies(ports = defaultPorts) {
  const target = net.createServer(socket => {
    socket.on('error', () => {});
    socket.setTimeout(1000, () => socket.destroy());
    socket.end();
  });
  target.listen(0, '127.0.0.1');
  await once(target, 'listening');
  const authority = `127.0.0.1:${target.address().port}`;
  try {
    const results = await Promise.all(ports.flatMap(port => [
      handshake(port, Buffer.from([5, 1, 0]), bytes => bytes.length < 2 ? undefined : bytes[0] === 5 && bytes[1] === 0 ? { address: `socks5://127.0.0.1:${port}`, usable: true } : null),
      handshake(port, `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`, bytes => {
        const line = bytes.toString('latin1').split('\r\n');
        if (line.length < 2) return undefined;
        const status = /^HTTP\/1\.[01] (\d{3})\b/.exec(line[0])?.[1];
        if (status !== '200' && status !== '407') return null;
        return { address: `http://127.0.0.1:${port}`, usable: status === '200' };
      }),
    ]));
    return results.filter(Boolean);
  } finally { target.close(); }
}
