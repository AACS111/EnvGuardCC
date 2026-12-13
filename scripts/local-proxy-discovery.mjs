import net from 'node:net';
import { once } from 'node:events';

const defaultPorts = [7890, 7897, 10808, 10809, 2080, 1080, 8080];

function handshake(port, message, inspect, onData) {
  return new Promise(resolve => {
    const socket = net.connect({ host: '127.0.0.1', port });
    let response = Buffer.alloc(0);
    let settled = false;
    const finish = result => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      socket.destroy();
      resolve(result);
    };
    const deadline = setTimeout(() => finish(null), 1500);
    socket.setTimeout(600, () => finish(null));
    socket.once('error', () => finish(null));
    socket.once('close', () => finish(null));
    socket.once('connect', () => socket.write(message));
    socket.on('data', chunk => {
      response = Buffer.concat([response, chunk]);
      const result = onData
        ? onData({ response, socket, reset: () => { response = Buffer.alloc(0); } })
        : inspect(response);
      if (result !== undefined || response.length > 2048) finish(result ?? null);
    });
  });
}

async function probeSocks5(port, targetPort) {
  let stage = 'greeting';
  const openResult = await handshake(
    port,
    Buffer.from([5, 1, 0]),
    null,
    ({ response, socket, reset }) => {
      if (stage === 'greeting') {
        if (response.length < 2) return undefined;
        if (response[0] !== 5) return null;
        if (response[1] === 0xff) return 'auth-check';
        if (response[1] !== 0x00) return null;
        stage = 'connect';
        reset();
        socket.write(Buffer.from([5, 1, 0, 1, 127, 0, 0, 1, (targetPort >> 8) & 0xff, targetPort & 0xff]));
        return undefined;
      }
      if (response.length < 4) return undefined;
      if (response[0] !== 5 || response[1] !== 0 || response[2] !== 0) return null;
      const atyp = response[3];
      let expectedLength;
      if (atyp === 1) expectedLength = 10;
      else if (atyp === 4) expectedLength = 22;
      else if (atyp === 3) {
        if (response.length < 5) return undefined;
        expectedLength = 5 + response[4] + 2;
      } else {
        return null;
      }
      if (response.length < expectedLength) return undefined;
      return { address: `socks5://127.0.0.1:${port}`, usable: true };
    },
  );
  if (openResult !== 'auth-check') return openResult;
  return handshake(port, Buffer.from([5, 1, 2]), bytes => {
    if (bytes.length < 2) return undefined;
    return bytes[0] === 5 && bytes[1] === 0x02
      ? { address: `socks5://127.0.0.1:${port}`, usable: false }
      : null;
  });
}

export async function scanLocalProxies(ports = defaultPorts) {
  const targetSockets = new Set();
  const target = net.createServer(socket => {
    targetSockets.add(socket);
    socket.once('close', () => targetSockets.delete(socket));
    socket.on('error', () => {});
    socket.setTimeout(1000, () => socket.destroy());
    socket.end();
  });
  target.listen(0, '127.0.0.1');
  await once(target, 'listening');
  const { port: targetPort } = target.address();
  const authority = `127.0.0.1:${targetPort}`;
  try {
    const results = await Promise.all(ports.flatMap(port => [
      probeSocks5(port, targetPort),
      handshake(port, `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`, bytes => {
        const line = bytes.toString('latin1').split('\r\n');
        if (line.length < 2) return undefined;
        const status = /^HTTP\/1\.[01] (\d{3})\b/.exec(line[0])?.[1];
        if (status !== '200' && status !== '407') return null;
        return { address: `http://127.0.0.1:${port}`, usable: status === '200' };
      }),
    ]));
    return results.filter(Boolean);
  } finally {
    for (const socket of targetSockets) socket.destroy();
    target.close();
  }
}
