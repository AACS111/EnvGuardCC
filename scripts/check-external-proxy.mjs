import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import net from 'node:net';
import { once } from 'node:events';
import { test } from 'node:test';
import { proxyRequest, proxyStatus, selectedProxy } from './gateway-proxy.mjs';
import { maskProxySettings, proxyAddress, saveProxySettings } from './proxy-settings.mjs';
import { scanLocalProxies } from './local-proxy-discovery.mjs';
import { browserNetworkArgs, EnvironmentRuntime } from './environment-runtime.mjs';

test('custom loopback proxy overrides automatic discovery across new readers', async t => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'checkcc-proxy-'));
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  const options = { stateDir, env: { HTTPS_PROXY: 'http://127.0.0.1:8000' } };
  await saveProxySettings(stateDir, { mode: 'custom', address: 'socks5://127.0.0.1:1080' });
  assert.equal(proxyAddress(selectedProxy(options).url), 'socks5://127.0.0.1:1080');
  assert.ok(browserNetworkArgs(new EnvironmentRuntime({ stateDir }).proxyFor()).includes('--proxy-server=socks5://127.0.0.1:1080'));
  await saveProxySettings(stateDir, { mode: 'custom', address: 'http://192.0.2.1:1080' });
  assert.equal(proxyAddress(selectedProxy(options).url), 'http://192.0.2.1:1080');
  await saveProxySettings(stateDir, { mode: 'custom', address: 'socks5://alice:s3cr3t@192.0.2.1:1080' });
  const statusWithAuth = proxyStatus({ stateDir, env: {} });
  assert.equal(statusWithAuth.address, 'socks5://192.0.2.1:1080');
  assert.equal(statusWithAuth.settings.hasAuth, true);
  assert.doesNotMatch(JSON.stringify(statusWithAuth), /s3cr3t/);
  assert.doesNotMatch(JSON.stringify(maskProxySettings({ mode: 'custom', address: 'socks5://alice:s3cr3t@192.0.2.1:1080' })), /s3cr3t/);
  await assert.rejects(saveProxySettings(stateDir, { mode: 'custom', address: 'socks5://alice:***@192.0.2.1:1080' }), /脱敏占位符/);
  assert.equal(maskProxySettings({ mode: 'custom', address: 'socks5://alice:p%word@192.0.2.1:1080' }).address, 'socks5://alice:***@192.0.2.1:1080');
  await assert.rejects(saveProxySettings(stateDir, { mode: 'custom', address: 'ftp://192.0.2.1:21' }));
  await assert.rejects(saveProxySettings(stateDir, { mode: 'custom', address: 'http://192.0.2.1:1080/path' }));
  await saveProxySettings(stateDir, { mode: 'auto' });
  assert.equal(selectedProxy(options).url.origin, 'http://127.0.0.1:8000');
});

test('scan identifies both protocols on a mixed port without probing an external target', async t => {
  let authority;
  const server = net.createServer(socket => socket.once('data', bytes => {
    if (bytes[0] === 5) {
      socket.write(Buffer.from([5, 0]));
      socket.once('data', () => socket.end(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 0])));
      return;
    }
    authority = bytes.toString().split(' ')[1];
    socket.end('HTTP/1.1 200 Connection Established\r\n\r\n');
  }));
  t.after(() => server.close());
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const { port } = server.address();
  const candidates = await scanLocalProxies([port]);
  assert.deepEqual(candidates.map(({ address, usable }) => [address, usable]), [
    [`socks5://127.0.0.1:${port}`, true],
    [`http://127.0.0.1:${port}`, true],
  ]);
  assert.match(authority, /^127\.0\.0\.1:\d+$/);
});

test('SOCKS5 forwards the target hostname and HTTP traffic on the negotiated socket', async t => {
  let hostname;
  const sockets = new Set();
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.once('data', greeting => {
      assert.deepEqual([...greeting], [5, 1, 0]);
      socket.write(Buffer.from([5, 0]));
      socket.once('data', command => {
        hostname = command.subarray(5, 5 + command[4]).toString();
        socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]));
        socket.once('data', () => socket.end('HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n'));
      });
    });
  });
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const proxy = { url: new URL(`socks5://127.0.0.1:${server.address().port}`), source: 'custom' };
  const status = await new Promise((resolve, reject) => {
    const request = proxyRequest(new URL('http://example.invalid/path'), { signal: AbortSignal.timeout(2000) }, response => {
      response.resume();
      resolve(response.statusCode);
    }, proxy);
    request.once('error', reject);
    request.end();
  });
  assert.equal(status, 204);
  assert.equal(hostname, 'example.invalid');
});

test('SOCKS5 authenticates with RFC 1929 username/password when credentials are provided', async t => {
  let receivedUser = '';
  let receivedPass = '';
  const sockets = new Set();
  const server = net.createServer(socket => {
    sockets.add(socket);
    socket.once('close', () => sockets.delete(socket));
    socket.once('data', greeting => {
      assert.deepEqual([...greeting], [5, 2, 0, 2]);
      socket.write(Buffer.from([5, 2]));
      socket.once('data', auth => {
        assert.equal(auth[0], 1);
        const ulen = auth[1];
        receivedUser = auth.subarray(2, 2 + ulen).toString();
        const plen = auth[2 + ulen];
        receivedPass = auth.subarray(3 + ulen, 3 + ulen + plen).toString();
        socket.write(Buffer.from([1, 0]));
        socket.once('data', () => {
          socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]));
          socket.once('data', () => socket.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok'));
        });
      });
    });
  });
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const proxy = { url: new URL(`socks5://alice:s3cr3t@127.0.0.1:${server.address().port}`), source: 'custom' };
  const status = await new Promise((resolve, reject) => {
    const request = proxyRequest(new URL('http://example.invalid/auth'), { signal: AbortSignal.timeout(2000) }, response => {
      response.resume();
      resolve(response.statusCode);
    }, proxy);
    request.once('error', reject);
    request.end();
  });
  assert.equal(status, 200);
  assert.equal(receivedUser, 'alice');
  assert.equal(receivedPass, 's3cr3t');
});
