import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { lookup as dnsLookup } from 'node:dns/promises';
import { proxyRequest } from './gateway-proxy.mjs';
import { proxyAddress } from './proxy-settings.mjs';
import { connectSocksProxy } from './socks-proxy.mjs';

const hopHeaders = ['connection', 'proxy-connection', 'proxy-authorization', 'proxy-authenticate', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade'];
function headers(input) {
  const result = { ...input };
  for (const name of [...hopHeaders, ...String(input.connection ?? '').toLowerCase().split(',').map(value => value.trim())]) delete result[name];
  return result;
}
function parseIpv6Bytes(rawHost) {
  const host = String(rawHost || '').toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!host.includes(':')) return null;
  const halves = host.split('::');
  if (halves.length > 2) return null;
  const parseSide = (part) => {
    if (!part) return [];
    const tokens = part.split(':');
    const words = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) return null;
      if (token.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const octets = token.split('.');
        if (octets.length !== 4 || octets.some(o => !/^\d{1,3}$/.test(o) || Number(o) > 255)) return null;
        words.push((Number(octets[0]) << 8) | Number(octets[1]), (Number(octets[2]) << 8) | Number(octets[3]));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) return null;
        words.push(Number.parseInt(token, 16));
      }
    }
    return words;
  };
  const left = parseSide(halves[0]);
  if (!left) return null;
  let words;
  if (halves.length === 1) {
    if (left.length !== 8) return null;
    words = left;
  } else {
    const right = parseSide(halves[1]);
    if (!right) return null;
    const fill = 8 - (left.length + right.length);
    if (fill < 1) return null;
    words = [...left, ...Array(fill).fill(0), ...right];
  }
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 8; i++) {
    bytes[i * 2] = (words[i] >> 8) & 0xff;
    bytes[i * 2 + 1] = words[i] & 0xff;
  }
  return bytes;
}

function isLoopbackOrUnspecifiedHost(rawHost) {
  const host = String(rawHost || '').toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (/^(?:127|0)\.(?:\d{1,3}\.){2}\d{1,3}$/.test(host)) return true;
  const v6 = parseIpv6Bytes(host);
  if (!v6) return false;
  const prefixZero10 = v6.slice(0, 10).every(b => b === 0);
  if (!prefixZero10) return false;
  // ::, ::1, ::0.0.0.0/104, ::127.0.0.0/104
  if (v6[10] === 0 && v6[11] === 0) {
    if (v6[12] === 0 && v6[13] === 0 && v6[14] === 0 && (v6[15] === 0 || v6[15] === 1)) return true;
    return v6[12] === 127 || v6[12] === 0;
  }
  // ::ffff:0.0.0.0/104, ::ffff:127.0.0.0/104 (including uncompressed 0:0:0:0:0:ffff:...)
  if (v6[10] === 0xff && v6[11] === 0xff) {
    return v6[12] === 127 || v6[12] === 0;
  }
  return false;
}

async function resolveHostAddresses(host, lookupFn, timeoutMs) {
  let timer;
  try {
    const raw = await Promise.race([
      Promise.resolve().then(() => lookupFn(host, { all: true })),
      new Promise((_, reject) => {
        timer = setTimeout(() => reject(Object.assign(new Error('DNS lookup timed out'), { code: 'DNS_TIMEOUT' })), timeoutMs);
        timer.unref?.();
      }),
    ]);
    const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
    const addresses = list.map(entry => (typeof entry === 'string' ? entry : entry?.address)).filter(Boolean);
    if (!addresses.length) throw Object.assign(new Error('DNS lookup returned no addresses'), { code: 'ENOTFOUND' });
    return addresses;
  } finally {
    clearTimeout(timer);
  }
}

function safeDecode(value) {
  try { return decodeURIComponent(value || ''); } catch { return value || ''; }
}

function destination(raw, tunnel) {
  if (!raw || /[\s\\]/.test(raw)) throw new Error('无效代理目标');
  if (tunnel && !/^(?:\[[0-9a-f:.]+\]|[^:/?#@]+):\d{1,5}$/i.test(raw)) throw new Error('无效代理目标');
  const url = new URL(tunnel ? `http://${raw}` : raw);
  if (url.username || url.password || url.hash || (tunnel ? url.pathname !== '/' || url.search : url.protocol !== 'http:')) throw new Error('无效代理目标');
  if (tunnel && Number(raw.slice(raw.lastIndexOf(':') + 1)) < 1) throw new Error('无效代理端口');
  if (isLoopbackOrUnspecifiedHost(url.hostname)) throw new Error('禁止代理回本机');
  return url;
}

// Desktop HTTPS is tunneled intact. No certificates, cookies, or message bodies are inspected.
export function createDesktopGateway({ proxy = null, lookup = dnsLookup } = {}) {
  const sockets = new Set();
  const pending = new Set();
  const stats = { requests: 0, tunnels: 0, failed: 0, lastConnection: null };
  let closed = false;
  const track = socket => {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => sockets.delete(socket));
    return socket;
  };
  const record = (url, state, error = null) => {
    stats.lastConnection = { host: url.hostname, port: Number(url.port || 80), state, error, at: new Date().toISOString() };
    if (state === 'failed') stats.failed++;
  };
  const local = request => !closed && ['127.0.0.1', '::ffff:127.0.0.1'].includes(request.socket.remoteAddress);
  const server = http.createServer((request, response) => {
    if (!local(request)) { response.writeHead(403); response.end(); return; }
    let url;
    try { url = destination(request.url, false); } catch { response.writeHead(400); response.end(); return; }
    const startForward = (resolvedAddress = null) => {
      if (closed || request.destroyed || response.destroyed) return;
      const requestUrl = resolvedAddress ? new URL(url.href) : url;
      if (resolvedAddress) {
        requestUrl.hostname = net.isIPv6(resolvedAddress) ? `[${resolvedAddress}]` : resolvedAddress;
      }
      const forwarded = proxyRequest(requestUrl, { method: request.method, headers: { ...headers(request.headers), host: url.host }, signal: AbortSignal.timeout(10000) }, received => {
        if (closed || response.destroyed || response.writableEnded) { received.destroy(); return; }
        stats.requests++; record(url, 'connected');
        received.on('error', () => response.destroy());
        response.writeHead(received.statusCode ?? 502, headers(received.headers));
        received.pipe(response);
      }, proxy);
      pending.add(forwarded);
      forwarded.once('close', () => pending.delete(forwarded));
      response.once('close', () => { if (!response.writableFinished) forwarded.destroy(); });
      forwarded.on('error', error => { record(url, 'failed', error.code ?? 'NETWORK_ERROR'); if (!response.headersSent) response.writeHead(502); response.end(); });
      request.pipe(forwarded);
    };
    const bareHost = url.hostname.replace(/^\[|\]$/g, '');
    if (net.isIP(bareHost)) {
      startForward(proxy ? null : bareHost);
      return;
    }
    request.pause();
    if (proxy) {
      // Proxy mode intentionally preserves the original hostname on local DNS failure/timeout
      // so upstream remote DNS & TLS SNI keep working; local lookup is best-effort defense.
      void resolveHostAddresses(bareHost, lookup, 1500).then(
        addresses => {
          if (closed || request.destroyed || response.destroyed) return;
          if (addresses.some(isLoopbackOrUnspecifiedHost)) {
            record(url, 'failed', 'LOOPBACK_BLOCKED');
            if (!response.headersSent) response.writeHead(400);
            response.end();
            return;
          }
          startForward();
        },
        () => {
          if (closed || request.destroyed || response.destroyed) return;
          startForward();
        },
      );
      return;
    }
    void resolveHostAddresses(bareHost, lookup, 8000).then(
      addresses => {
        if (closed || request.destroyed || response.destroyed) return;
        if (addresses.some(isLoopbackOrUnspecifiedHost)) {
          record(url, 'failed', 'LOOPBACK_BLOCKED');
          if (!response.headersSent) response.writeHead(400);
          response.end();
          return;
        }
        startForward(addresses[0]);
      },
      error => {
        if (closed || request.destroyed || response.destroyed) return;
        record(url, 'failed', error?.code ?? 'NETWORK_ERROR');
        if (!response.headersSent) response.writeHead(502);
        response.end();
      },
    );
  });
  server.on('connection', track);
  server.on('clientError', (_error, socket) => socket.destroy());
  server.on('connect', (request, client, head) => {
    if (!local(request)) { client.end('HTTP/1.1 403 Forbidden\r\n\r\n'); return; }
    let url;
    try { url = destination(request.url, true); } catch { client.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
    let finished = false, outgoing, tunnel;
    const timer = setTimeout(() => fail('CONNECT_TIMEOUT'), 8000);
    const fail = code => {
      if (finished) return;
      finished = true; clearTimeout(timer); record(url, 'failed', code);
      outgoing?.destroy(); tunnel?.destroy();
      const status = code === 'LOOPBACK_BLOCKED' ? '400 Bad Request' : '502 Bad Gateway';
      if (!client.destroyed) client.end(`HTTP/1.1 ${status}\r\n\r\n`);
    };
    const connected = socket => {
      if (finished || client.destroyed || closed) { socket.destroy(); return; }
      finished = true; clearTimeout(timer); tunnel = track(socket);
      stats.tunnels++; record(url, 'connected');
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) socket.write(head);
      client.pipe(socket); socket.pipe(client);
      socket.once('close', () => client.destroy());
    };
    client.once('close', () => { clearTimeout(timer); outgoing?.destroy(); tunnel?.destroy(); });
    const targetHost = url.hostname.replace(/^\[|\]$/g, '');
    const targetPort = Number(url.port || 80);
    if (!proxy) {
      const connectResolved = async () => {
        const hostToDial = net.isIP(targetHost) ? targetHost : (await resolveHostAddresses(targetHost, lookup, 8000).then(addrs => {
          if (addrs.some(isLoopbackOrUnspecifiedHost)) {
            throw Object.assign(new Error('禁止代理回本机'), { code: 'LOOPBACK_BLOCKED' });
          }
          return addrs[0];
        }));
        if (client.destroyed || closed) return;
        const sock = net.connect({ host: hostToDial, port: targetPort });
        tunnel = sock;
        sock.once('error', error => fail(error.code ?? 'CONNECT_FAILED'));
        track(sock);
        sock.once('connect', () => connected(sock));
      };
      void connectResolved().catch(error => fail(error.code ?? 'CONNECT_FAILED'));
      return;
    }
    const dialThroughProxy = () => {
      if (client.destroyed || closed) return;
      if (proxy.url.protocol === 'socks5:') {
        const controller = new AbortController();
        client.once('close', () => controller.abort());
        void connectSocksProxy(proxy, url.hostname, url.port || 80, controller.signal).then(connected, error => fail(error.code ?? 'PROXY_CONNECT_FAILED'));
      } else {
        const auth = proxy.url.username || proxy.url.password ? { 'Proxy-Authorization': `Basic ${Buffer.from(`${safeDecode(proxy.url.username)}:${safeDecode(proxy.url.password)}`).toString('base64')}` } : {};
        const authority = `${url.hostname}:${url.port || 80}`;
        outgoing = (proxy.url.protocol === 'https:' ? https : http).request({
          hostname: proxy.url.hostname.replace(/^\[|\]$/g, ''),
          port: Number(proxy.url.port || (proxy.url.protocol === 'https:' ? 443 : 80)),
          method: 'CONNECT',
          path: authority,
          headers: { host: authority, ...auth },
          agent: false,
        });
        pending.add(outgoing);
        outgoing.once('close', () => pending.delete(outgoing));
        outgoing.once('error', error => fail(error.code ?? 'PROXY_CONNECT_FAILED'));
        outgoing.once('response', response => { response.resume(); fail('PROXY_CONNECT_FAILED'); });
        outgoing.once('connect', (response, socket, upstreamHead) => {
          if (response.statusCode !== 200) { socket.destroy(); fail('PROXY_CONNECT_FAILED'); return; }
          if (upstreamHead.length) socket.unshift(upstreamHead);
          connected(socket);
        });
        outgoing.end();
      }
    };
    if (net.isIP(targetHost)) {
      dialThroughProxy();
    } else {
      // Proxy mode keeps remote DNS & TLS SNI on the upstream proxy when local lookup fails.
      void (async () => {
        let blocked = false;
        try {
          const addrs = await resolveHostAddresses(targetHost, lookup, 1500);
          if (addrs.some(isLoopbackOrUnspecifiedHost)) blocked = true;
        } catch {}
        if (client.destroyed || closed) return;
        if (blocked) { fail('LOOPBACK_BLOCKED'); return; }
        dialThroughProxy();
      })();
    }
  });
  return {
    server,
    snapshot: () => structuredClone({ ...stats, mode: proxy ? 'proxy' : 'direct', upstream: proxy ? proxyAddress(proxy.url) : null }),
    async close() {
      closed = true;
      for (const request of pending) request.destroy();
      for (const socket of sockets) socket.destroy();
      if (server.listening) await new Promise(resolve => server.close(resolve));
    },
  };
}
