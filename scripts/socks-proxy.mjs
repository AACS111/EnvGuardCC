import net from 'node:net';

function encodeIpv6(address) {
  const clean = String(address || '').trim().toLowerCase().split('%')[0];
  const halves = clean.split('::');
  if (halves.length > 2) throw new Error('Invalid IPv6 SOCKS5 target address');
  const parseSide = (part) => {
    if (!part) return [];
    const tokens = part.split(':');
    const words = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (!token) throw new Error('Invalid IPv6 SOCKS5 target address');
      if (token.includes('.')) {
        if (i !== tokens.length - 1) throw new Error('Invalid IPv6 SOCKS5 target address');
        const octets = token.split('.');
        if (octets.length !== 4 || octets.some((o) => !/^\d{1,3}$/.test(o) || Number(o) > 255)) {
          throw new Error('Invalid IPv6 SOCKS5 target address');
        }
        words.push((Number(octets[0]) << 8) | Number(octets[1]), (Number(octets[2]) << 8) | Number(octets[3]));
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(token)) throw new Error('Invalid IPv6 SOCKS5 target address');
        words.push(Number.parseInt(token, 16));
      }
    }
    return words;
  };
  const left = parseSide(halves[0]);
  let words;
  if (halves.length === 1) {
    if (left.length !== 8) throw new Error('Invalid IPv6 SOCKS5 target address');
    words = left;
  } else {
    const right = parseSide(halves[1]);
    const fill = 8 - (left.length + right.length);
    if (fill < 1) throw new Error('Invalid IPv6 SOCKS5 target address');
    words = [...left, ...Array(fill).fill(0), ...right];
  }
  const bytes = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) {
    bytes.writeUInt16BE(words[i], i * 2);
  }
  return bytes;
}

// Read only the bytes needed for the handshake. Any subsequent data belongs to the tunneled application.
function read(socket, length, signal, getSocketError) {
  return new Promise((resolve, reject) => {
    let settled = false;
    function finish(error, data) {
      if (settled) return;
      settled = true;
      socket.off('readable', receive).off('error', finish).off('end', ended).off('close', ended).off('timeout', timeout);
      signal?.removeEventListener('abort', abort);
      if (error) reject(error); else resolve(data);
    }
    const receive = () => {
      const bytes = socket.read(length);
      if (!bytes) return;
      if (bytes.length < length) {
        ended();
        return;
      }
      finish(null, bytes);
    };
    const ended = () => finish(getSocketError?.() || new Error('SOCKS5 proxy disconnected during negotiation'));
    const timeout = () => finish(Object.assign(new Error('SOCKS5 proxy timed out'), { code: 'PROXY_CONNECT_TIMEOUT' }));
    const abort = () => finish(Object.assign(new Error('SOCKS5 connection aborted'), { code: 'ABORT_ERR' }));
    socket.on('readable', receive).once('error', finish).once('end', ended).once('close', ended).once('timeout', timeout);
    signal?.addEventListener('abort', abort, { once: true });
    if (getSocketError?.()) finish(getSocketError());
    else if (signal?.aborted) abort();
    else if (socket.destroyed || socket.readableEnded) ended();
    else receive();
  });
}

export async function connectSocksProxy(proxy, hostname, port, signal) {
  const address = hostname.replace(/^\[|\]$/g, '');
  const domain = Buffer.from(address);
  if (!domain.length || domain.length > 255) throw new Error('Invalid SOCKS5 target address');
  const socket = net.connect({ host: proxy.url.hostname.replace(/^\[|\]$/g, ''), port: Number(proxy.url.port || 1080) });
  let socketError = null;
  const onSocketError = (err) => {
    socketError = err;
  };
  const getSocketError = () => socketError;
  socket.on('error', onSocketError);
  socket.setTimeout(5000);
  try {
    const hasAuth = Boolean(proxy.url.username || proxy.url.password);
    socket.write(hasAuth ? Buffer.from([5, 2, 0, 2]) : Buffer.from([5, 1, 0]));
    const greeting = await read(socket, 2, signal, getSocketError);
    if (greeting[0] !== 5) throw new Error('Invalid SOCKS5 proxy greeting');
    if (greeting[1] === 2) {
      if (!hasAuth) throw new Error('SOCKS5 proxy requires authentication');
      const decode = (v) => { try { return decodeURIComponent(v || ''); } catch { return v || ''; } };
      const user = Buffer.from(decode(proxy.url.username));
      const pass = Buffer.from(decode(proxy.url.password));
      if (user.length > 255 || pass.length > 255) throw new Error('SOCKS5 credentials exceed maximum length');
      socket.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
      const authReply = await read(socket, 2, signal, getSocketError);
      if (authReply[0] !== 1 || authReply[1] !== 0) throw new Error('SOCKS5 proxy authentication failed');
    } else if (greeting[1] !== 0) {
      throw new Error(hasAuth ? 'SOCKS5 proxy rejected authentication methods' : 'SOCKS5 proxy does not support unauthenticated connections');
    }
    const destination = Buffer.alloc(2);
    destination.writeUInt16BE(Number(port));
    const target = net.isIPv4(address)
      ? Buffer.from([1, ...address.split('.').map(Number)])
      : net.isIPv6(address)
        ? Buffer.concat([Buffer.from([4]), encodeIpv6(address)])
        : Buffer.concat([Buffer.from([3, domain.length]), domain]);
    socket.write(Buffer.concat([Buffer.from([5, 1, 0]), target, destination]));
    const reply = await read(socket, 4, signal, getSocketError);
    if (reply[0] !== 5 || reply[1] !== 0) throw new Error(`SOCKS5 proxy rejected the connection (${reply[1]})`);
    let size;
    if (reply[3] === 1) size = 4;
    else if (reply[3] === 4) size = 16;
    else if (reply[3] === 3) size = (await read(socket, 1, signal, getSocketError))[0];
    else throw new Error('Invalid SOCKS5 proxy reply');
    await read(socket, size + 2, signal, getSocketError);
    if (socketError) throw socketError;
    socket.setTimeout(0);
    return socket;
  } catch (error) {
    socket.destroy();
    error.code ??= 'PROXY_CONNECT_FAILED';
    throw error;
  } finally {
    socket.off('error', onSocketError);
  }
}
