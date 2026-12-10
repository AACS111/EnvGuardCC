import net from 'node:net';

// Read only the bytes needed for the handshake. Any subsequent data belongs to the tunneled application.
function read(socket, length, signal) {
  return new Promise((resolve, reject) => {
    function finish(error, data) {
      socket.off('readable', receive).off('error', finish).off('end', ended).off('close', ended).off('timeout', timeout);
      signal?.removeEventListener('abort', abort);
      if (error) reject(error); else resolve(data);
    }
    const receive = () => { const bytes = socket.read(length); if (bytes) finish(null, bytes); };
    const ended = () => finish(new Error('SOCKS5 proxy disconnected during negotiation'));
    const timeout = () => finish(Object.assign(new Error('SOCKS5 proxy timed out'), { code: 'PROXY_CONNECT_TIMEOUT' }));
    const abort = () => finish(Object.assign(new Error('SOCKS5 connection aborted'), { code: 'ABORT_ERR' }));
    socket.on('readable', receive).once('error', finish).once('end', ended).once('close', ended).once('timeout', timeout);
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    else if (socket.destroyed || socket.readableEnded) ended();
    else receive();
  });
}

export async function connectSocksProxy(proxy, hostname, port, signal) {
  const address = hostname.replace(/^\[|\]$/g, '');
  const domain = Buffer.from(address);
  if (!domain.length || domain.length > 255) throw new Error('Invalid SOCKS5 target address');
  const socket = net.connect({ host: proxy.url.hostname.replace(/^\[|\]$/g, ''), port: Number(proxy.url.port || 1080) });
  socket.setTimeout(5000);
  try {
    const hasAuth = Boolean(proxy.url.username || proxy.url.password);
    socket.write(hasAuth ? Buffer.from([5, 2, 0, 2]) : Buffer.from([5, 1, 0]));
    const greeting = await read(socket, 2, signal);
    if (greeting[0] !== 5) throw new Error('Invalid SOCKS5 proxy greeting');
    if (greeting[1] === 2) {
      if (!hasAuth) throw new Error('SOCKS5 proxy requires authentication');
      const decode = (v) => { try { return decodeURIComponent(v || ''); } catch { return v || ''; } };
      const user = Buffer.from(decode(proxy.url.username));
      const pass = Buffer.from(decode(proxy.url.password));
      if (user.length > 255 || pass.length > 255) throw new Error('SOCKS5 credentials exceed maximum length');
      socket.write(Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]));
      const authReply = await read(socket, 2, signal);
      if (authReply[0] !== 1 || authReply[1] !== 0) throw new Error('SOCKS5 proxy authentication failed');
    } else if (greeting[1] !== 0) {
      throw new Error(hasAuth ? 'SOCKS5 proxy rejected authentication methods' : 'SOCKS5 proxy does not support unauthenticated connections');
    }
    const destination = Buffer.alloc(2);
    destination.writeUInt16BE(Number(port));
    const target = net.isIPv4(address) ? Buffer.from([1, ...address.split('.').map(Number)]) : Buffer.concat([Buffer.from([3, domain.length]), domain]);
    socket.write(Buffer.concat([Buffer.from([5, 1, 0]), target, destination]));
    const reply = await read(socket, 4, signal);
    if (reply[0] !== 5 || reply[1] !== 0) throw new Error(`SOCKS5 proxy rejected the connection (${reply[1]})`);
    const size = reply[3] === 1 ? 4 : reply[3] === 4 ? 16 : reply[3] === 3 ? (await read(socket, 1, signal))[0] : 0;
    if (!size) throw new Error('Invalid SOCKS5 proxy reply');
    await read(socket, size + 2, signal);
    socket.setTimeout(0);
    return socket;
  } catch (error) {
    socket.destroy();
    error.code ??= 'PROXY_CONNECT_FAILED';
    throw error;
  }
}
