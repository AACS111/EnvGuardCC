// 物理网卡直连连接轻量采样器：
// 规则模式下，国内流量通过 DNS 真实 IP + TUN route-exclude-address 直接绕过代理网关内核，
// 因此 mihomo /connections 不会看到这些物理直连连接。本模块异步、带缓存地采样操作系统
// 活跃 TCP 直连计数，供拓扑图真实展示“本机 → 直连（不经网关）”，绝不阻塞热路径。

import { execFile } from "node:child_process";
import { isIP } from "node:net";
import { promisify } from "node:util";
import { DEFAULT_FAKE_IP_RANGE, inIpv4Range } from "./config.mjs";

const execFileAsync = promisify(execFile);

const PRIVATE_V4_RANGES = [
  "0.0.0.0/8",
  "10.0.0.0/8",
  "100.64.0.0/10",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.168.0.0/16",
  "224.0.0.0/4",
  "240.0.0.0/4",
];

function isPrivateOrNonPublicIpv4(ip) {
  if (isIP(ip) !== 4) return true;
  if (inIpv4Range(ip, DEFAULT_FAKE_IP_RANGE)) return true;
  return PRIVATE_V4_RANGES.some((cidr) => inIpv4Range(ip, cidr));
}

function stripPort(endpoint) {
  const value = String(endpoint ?? "").trim();
  if (!value) return "";
  if (value.startsWith("[")) {
    const end = value.indexOf("]");
    return end > 1 ? value.slice(1, end) : "";
  }
  const colon = value.lastIndexOf(":");
  if (colon > 0 && value.indexOf(":") === colon) return value.slice(0, colon);
  // macOS netstat uses dot-separated port: 192.168.0.153.54321
  const parts = value.split(".");
  if (parts.length === 5 && parts.slice(0, 4).every((part) => /^\d{1,3}$/.test(part))) {
    return parts.slice(0, 4).join(".");
  }
  return value;
}

/**
 * 解析 netstat 输出，统计不经过 TUN 虚拟网卡、且不指向代理节点入口的外部已建立直连 TCP 数量。
 * @param {string} output netstat 文本输出
 * @param {{ excludeRemoteIps?: Iterable<string>, fakeIpRange?: string }} [options]
 */
export function parsePhysicalDirectCount(output, { excludeRemoteIps = [], fakeIpRange = DEFAULT_FAKE_IP_RANGE } = {}) {
  const excluded = new Set([...excludeRemoteIps].map((ip) => String(ip ?? "").trim()).filter(Boolean));
  let count = 0;
  for (const rawLine of String(output ?? "").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || !/^tcp/i.test(line)) continue;
    const cols = line.split(/\s+/);
    // Windows: TCP <local> <foreign> ESTABLISHED <pid>
    // macOS/Linux: tcp4 0 0 <local> <foreign> ESTABLISHED
    const stateIndex = cols.findIndex((col) => /^ESTABLISHED$/i.test(col));
    if (stateIndex < 3) continue;
    const localIp = stripPort(cols[stateIndex - 2]);
    const remoteIp = stripPort(cols[stateIndex - 1]);
    if (isIP(localIp) !== 4 || isIP(remoteIp) !== 4) continue;
    // 本地地址落在 Fake-IP / TUN 段或回环段的连接属于隧道/本机回环，不计入物理直连。
    if (inIpv4Range(localIp, fakeIpRange) || inIpv4Range(localIp, "127.0.0.0/8")) continue;
    // 远端地址是私网、回环、Fake-IP 或代理节点入口服务器的，不计入普通国内物理直连。
    if (isPrivateOrNonPublicIpv4(remoteIp)) continue;
    if (excluded.has(remoteIp)) continue;
    count += 1;
  }
  return count;
}

async function runNetstat({ platform = process.platform, timeoutMs = 1500 } = {}) {
  if (platform === "win32") {
    const { stdout } = await execFileAsync("netstat", ["-ano", "-p", "TCP"], { timeout: timeoutMs, windowsHide: true, maxBuffer: 4 * 1024 * 1024 });
    return stdout;
  }
  const { stdout } = await execFileAsync("netstat", ["-an", "-p", "tcp"], { timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024 });
  return stdout;
}

/**
 * 创建带缓存的非阻塞物理直连采样器：
 * - 热路径直接返回最近一次有效采样；
 * - 超过 ttlMs 时在后台触发刷新，永不阻塞内核报告或 /health。
 */
export function createPhysicalDirectSampler({
  ttlMs = 3000,
  staleMs = 15000,
  sample = runNetstat,
  now = () => Date.now(),
} = {}) {
  let cached = null;
  let cachedAt = 0;
  let inFlight = null;

  async function refresh(excludeRemoteIps = []) {
    if (inFlight) return inFlight;
    inFlight = Promise.resolve()
      .then(() => sample())
      .then((output) => {
        cached = parsePhysicalDirectCount(output, { excludeRemoteIps });
        cachedAt = now();
        return cached;
      })
      .catch(() => null)
      .finally(() => { inFlight = null; });
    return inFlight;
  }

  function read({ excludeRemoteIps = [] } = {}) {
    const age = now() - cachedAt;
    if (cached === null || age >= ttlMs) void refresh(excludeRemoteIps);
    if (cached === null || age > staleMs) return null;
    return cached;
  }

  return { read, refresh };
}
