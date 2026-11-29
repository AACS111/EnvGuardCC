import test from 'node:test';
import assert from 'node:assert/strict';
import { createPhysicalDirectSampler, parsePhysicalDirectCount } from './net-core/physical-direct.mjs';

test('parsePhysicalDirectCount 仅统计物理网卡上非代理入口、非私网、非 Fake-IP 的外部直连', () => {
  const winOutput = `
Active Connections

  Proto  Local Address          Foreign Address        State           PID
  TCP    127.0.0.1:39090        127.0.0.1:51234        ESTABLISHED     10164
  TCP    198.18.0.1:61352       183.60.8.74:8080       ESTABLISHED     72080
  TCP    192.168.0.153:54321    183.60.8.74:443        ESTABLISHED     72080
  TCP    192.168.0.153:54322    110.242.68.66:443      ESTABLISHED     12000
  TCP    192.168.0.153:54323    203.0.113.10:443       ESTABLISHED     10164
  TCP    192.168.0.153:54324    192.168.0.1:80         ESTABLISHED     8000
  TCP    192.168.0.153:54325    198.18.0.42:443        ESTABLISHED     9000
  TCP    192.168.0.153:54326    114.114.114.114:443    TIME_WAIT       0
  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1000
`;
  // 排除代理节点入口 203.0.113.10 后，仅 183.60.8.74 与 110.242.68.66 属于物理直连。
  assert.equal(parsePhysicalDirectCount(winOutput, { excludeRemoteIps: ['203.0.113.10'] }), 2);

  const macOutput = `
Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  192.168.1.10.50001     183.60.8.74.443        ESTABLISHED
tcp4       0      0  198.18.0.1.50002       104.18.1.1.443         ESTABLISHED
tcp4       0      0  127.0.0.1.50003        127.0.0.1.39090        ESTABLISHED
`;
  assert.equal(parsePhysicalDirectCount(macOutput), 1);
});

test('createPhysicalDirectSampler 异步采样、缓存复用并在过期后丢弃旧值', async () => {
  let clock = 1000;
  let calls = 0;
  const sampler = createPhysicalDirectSampler({
    ttlMs: 3000,
    staleMs: 10000,
    now: () => clock,
    sample: async () => {
      calls += 1;
      return '  TCP    192.168.0.153:50001    183.60.8.74:443    ESTABLISHED    72080\n';
    },
  });
  // 首次同步读取不阻塞，触发后台刷新后即可命中缓存。
  assert.equal(sampler.read(), null);
  await sampler.refresh();
  assert.equal(sampler.read(), 1);
  assert.equal(calls, 1);
  clock += 1000;
  assert.equal(sampler.read(), 1);
  assert.equal(calls, 1);
  // 超过 staleMs 视为过期，不返回陈旧计数。
  clock += 12000;
  assert.equal(sampler.read(), null);
});
