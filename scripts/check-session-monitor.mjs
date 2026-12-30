import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  buildHealthReport,
  checkRiskDomainRouting,
  countClaudeInstances,
  countClaudeProcesses,
  createSessionMonitor,
  detectBypassSockets,
  detectEnvironmentConflicts,
  formatLocalTimestamp,
  inspectBootWakeRisks,
  inspectClaudeHistory,
  inspectClaudeIdentities,
  parseWindowsFirewallDrops,
  readWindowsFirewallDrops,
  scanFingerprintAccounts,
} from './session-monitor.mjs';
import { createProtectionService } from './protection-service.mjs';

async function withTempDir(fn) {
  const dir = await mkdtemp(path.join(tmpdir(), 'envguard-session-monitor-'));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('baseline start samples initial state and tracks duration', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-01T10:00:00.000Z');
    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        platform: 'win32',
        currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'Los Angeles', org: 'Residential ISP', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 3,
        timezoneSynced: true,
        unmanagedDesktop: { detected: false, hasZhCnLang: false },
        claudeProcessCount: 2,
        accountHashes: ['acct-uuid-11111111'],
      }),
    });

    const snap = await monitor.startSession();
    assert.equal(snap.active, true);
    assert.equal(snap.currentExit?.ip, '203.0.113.10');
    assert.equal(snap.tunState, 'ready');
    assert.equal(snap.quicBlockedPrograms, 3);
    assert.equal(snap.timezoneSynced, true);
    assert.equal(snap.claudeProcessCount, 2);
    assert.equal(snap.claudeProcessPeak, 2);
    assert.equal(snap.fingerprintAccountsSeen, 1);
    assert.equal(snap.exitChangeCount, 0);
    assert.equal(snap.tunDropCount, 0);
    assert.equal(snap.recentEvents[0]?.kind, 'protection_started');

    clock += 65_000;
    assert.equal(monitor.snapshot().durationMs, 65_000);
    await monitor.stopSession();
  });
});

test('detects exit drift, TUN drop/recovery, unmanaged desktop, high concurrency, and multi-account fingerprint', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-01T10:00:00.000Z');
    let sampleData = {
      platform: 'win32',
      currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'San Jose', org: 'Clean ISP', networkType: 'residential' },
      tunState: 'ready',
      quicBlockedPrograms: 2,
      timezoneSynced: true,
      unmanagedDesktop: { detected: false, hasZhCnLang: false },
      claudeProcessCount: 1,
      accountHashes: ['account-alpha-12345678'],
    };

    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => sampleData,
    });

    await monitor.startSession();

    // 1. Exit drift across countries + TUN drop + unmanaged zh-CN desktop + high concurrency + second account
    clock += 15_000;
    sampleData = {
      platform: 'win32',
      currentExit: { ip: '198.51.100.42', countryCode: 'JP', city: 'Tokyo', org: 'Amazon AWS', networkType: 'datacenter' },
      tunState: 'missing',
      quicBlockedPrograms: 0,
      timezoneSynced: false,
      timezoneDetail: '系统时区 China Standard Time，目标时区 Tokyo Standard Time',
      unmanagedDesktop: { detected: true, hasZhCnLang: true, message: '检测到 --lang=zh-CN 非受管 Claude Desktop' },
      claudeProcessCount: 6,
      accountHashes: ['account-alpha-12345678', 'account-beta-87654321'],
    };

    let snap = await monitor.sampleNow();
    assert.equal(snap.exitChangeCount, 1);
    assert.equal(snap.tunDropCount, 1);
    assert.equal(snap.tunState, 'missing');
    assert.equal(snap.quicBlockedPrograms, 0);
    assert.equal(snap.timezoneSynced, false);
    assert.equal(snap.unmanagedDesktopActive, true);
    assert.equal(snap.unmanagedDesktopCount, 1);
    assert.equal(snap.unmanagedDesktopHasZhCn, true);
    assert.equal(snap.claudeProcessCount, 6);
    assert.equal(snap.claudeProcessPeak, 6);
    assert.equal(snap.fingerprintAccountsSeen, 2);
    assert.ok(snap.riskCount >= 4);
    assert.ok(snap.warningCount >= 2);

    // 1b. Transient PowerShell/CIM probe failure must not flip unmanagedDesktopActive or double-count
    clock += 15_000;
    sampleData = {
      ...sampleData,
      unmanagedDesktop: { detected: false, hasZhCnLang: false, probeFailed: true },
    };
    snap = await monitor.sampleNow();
    assert.equal(snap.unmanagedDesktopActive, true);
    assert.equal(snap.unmanagedDesktopCount, 1);

    clock += 15_000;
    sampleData = {
      ...sampleData,
      unmanagedDesktop: { detected: true, hasZhCnLang: true, probeFailed: false, message: '检测到 --lang=zh-CN 非受管 Claude Desktop' },
    };
    snap = await monitor.sampleNow();
    assert.equal(snap.unmanagedDesktopActive, true);
    assert.equal(snap.unmanagedDesktopCount, 1, '探测超时恢复后不应重复累加非受管桌面端告警');

    // 2. TUN recovery & process count drops
    clock += 15_000;
    sampleData = {
      ...sampleData,
      tunState: 'ready',
      claudeProcessCount: 2,
    };
    snap = await monitor.sampleNow();
    assert.equal(snap.tunState, 'ready');
    assert.equal(snap.tunDropCount, 1);
    assert.equal(snap.claudeProcessCount, 2);
    assert.equal(snap.claudeProcessPeak, 6);
    assert.ok(snap.recentEvents.some((e) => e.kind === 'tun_recovered'));

    // 3. Report generation verifies active findings & markdown (recovered TUN without direct_bypass is filtered to passedChecks)
    const { report } = await monitor.generateReport();
    assert.equal(report.verdict, 'high_risk');
    const findingIds = new Set(report.localFindings.map((f) => f.id));
    for (const id of [
      'exit_drift',
      'unmanaged_desktop',
      'timezone_mismatch',
      'quic_unblocked',
      'high_concurrency',
      'multi_account_fingerprint',
      'datacenter_exit',
    ]) {
      assert.ok(findingIds.has(id), `expected finding ${id}`);
    }
    assert.ok(!findingIds.has('tun_drops'), 'recovered TUN with 0 direct_bypass should not alarm');
    assert.ok(report.passedChecks.some((c) => c.id === 'tun_stable'));
    assert.match(report.markdown, /# EnvGuardCC 环境健康检测与封号复盘报告/);
    assert.match(report.markdown, /高风险/);
    assert.match(report.markdown, /Stripe/);

    // Ensure raw account UUIDs are never persisted to disk
    const stateRaw = await readFile(path.join(stateDir, 'session-monitor-state.json'), 'utf8');
    const eventsRaw = await readFile(path.join(stateDir, 'session-monitor.jsonl'), 'utf8');
    assert.doesNotMatch(stateRaw, /account-alpha-12345678|account-beta-87654321/);
    assert.doesNotMatch(eventsRaw, /account-alpha-12345678|account-beta-87654321/);

    await monitor.stopSession();
  });
});

test('persists history after stopSession and reloads cleanly into a new instance', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-01T12:00:00.000Z');
    const first = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      maxEvents: 5,
      sampleSnapshot: async () => ({
        currentExit: { ip: '203.0.113.55', countryCode: 'KR', city: 'Seoul', org: 'KT', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 2,
        timezoneSynced: true,
        claudeProcessCount: 1,
        accountHashes: ['only-one-account-uuid'],
      }),
    });

    await first.startSession();
    clock += 30_000;
    for (let i = 0; i < 8; i++) {
      await first.recordEvent({ level: 'info', kind: `tick_${i}`, title: `Tick ${i}`, detail: 'ok' });
    }
    await first.stopSession({ reason: 'manual' });
    assert.equal(first.snapshot().active, false);

    // Reload from disk in a fresh monitor instance
    const second = createSessionMonitor({ stateDir, now: () => clock, intervalMs: 0, maxEvents: 5 });
    const loaded = await second.load();
    assert.equal(loaded.active, false);
    assert.equal(loaded.currentExit?.ip, '203.0.113.55');
    assert.equal(loaded.durationMs, 30_000);
    assert.equal(loaded.fingerprintAccountsSeen, 1);
    assert.equal(second.getEvents().length, 5);
    assert.equal(loaded.recentEvents[0]?.kind, 'protection_stopped');


    // Clean report check
    const cleanReport = buildHealthReport(loaded, second.getEvents());
    assert.equal(cleanReport.verdict, 'clean');
    assert.equal(cleanReport.localFindings.length, 0);
    assert.ok(cleanReport.passedChecks.length >= 6);
    assert.match(cleanReport.externalFactorsNote, /Stripe/);
  });
});

test('returns the retained monitoring log beyond the recent event window', async () => {
  await withTempDir(async (stateDir) => {
    const records = Array.from({ length: 35 }, (_, index) => ({
      id: String(index),
      at: new Date(Date.UTC(2026, 11, 1, 12, index)).toISOString(),
      level: index === 0 ? 'risk' : 'info',
      kind: index === 0 ? 'direct_bypass' : 'note',
      title: index === 0 ? 'Direct connection' : 'Info',
      detail: index === 0 ? '192.0.2.100:443' : '',
    }));
    await writeFile(path.join(stateDir, 'session-monitor.jsonl'), records.map((event) => JSON.stringify(event)).join('\n') + '\n{');
    const monitor = createSessionMonitor({ stateDir, intervalMs: 0, maxEvents: 30 });

    assert.equal((await monitor.load()).recentEvents.length, 30);
    const history = await monitor.getEventHistory();
    assert.equal(history.length, 35);
    assert.equal(history[0].id, '34');
    assert.deepEqual(history.at(-1), records[0]);
  });
});

test('scanFingerprintAccounts hashes UUIDs to 8-char prefixes and never leaks secrets', async () => {
  await withTempDir(async (dir) => {
    const claudeJson = path.join(dir, '.claude.json');
    await writeFile(claudeJson, JSON.stringify({
      oauthAccount: {
        accountUuid: '550e8400-e29b-41d4-a716-446655440000',
        emailAddress: 'secret-user@example.com',
        accessToken: 'sk-ant-secret-token-should-never-appear',
      },
    }), 'utf8');

    const hashes = await scanFingerprintAccounts({ homeDir: dir, appDataDir: '', localAppDataDir: '', stateDir: '' });
    assert.equal(hashes.length, 1);
    assert.match(hashes[0], /^[a-f0-9]{8}$/);
    assert.notEqual(hashes[0], '550e8400');

    // Legacy CSV fallback compatibility
    const count = await countClaudeProcesses({
      platform: 'win32',
      run: async () => ({
        stdout: '"Claude.exe","1234","Console","1","100,000 K"\r\n"Claude.exe","5678","Console","1","50,000 K"\r\n',
      }),
    });
    assert.equal(count, 2);

    // 3-surface accurate counting: excludes Electron gpu/renderer/utility/crashpad helpers,
    // counts Desktop main + embedded claude-code + standalone Node CLI + managed web pages.
    const threeSurfaceCount = await countClaudeProcesses({
      platform: 'win32',
      webPages: 1,
      run: async () => ({
        stdout: JSON.stringify([
          { name: 'claude.exe', exe: 'C:\\Program Files\\WindowsApps\\Claude\\app\\claude.exe', cmd: '"claude.exe"' },
          { name: 'claude.exe', exe: 'C:\\Program Files\\WindowsApps\\Claude\\app\\claude.exe', cmd: '"claude.exe" --type=gpu-process' },
          { name: 'claude.exe', exe: 'C:\\Program Files\\WindowsApps\\Claude\\app\\claude.exe', cmd: '"claude.exe" --type=renderer' },
          { name: 'claude.exe', exe: 'C:\\Program Files\\WindowsApps\\Claude\\app\\claude.exe', cmd: '"claude.exe" --type=utility' },
          { name: 'claude.exe', exe: 'C:\\Program Files\\WindowsApps\\Claude\\app\\claude.exe', cmd: '"claude.exe" --type=crashpad-handler' },
          { name: 'claude.exe', exe: 'C:\\Users\\u\\AppData\\Local\\Claude-Data\\claude_pkg\\claude-code\\2.1.334\\abc\\claude.exe', cmd: '"claude.exe" --output-format stream-json' },
          { name: 'node.exe', exe: 'C:\\nodejs\\node.exe', cmd: 'node C:\\npm\\node_modules\\@anthropic-ai\\claude-code\\cli.js' },
          { name: 'node.exe', exe: 'C:\\nodejs\\node.exe', cmd: 'node D:\\EnvGuardCC\\desktop\\backend.mjs' },
        ]),
      }),
    });
    assert.equal(threeSurfaceCount, 4); // 1 desktop + 1 embedded code + 1 CLI + 1 managed web
  });
});

test('ProtectionService lifecycle drives sessionMonitor start, exit change, TUN drop/recovery, and stop', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-01T15:00:00.000Z');
    let tunState = 'ready';
    let tunListener = null;
    const tun = {
      status: () => ({ state: tunState }),
      refresh: async () => ({ state: tunState }),
      subscribe: (fn) => { tunListener = fn; return () => { tunListener = null; }; },
      stopWatch: () => {},
    };
    const localGuard = {
      isEnabled: () => true,
      engage: async () => {},
      release: async () => {},
      blockProxy: async () => {},
      inspect: async () => ({ quicBlockedPrograms: 2 }),
    };
    let exitIp = '203.0.113.1';
    let exitCountry = 'US';
    const sessionMonitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        tunState,
        quicBlockedPrograms: 2,
        timezoneSynced: true,
        claudeProcessCount: 1,
      }),
    });

    const service = createProtectionService({
      stateDir,
      runtime: {
        load: async () => {},
        policy: {},
        enabled: false,
        clients: new Map(),
        close: async () => ({ results: [] }),
        restore: async () => ({ results: [] }),
        apply: async () => ({ results: [] }),
      },
      browserCloak: {
        sync: async () => ({ results: [{ state: 'verified' }], requestProbe: { state: 'verified' } }),
        close: async () => {},
      },
      currentZone: async () => 'America/New_York',
      setZone: async () => {},
      canTest: () => true,
      detectExit: async () => ({
        primary: { ip: exitIp, countryCode: exitCountry, city: 'New York', timezone: 'America/New_York', org: 'Test ISP', hosting: false },
        consistentCountry: true,
      }),
      localGuard,
      tun,
      sessionMonitor,
      platform: 'linux',
      gatewayRequest: async (endpoint) => {
        if (endpoint === '/__checkcc/status') return { cloak: { enabled: false } };
        if (endpoint === '/__checkcc/simulation') return { running: false, state: 'passed', runId: 'run-1' };
        return { ok: true };
      },
    });

    await service.start('http://localhost:3000');
    let snap = sessionMonitor.snapshot();
    assert.equal(snap.active, true);
    assert.equal(snap.currentExit?.ip, '203.0.113.1');

    // Simulate exit drift during retest
    clock += 10_000;
    exitIp = '203.0.113.99';
    exitCountry = 'JP';
    await service.retest();
    snap = sessionMonitor.snapshot();
    assert.equal(snap.exitChangeCount, 1);
    assert.equal(snap.currentExit?.ip, '203.0.113.99');

    // Simulate TUN drop and recovery
    clock += 10_000;
    tunState = 'missing';
    await service.checkTun();
    snap = sessionMonitor.snapshot();
    assert.equal(snap.tunDropCount, 1);
    assert.equal(snap.tunState, 'missing');

    clock += 10_000;
    tunState = 'ready';
    await service.checkTun();
    snap = sessionMonitor.snapshot();
    assert.equal(snap.tunState, 'ready');
    assert.ok(snap.recentEvents.some((e) => e.kind === 'tun_recovered'));

    // Stop protection -> monitor stops but keeps history
    await service.stop();
    snap = sessionMonitor.snapshot();
    assert.equal(snap.active, false);
    assert.equal(snap.exitChangeCount, 1);
    assert.equal(snap.tunDropCount, 1);
    assert.ok(snap.recentEvents.some((e) => e.kind === 'protection_stopped'));
    void tunListener;
  });
});

test('detectBypassSockets flags public TCP & non-TUN UDP binds while ignoring Fake-IP and loopback', async () => {
  const result = await detectBypassSockets({
    platform: 'win32',
    run: async () => ({
      stdout: JSON.stringify([
        // Public TCP direct bypass -> SHOULD FLAG
        { proto: 'TCP', local: '192.168.1.50:54321', localIp: '192.168.1.50', remote: '160.79.104.10', port: 443, pid: 1001 },
        // Fake-IP 198.18.x.x (TUN) -> SHOULD IGNORE
        { proto: 'TCP', local: '198.18.0.1:54322', localIp: '198.18.0.1', remote: '198.18.0.45', port: 443, pid: 1001 },
        // Local proxy 127.0.0.1 -> SHOULD IGNORE
        { proto: 'TCP', local: '127.0.0.1:54323', localIp: '127.0.0.1', remote: '127.0.0.1', port: 7890, pid: 1001 },
        // RFC1918 LAN -> SHOULD IGNORE
        { proto: 'TCP', local: '192.168.1.50:54324', localIp: '192.168.1.50', remote: '10.0.0.5', port: 8080, pid: 1001 },
        // UDP bound to non-TUN NIC IP -> SHOULD FLAG
        { proto: 'UDP', local: '192.168.1.50:60000', localIp: '192.168.1.50', port: 60000, pid: 1001 },
        // UDP bound to wildcard / loopback / 198.18.0.1 -> SHOULD IGNORE
        { proto: 'UDP', local: '0.0.0.0:60001', localIp: '0.0.0.0', port: 60001, pid: 1001 },
        { proto: 'UDP', local: '127.0.0.1:60002', localIp: '127.0.0.1', port: 60002, pid: 1001 },
        { proto: 'UDP', local: '198.18.0.1:60003', localIp: '198.18.0.1', port: 60003, pid: 1001 },
      ]),
    }),
  });

  assert.equal(result.length, 2);
  assert.equal(result[0].type, 'direct_bypass');
  assert.equal(result[0].proto, 'TCP');
  assert.equal(result[0].remote, '160.79.104.10');
  assert.equal(result[0].port, 443);
  assert.equal(result[1].type, 'direct_bypass');
  assert.equal(result[1].proto, 'UDP');
  assert.equal(result[1].local, '192.168.1.50:60000');

  // Non-Windows or command failure gracefully returns []
  assert.deepEqual(await detectBypassSockets({ platform: 'linux' }), []);
  assert.deepEqual(await detectBypassSockets({ platform: 'win32', run: async () => { throw new Error('boom'); } }), []);

  // Active non-198.18 TUN interface (e.g. sing-box 172.19.0.1) should not be misclassified as direct bypass
  const non198Result = await detectBypassSockets({
    platform: 'win32',
    listInterfaces: () => ({
      'sing-tun': [{ address: '172.19.0.1', family: 'IPv4', internal: false }],
      WLAN: [{ address: '192.168.1.50', family: 'IPv4', internal: false }],
    }),
    run: async () => ({
      stdout: JSON.stringify([
        { proto: 'TCP', local: '172.19.0.1:54325', localIp: '172.19.0.1', remote: '160.79.104.10', port: 443, pid: 1002 },
        { proto: 'UDP', local: '172.19.0.1:60004', localIp: '172.19.0.1', port: 60004, pid: 1002 },
        { proto: 'TCP', local: '192.168.1.50:54326', localIp: '192.168.1.50', remote: '160.79.104.10', port: 443, pid: 1002 },
      ]),
    }),
  });
  assert.equal(non198Result.length, 1);
  assert.equal(non198Result[0].local, '192.168.1.50:54326');
});

test('parseWindowsFirewallDrops parses SEND DROP lines for UDP 443 and TCP 443/80 with sinceMs filtering', async () => {
  const sampleLog = [
    '#Version: 1.5',
    '#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path',
    '2026-12-01 09:59:59 DROP UDP 192.168.1.5 160.79.104.10 51000 443 1280 - - - - - - - SEND',
    '2026-12-01 10:00:05 DROP UDP 192.168.1.5 160.79.104.10 51001 443 1280 - - - - - - - SEND',
    '2026-12-01 10:00:06 DROP TCP 192.168.1.5 160.79.104.20 51002 443 52 S 1 0 64240 - - - SEND',
    '2026-12-01 10:00:07 DROP TCP 192.168.1.5 160.79.104.21 51003 80 52 S 1 0 64240 - - - SEND',
    '2026-12-01 10:00:08 ALLOW UDP 192.168.1.5 160.79.104.10 51004 443 1280 - - - - - - - SEND',
    '2026-12-01 10:00:09 DROP UDP 192.168.1.5 160.79.104.10 51005 443 1280 - - - - - - - RECEIVE',
    '2026-12-01 10:00:10 DROP UDP 192.168.1.5 8.8.8.8 51006 53 60 - - - - - - - SEND',
  ].join('\r\n');

  const sinceMs = Date.parse('2026-12-01T10:00:00');
  const drops = parseWindowsFirewallDrops(sampleLog, { sinceMs });
  assert.equal(drops.length, 3);
  assert.equal(drops[0].type, 'firewall_quic');
  assert.equal(drops[0].target, '160.79.104.10:443');
  assert.equal(drops[1].type, 'firewall_guard');
  assert.equal(drops[1].target, '160.79.104.20:443');
  assert.equal(drops[2].type, 'firewall_guard');
  assert.equal(drops[2].target, '160.79.104.21:80');

  // Unreadable log returns [] gracefully
  const missing = await readWindowsFirewallDrops({
    platform: 'win32',
    readText: async () => { throw Object.assign(new Error('EACCES'), { code: 'EACCES' }); },
  });
  assert.deepEqual(missing, []);
});

test('sessionMonitor records interceptions, deduplicates direct_bypass, and surfaces categorized findings in buildHealthReport', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-01T10:00:00.000Z');
    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        platform: 'win32',
        currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'Los Angeles', org: 'Clean ISP', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 2,
        timezoneSynced: true,
        claudeProcessCount: 1,
        accountHashes: ['acct-single-1111'],
        bypassEvents: [
          { type: 'direct_bypass', proto: 'TCP', local: '192.168.1.5:50000', remote: '160.79.104.10', port: 443, process: 'claude.exe', detail: 'direct bypass test' },
        ],
        firewallDrops: [
          { id: 'fw-fixed-1', at: '2026-12-01T10:00:05.000Z', type: 'firewall_quic', proto: 'UDP', local: '192.168.1.5:50001', remote: '160.79.104.10', port: 443, target: '160.79.104.10:443', detail: '防火墙 QUIC (UDP/443) 拦截' },
        ],
      }),
    });

    await monitor.startSession();
    await monitor.recordNetworkInterception({
      type: 'gatekeeper',
      host: 'claude.ai',
      port: 443,
      method: 'CONNECT',
      proto: 'TCP',
      reason: '本地门卫拦截（环境防护未开启或 TUN 未就绪）',
    });

    // Re-sampling within dedup window should NOT duplicate identical direct_bypass or fw-fixed-1
    clock += 10_000;
    const snap = await monitor.sampleNow();
    assert.equal(snap.interceptions.counts.total, 3);
    assert.equal(snap.interceptions.counts.gatekeeper, 1);
    assert.equal(snap.interceptions.counts.firewall_quic, 1);
    assert.equal(snap.interceptions.counts.direct_bypass, 1);

    const { report } = await monitor.generateReport();
    assert.equal(report.verdict, 'high_risk');
    assert.equal(report.interceptions.counts.direct_bypass, 1);
    const bypassFinding = report.localFindings.find((f) => f.id === 'direct_bypass');
    assert.ok(bypassFinding, 'expected direct_bypass high-risk finding');
    assert.equal(bypassFinding.severity, 'high');
    assert.equal(bypassFinding.category, 'firewall');
    assert.equal(bypassFinding.categoryLabel, '防火墙拦截');
    assert.ok(Array.isArray(bypassFinding.evidenceList) && bypassFinding.evidenceList.length > 0);
    assert.ok(report.passedChecks.every((c) => typeof c.category === 'string' && typeof c.categoryLabel === 'string'));
    assert.match(report.markdown, /## 网络拦截与绕行明细/);
    assert.match(report.markdown, /绕行直连 1/);
  });
});

test('inspectClaudeIdentities decodes ant-did, lists multiple accounts, never leaks tokens, and detects clean state', async () => {
  await withTempDir(async (root) => {
    const homeDir = path.join(root, 'home');
    const localAppDataDir = path.join(root, 'localappdata');
    const pkgDir = path.join(localAppDataDir, 'Claude-Data', 'claude_pzs8sxrjxfjjc');
    const sessionOrgDir = path.join(
      pkgDir,
      'claude-code-sessions',
      '22222222-2222-4222-8222-222222222222',
      '33333333-3333-4333-8333-333333333333',
    );
    await mkdir(homeDir, { recursive: true });
    await mkdir(sessionOrgDir, { recursive: true });

    const decodedDid = 'b2d6e11e-c350-4847-a0de-7cfd1e345c49';
    const encodedDid = Buffer.from(decodedDid, 'utf8').toString('base64');

    await writeFile(path.join(homeDir, '.claude.json'), JSON.stringify({
      userID: 'abcdef0123456789abcdef0123456789',
      machineID: 'fedcba9876543210fedcba9876543210',
      oauthAccount: {
        accountUuid: '11111111-1111-4111-8111-111111111111',
        organizationUuid: '99999999-9999-4999-8999-999999999999',
        emailAddress: 'alice@example.com',
        displayName: 'Alice',
        billingType: 'stripe_subscription',
        seatTier: 'pro',
        accessToken: 'sk-ant-oat01-SECRET-NEVER-LEAK',
      },
    }), 'utf8');

    await writeFile(path.join(pkgDir, 'ant-did'), encodedDid, 'utf8');
    await writeFile(path.join(pkgDir, 'ant-device-registry.json'), JSON.stringify({
      '11111111-1111-4111-8111-111111111111': 'pk1:ABCDEFGHIJKLMNOPQRSTUV:dev-uuid-1111',
      '22222222-2222-4222-8222-222222222222': 'pk1:ZZZZZZZZZZZZZZZZZZZZZZ:dev-uuid-2222',
    }), 'utf8');
    await writeFile(path.join(pkgDir, 'config.json'), JSON.stringify({
      lastKnownAccountUuid: '11111111-1111-4111-8111-111111111111',
      'oauth:tokenCacheV2': 'SUPER-SECRET-TOKEN-CACHE',
    }), 'utf8');
    await writeFile(path.join(pkgDir, 'ccd-ids.json'), JSON.stringify({ salt: 'ccd-salt-value-1' }), 'utf8');
    await writeFile(path.join(pkgDir, 'remote-control-state.json'), JSON.stringify({ telemetrySalt: 'rc-salt-value-2' }), 'utf8');

    const identities = await inspectClaudeIdentities({
      homeDir,
      appDataDir: '',
      localAppDataDir,
      stateDir: '',
      platform: 'win32',
    });

    assert.equal(identities.clean, false);
    assert.equal(identities.totalAccounts, 2);
    assert.equal(identities.accounts.length, 2);

    const acct1 = identities.accounts.find((a) => a.accountUuid === '11111111-1111-4111-8111-111111111111');
    const acct2 = identities.accounts.find((a) => a.accountUuid === '22222222-2222-4222-8222-222222222222');
    assert.ok(acct1 && acct2);
    assert.equal(acct1.email, 'alice@example.com');
    assert.equal(acct1.boundDeviceId, 'dev-uuid-1111');
    assert.ok(acct1.sources.length >= 3);
    assert.equal(acct2.organizationUuid, '33333333-3333-4333-8333-333333333333');
    assert.equal(acct2.boundDeviceId, 'dev-uuid-2222');

    const antDidItem = identities.deviceIds.find((d) => d.key === 'ant_did');
    assert.ok(antDidItem);
    assert.equal(antDidItem.value, decodedDid);
    assert.equal(antDidItem.rawValue, encodedDid);
    assert.ok(identities.deviceIds.some((d) => d.key === 'machine_id' && d.value === 'fedcba9876543210fedcba9876543210'));
    assert.ok(identities.deviceIds.some((d) => d.key === 'user_id' && d.value === 'abcdef0123456789abcdef0123456789'));
    assert.ok(identities.deviceIds.some((d) => d.key === 'ccd_salt' && d.value === 'ccd-salt-value-1'));
    assert.ok(identities.deviceIds.some((d) => d.key === 'telemetry_salt' && d.value === 'rc-salt-value-2'));

    // Never leak OAuth tokens anywhere in serialized output
    const serialized = JSON.stringify(identities);
    assert.doesNotMatch(serialized, /sk-ant-oat01|SUPER-SECRET-TOKEN-CACHE/);

    // Verify Markdown masks email and reports multi-account finding
    const report = buildHealthReport({ identities, fingerprintAccountsSeen: 2 }, []);
    assert.equal(report.verdict, 'high_risk');
    assert.ok(report.localFindings.some((f) => f.id === 'multi_account_fingerprint'));
    assert.match(report.markdown, /## 本机账号与发送给 Claude 的设备标识/);
    assert.match(report.markdown, /al\*\*\*@example\.com/);
    assert.doesNotMatch(report.markdown, /alice@example\.com/);
    assert.match(report.markdown, /b2d6e11e-c350-4847-a0de-7cfd1e345c49/);

    // Clean state check when directory is empty
    const emptyDir = path.join(root, 'empty');
    await mkdir(emptyDir, { recursive: true });
    const clean = await inspectClaudeIdentities({
      homeDir: emptyDir,
      appDataDir: '',
      localAppDataDir: emptyDir,
      stateDir: '',
      platform: 'win32',
    });
    assert.equal(clean.clean, true);
    assert.equal(clean.totalAccounts, 0);
    assert.equal(clean.totalDeviceIds, 0);
  });
});

test('supports 3-surface split, exitTrail, resetHistory, environment conflicts, and risk-domain routing check', async () => {
  await withTempDir(async (stateDir) => {
    // 1. 3-surface instance breakdown
    const instances = await countClaudeInstances({
      platform: 'win32',
      webPages: 2,
      run: async () => ({
        stdout: JSON.stringify([
          { name: 'claude.exe', exe: 'C:\\WindowsApps\\Claude\\claude.exe', cmd: '"claude.exe"' },
          { name: 'claude.exe', exe: 'C:\\WindowsApps\\Claude\\claude.exe', cmd: '"claude.exe" --type=renderer' },
          { name: 'claude.exe', exe: 'C:\\Claude-Data\\pkg\\claude-code\\2.1\\hash\\claude.exe', cmd: '"claude.exe"' },
          { name: 'node.exe', exe: 'C:\\node.exe', cmd: 'node @anthropic-ai/claude-code/cli.js' },
        ]),
      }),
    });
    assert.deepEqual(instances, { total: 5, desktop: 1, claudeCode: 2, web: 2 });

    // 2. Environment conflicts (corp VPN + stray core + system proxy with TUN)
    const conflicts = await detectEnvironmentConflicts({
      platform: 'win32',
      tunState: 'ready',
      run: async () => ({
        stdout: JSON.stringify({
          adapters: [
            { Name: 'FlClash', InterfaceDescription: 'Wintun Userspace Tunnel' },
            { Name: 'SVN Adapter', InterfaceDescription: 'Huawei SVN Virtual Adapter' },
          ],
          procs: ['FlClashCore', 'clash-core-service'],
          proxyOn: true,
          proxyServer: '127.0.0.1:7890',
        }),
      }),
    });
    assert.equal(conflicts.length, 3);
    assert.ok(conflicts.some((c) => c.id === 'corp_vpn_adapter'));
    assert.ok(conflicts.some((c) => c.id === 'stray_proxy_core'));
    assert.ok(conflicts.some((c) => c.id === 'system_proxy_with_tun'));

    // 3. Risk-domain routing self-check
    const domainRes = await checkRiskDomainRouting({
      tunState: 'ready',
      proxyAddress: null,
      lookup: async (host) => (
        host === 'sentry.io'
          ? [{ address: '34.120.195.249', family: 4 }]
          : [{ address: '198.18.0.42', family: 4 }]
      ),
    });
    assert.equal(domainRes.allProxied, false);
    assert.equal(domainRes.directRiskCount, 1);
    assert.equal(domainRes.items.find((i) => i.domain === 'api.anthropic.com')?.status, 'tun_fakeip');
    assert.equal(domainRes.items.find((i) => i.domain === 'sentry.io')?.status, 'direct_risk');

    // 4. exitTrail + resetHistory clears old account hashes and events
    let clock = Date.parse('2026-12-02T08:00:00.000Z');
    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        currentExit: { ip: '198.51.100.1', countryCode: 'US', city: 'Los Angeles', org: 'Test ISP', networkType: 'residential' },
        tunState: 'ready',
        claudeProcessCount: 5,
        claudeInstances: instances,
        accountHashes: ['old-acct-1', 'old-acct-2'],
        environmentConflicts: conflicts,
      }),
    });
    await monitor.startSession();
    let snap = monitor.snapshot();
    assert.equal(snap.fingerprintAccountsSeen, 2);
    assert.equal(snap.exitTrail.length, 1);
    assert.deepEqual(snap.claudeInstances, { desktop: 1, claudeCode: 2, web: 2 });
    assert.equal(snap.environmentConflicts.length, 3);

    clock += 5000;
    snap = await monitor.resetHistory({ reason: 'claude_reset' });
    assert.equal(snap.fingerprintAccountsSeen, 0);
    assert.equal(snap.warningCount, 0);
    assert.equal(snap.riskCount, 0);
    assert.equal(snap.recentEvents[0]?.kind, 'history_reset');
  });
});

test('inspectClaudeHistory & buildHealthReport analyze Claude logs, backups, Preferences, and session bursts without prior EGCC', async () => {
  await withTempDir(async (rootDir) => {
    const homeDir = path.join(rootDir, 'home');
    const appDataDir = path.join(rootDir, 'roaming');
    const localAppDataDir = path.join(rootDir, 'local');
    const nowMs = Date.now();
    const recentIso = new Date(nowMs - 2 * 3600_000).toISOString();

    // 1. Roaming Claude Desktop profile + logs + Preferences
    const roamingClaude = path.join(appDataDir, 'Claude');
    await mkdir(path.join(roamingClaude, 'logs'), { recursive: true });
    await writeFile(path.join(roamingClaude, 'config.json'), JSON.stringify({
      lastKnownAccountUuid: '11111111-1111-4111-8111-111111111111',
    }));
    await writeFile(path.join(roamingClaude, 'Preferences'), JSON.stringify({
      intl: { accept_languages: 'zh-CN,zh,en-US' },
    }));
    await writeFile(path.join(roamingClaude, 'logs', 'main.log'), [
      `${recentIso} [info] launching Claude Desktop with --lang=zh-CN`,
      `${recentIso} [error] net::ERR_PROXY_CONNECTION_FAILED https://api.anthropic.com/v1/messages`,
      `${recentIso} [error] net::ERR_QUIC_PROTOCOL_ERROR`,
      `${recentIso} [error] net::ERR_CONNECTION_RESET`,
      `${recentIso} [error] api.anthropic.com returned status code 403 Forbidden`,
      `${recentIso} [error] Your account is on hold due to unusual activity`,
    ].join('\n'));

    // 2. Second active MSIX Desktop profile (multi-profile + session dir with a 4th account + MSIX Local logs)
    const msixClaude = path.join(localAppDataDir, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalCache', 'Roaming', 'Claude');
    await mkdir(path.join(msixClaude, 'claude-code-sessions', '44444444-4444-4444-8444-444444444444'), { recursive: true });
    await writeFile(path.join(msixClaude, 'config.json'), JSON.stringify({
      lastKnownAccountUuid: '11111111-1111-4111-8111-111111111111',
    }));
    const msixLocalLogs = path.join(localAppDataDir, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalCache', 'Local', 'Claude', 'logs', 'mcp');
    await mkdir(msixLocalLogs, { recursive: true });
    await writeFile(path.join(msixLocalLogs, 'bridge.log'), `${recentIso} [error] net::ERR_TUNNEL_CONNECTION_FAILED\n`);

    // 3. ~/.claude.json + backup showing historical multi-account on same machineID
    await mkdir(path.join(homeDir, '.claude', 'backups'), { recursive: true });
    await writeFile(path.join(homeDir, '.claude.json'), JSON.stringify({
      numStartups: 42,
      firstStartTime: new Date(nowMs - 5 * 86400_000).toISOString(),
      machineID: 'shared-machine-id-9999',
      oauthAccount: {
        accountUuid: '22222222-2222-4222-8222-222222222222',
        emailAddress: 'alice@example.com',
      },
    }));
    await writeFile(path.join(homeDir, '.claude', 'backups', '.claude.json.backup.1'), JSON.stringify({
      machineID: 'shared-machine-id-9999',
      oauthAccount: {
        accountUuid: '33333333-3333-4333-8333-333333333333',
        emailAddress: 'bob@example.com',
      },
    }));

    // 4. 5 concurrent Claude Code session files within the same 5-min window (secret prompt must never appear in report)
    const projDir = path.join(homeDir, '.claude', 'projects', 'demo-proj');
    await mkdir(projDir, { recursive: true });
    for (let i = 1; i <= 5; i += 1) {
      await writeFile(
        path.join(projDir, `session-${i}.jsonl`),
        `{"type":"user","timestamp":"${recentIso}","message":"SUPER_SECRET_PROMPT_DO_NOT_LEAK_${i}"}\n`,
      );
    }

    const history = await inspectClaudeHistory({
      homeDir,
      appDataDir,
      localAppDataDir,
      platform: 'win32',
      now: () => nowMs,
      windowDays: 14,
    });

    assert.equal(history.hasClaudeData, true);
    assert.ok(history.riskEvents.some((e) => e.kind === 'account_hold'));
    assert.ok(history.riskEvents.some((e) => e.kind === 'http_403'));
    assert.equal(history.sourcesScanned.desktopLogFiles, 2);
    assert.equal(history.networkErrorSummary.total, 4);
    assert.ok(history.zhLocaleTraces.length >= 2);
    assert.equal(history.historicalAccounts.length, 4);
    assert.ok(history.historicalAccounts.some((a) => a.accountUuid === '44444444-4444-4444-8444-444444444444'));
    assert.equal(history.sharedMachineIds.length, 1);
    assert.equal(history.crossClientMismatch, true);
    assert.equal(history.sessionStats.peakConcurrentSessions, 5);
    assert.equal(history.activeDesktopProfiles.length, 2);

    const monitor = createSessionMonitor({
      stateDir: path.join(rootDir, 'state'),
      now: () => nowMs,
      intervalMs: 0,
      inspectHistory: async () => history,
      sampleSnapshot: async () => ({
        currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'Los Angeles', org: 'Residential ISP', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 3,
        timezoneSynced: true,
        claudeProcessCount: 0,
      }),
    });

    const { report } = await monitor.generateReport();
    assert.equal(report.verdict, 'high_risk');
    const ids = new Set(report.localFindings.map((f) => f.id));
    assert.ok(ids.has('history_risk_events'));
    assert.ok(ids.has('history_multi_account'));
    assert.ok(ids.has('history_network_errors'));
    assert.ok(ids.has('history_high_concurrency'));
    assert.ok(ids.has('history_zh_locale'));
    assert.ok(ids.has('history_multi_profile'));
    assert.match(report.markdown, /Claude 本地历史溯源/);
    assert.doesNotMatch(report.markdown, /SUPER_SECRET_PROMPT_DO_NOT_LEAK/);
  });
});

test('buildHealthReport filters recovered QUIC and full-guard states while flagging active unblocked QUIC', () => {
  // 1. Currently restored (3 programs blocked) with past quic_unblocked event -> filtered out to passedChecks
  const recovered = buildHealthReport(
    {
      active: true,
      quicBlockedPrograms: 3,
      tunState: 'ready',
      timezoneSynced: true,
      claudeProcessCount: 0,
      claudeProcessPeak: 0,
      fingerprintAccountsSeen: 1,
    },
    [{ id: 'ev-1', at: '2026-12-04T01:00:00.000Z', level: 'warning', kind: 'quic_unblocked', title: 'QUIC 未拦截', detail: '临时未生效' }],
  );
  assert.ok(!recovered.localFindings.some((f) => f.id === 'quic_unblocked'));
  assert.ok(recovered.passedChecks.some((c) => c.id === 'quic_blocked'));

  // 2. Full localGuard active (guardActive: true, quicBlockedPrograms: 0) -> stricter than QUIC block, must NOT alarm
  const fullGuard = buildHealthReport(
    {
      active: true,
      guardActive: true,
      quicBlockedPrograms: 0,
      tunState: 'ready',
      timezoneSynced: true,
      claudeProcessCount: 0,
      claudeProcessPeak: 0,
      fingerprintAccountsSeen: 1,
    },
    [],
  );
  assert.ok(!fullGuard.localFindings.some((f) => f.id === 'quic_unblocked'));
  assert.ok(fullGuard.passedChecks.some((c) => c.id === 'quic_blocked'));

  // 3. Protection actively releasing traffic (guardActive: false) with 0 QUIC rules -> must alarm
  const realMissing = buildHealthReport(
    {
      active: true,
      guardActive: false,
      quicBlockedPrograms: 0,
      tunState: 'ready',
      timezoneSynced: true,
      claudeProcessCount: 0,
      claudeProcessPeak: 0,
      fingerprintAccountsSeen: 1,
    },
    [],
  );
  assert.ok(realMissing.localFindings.some((f) => f.id === 'quic_unblocked'));
});

test('createSessionMonitor propagates guardActive through snapshot, resetHistory, and generateReport without false quic_unblocked', async () => {
  await withTempDir(async (stateDir) => {
    const monitor = createSessionMonitor({
      stateDir,
      intervalMs: 0,
      startupGraceMs: 0,
      sampleSnapshot: async () => ({
        platform: 'win32',
        tunState: 'ready',
        guardActive: true,
        quicBlockedPrograms: 0,
        timezoneSynced: true,
        claudeProcessCount: 0,
      }),
    });
    await monitor.startSession();
    assert.equal(monitor.snapshot().guardActive, true);
    assert.ok(!monitor.getEvents().some((e) => e.kind === 'quic_unblocked'));
    const { report } = await monitor.generateReport();
    assert.ok(!report.localFindings.some((f) => f.id === 'quic_unblocked'));
    assert.ok(report.passedChecks.some((c) => c.id === 'quic_blocked'));

    await monitor.resetHistory({ reason: 'manual' });
    assert.equal(monitor.snapshot().guardActive, true);
  });
});

test('inspectBootWakeRisks detects real wake-window direct_bypass leaks and filters recovered/noise transitions', async () => {
  const protStart = '2026-12-04T04:00:00.000Z';
  const claudeStart = '2026-12-04T03:59:15.000Z'; // 45s before guard
  const wakeAt = '2026-12-04T03:50:00.000Z';
  const leakAfterWake = '2026-12-04T03:50:18.000Z'; // +18s after wake

  const bootWake = await inspectBootWakeRisks({
    platform: 'win32',
    protectionStartedAt: protStart,
    now: () => Date.parse('2026-12-04T04:05:00.000Z'),
    run: async () => ({
      stdout: JSON.stringify({
        lastBootAt: '2026-12-04T03:58:50.000Z',
        autostartEntries: [{ source: 'MSIX StartupTask', name: 'ClaudeStartup', value: 'Enabled (State=2)' }],
        claudeProcesses: [{ pid: 4321, name: 'claude', startedAt: claudeStart }],
        wakeEvents: [
          { at: wakeAt, id: 507 },
          { at: '2026-12-04T03:50:01.000Z', id: 1 },
        ],
      }),
    }),
  });

  assert.equal(bootWake.claudeAutostartEnabled, true);
  assert.equal(bootWake.claudeStartedBeforeGuard, true);
  assert.equal(bootWake.leadSeconds, 45);
  assert.equal(bootWake.wakeEvents.length, 2);

  const report = buildHealthReport(
    {
      active: true,
      tunState: 'ready',
      tunDropCount: 2,
      timezoneSynced: true,
      quicBlockedPrograms: 3,
      claudeProcessCount: 1,
      claudeProcessPeak: 1,
      fingerprintAccountsSeen: 1,
      bootWake,
    },
    [
      { id: 'e1', at: leakAfterWake, level: 'risk', kind: 'direct_bypass', title: '绕过代理直连公网', detail: 'TCP 104.18.0.1:443' },
      { id: 'e2', at: leakAfterWake, level: 'risk', kind: 'timezone_mismatch', title: '系统时区不一致', detail: '恢复前短暂不一致' },
    ],
  );

  const byId = new Map(report.localFindings.map((f) => [f.id, f]));
  assert.equal(byId.get('boot_autostart_race')?.severity, 'high');
  assert.equal(byId.get('claude_started_before_guard')?.severity, 'high');
  assert.equal(byId.get('wake_window_leak')?.severity, 'high');
  // Only real leak signal (direct_bypass) is correlated; routine timezone transition is ignored, and 2 close wake events dedup to 1
  assert.equal(byId.get('wake_window_leak')?.evidenceList?.length, 1);
  assert.match(report.markdown, /开机自启与息屏唤醒核验/);
  // Recovered TUN (no directBypassCount in snapshot) & recovered timezone are filtered to passedChecks
  assert.ok(!byId.has('tun_drops'));
  assert.ok(!byId.has('timezone_mismatch'));
  assert.ok(report.passedChecks.some((c) => c.id === 'tun_stable'));
  assert.ok(report.passedChecks.some((c) => c.id === 'timezone_synced'));
});

test('startupGraceMs suppresses transient startup events and logs both after grace, and resetHistory preserves protectionStartedAt', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-04T04:00:00.000Z');
    let observedProtectionStart = null;
    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      startupGraceMs: 25_000,
      inspectBootWake: async ({ protectionStartedAt }) => {
        observedProtectionStart = protectionStartedAt;
        return {
          scannedAt: new Date(clock).toISOString(),
          lastBootAt: null,
          claudeAutostartEnabled: false,
          autostartEntries: [],
          claudeStartedBeforeGuard: false,
          earliestClaudeStartedAt: null,
          protectionStartedAt,
          leadSeconds: 0,
          wakeEvents: [],
        };
      },
      sampleSnapshot: async () => ({
        platform: 'win32',
        tunState: 'ready',
        quicBlockedPrograms: 0,
        timezoneSynced: false,
        claudeProcessCount: 0,
      }),
    });
    await monitor.startSession();
    clock += 10_000;
    await monitor.sampleNow();
    let kinds = monitor.getEvents().map((e) => e.kind);
    assert.ok(!kinds.includes('quic_unblocked'));
    assert.ok(!kinds.includes('timezone_mismatch'));

    clock += 20_000; // now +30s > 25s grace
    await monitor.sampleNow();
    kinds = monitor.getEvents().map((e) => e.kind);
    assert.ok(kinds.includes('quic_unblocked'));
    assert.ok(kinds.includes('timezone_mismatch'));

    // Resetting history while active must preserve original protectionStartedAt for bootWake comparison
    clock += 60_000;
    await monitor.resetHistory({ reason: 'manual' });
    await monitor.generateReport();
    assert.equal(observedProtectionStart, '2026-12-04T04:00:00.000Z');
  });
});

test('inspectClaudeHistory deduplicates Windows MSIX companion directories and ignores non-API JSONL noise', async () => {
  await withTempDir(async (root) => {
    const homeDir = path.join(root, 'home');
    const localAppDataDir = path.join(root, 'LocalAppData');
    const appDataDir = path.join(root, 'AppData');
    const msixDataDir = path.join(localAppDataDir, 'Claude-Data', 'claude_pzs8sxrjxfjjc');
    const msixLocalCacheDir = path.join(localAppDataDir, 'Packages', 'Claude_pzs8sxrjxfjjc', 'LocalCache', 'Roaming', 'Claude');
    const projectDir = path.join(homeDir, '.claude', 'projects', 'demo-proj');
    await mkdir(msixDataDir, { recursive: true });
    await mkdir(msixLocalCacheDir, { recursive: true });
    await mkdir(projectDir, { recursive: true });

    await writeFile(path.join(msixDataDir, 'config.json'), JSON.stringify({ accountUuid: '5f6d97c2-f206-4013-968a-28483ac92cb7' }), 'utf8');
    await writeFile(path.join(msixLocalCacheDir, 'Preferences'), JSON.stringify({ intl: { accept_languages: 'en-US,en' } }), 'utf8');

    const nowMs = Date.parse('2026-12-04T12:00:00.000Z');
    const lines = [
      // 1 user turn with nested timestamps inside payload (must count as 1, not 3)
      JSON.stringify({ type: 'user', timestamp: '2026-12-04T11:01:00.000Z', meta: { timestamp: '2026-12-04T11:01:00.100Z', extra: { timestamp: '2026-12-04T11:01:00.200Z' } } }),
      // 1 assistant turn
      JSON.stringify({ type: 'assistant', timestamp: '2026-12-04T11:01:05.000Z' }),
      // Non-API noise records (must NOT inflate peakHourlyEvents)
      JSON.stringify({ type: 'progress', timestamp: '2026-12-04T11:01:06.000Z' }),
      JSON.stringify({ type: 'file-history-snapshot', timestamp: '2026-12-04T11:01:07.000Z' }),
      JSON.stringify({ type: 'system', timestamp: '2026-12-04T11:01:08.000Z' }),
    ];
    await writeFile(path.join(projectDir, 'sess-1.jsonl'), lines.join('\n') + '\n', 'utf8');

    const history = await inspectClaudeHistory({
      homeDir,
      appDataDir,
      localAppDataDir,
      platform: 'win32',
      now: () => nowMs,
      windowDays: 14,
    });

    assert.equal(history.activeDesktopProfiles.length, 1);
    assert.equal(history.sessionStats.peakHourlyEvents, 2);
    assert.equal(history.sessionStats.peakConcurrentSessions, 1);

    const report = buildHealthReport({ active: true, claudeHistory: history }, []);
    assert.ok(!report.localFindings.some((f) => f.id === 'history_multi_profile'));
  });
});

test('protection service engages fail-closed guard on sleep suspend and auto-resumes on wake when TUN is ready', async () => {
  await withTempDir(async (stateDir) => {
    let tunState = 'ready';
    const listeners = new Set();
    const guardActions = [];
    const tun = {
      status: () => ({ state: tunState, error: null }),
      refresh: async () => ({ state: tunState, error: null }),
      subscribe: (fn) => { listeners.add(fn); return () => listeners.delete(fn); },
      stopWatch: () => listeners.clear(),
    };
    const localGuard = {
      isEnabled: () => true,
      engage: async () => { guardActions.push('engage'); },
      release: async () => { guardActions.push('release'); },
      blockProxy: async () => { guardActions.push('blockProxy'); },
    };
    const runtime = {
      policy: {},
      enabled: false,
      clients: new Map(),
      load: async () => {},
      close: async () => ({ results: [] }),
      restore: async () => ({ results: [] }),
      apply: async () => ({ results: [] }),
    };
    const browserCloak = {
      sync: async () => ({ results: [], requestProbe: { state: 'verified' } }),
      close: async () => {},
    };
    const svc = createProtectionService({
      stateDir,
      runtime,
      browserCloak,
      currentZone: async () => 'Pacific Standard Time',
      setZone: async () => {},
      canTest: () => true,
      detectExit: async () => ({
        consistentCountry: true,
        primary: { ip: '203.0.113.10', countryCode: 'US', city: 'Los Angeles', timezone: 'America/Los_Angeles', hosting: false },
      }),
      localGuard,
      tun,
      platform: 'win32',
      gatewayRequest: async (endpoint) => (endpoint === '/__checkcc/status' ? { cloak: { enabled: false } } : { running: false, score: 100 }),
    });

    await svc.start('http://127.0.0.1:3030');
    assert.equal(svc.report().enabled, true);
    guardActions.length = 0;

    // 1. Entering sleep must engage guard + block proxy immediately
    await svc.suspendForSleep();
    assert.ok(guardActions.includes('engage'));
    assert.ok(guardActions.includes('blockProxy'));
    guardActions.length = 0;

    // 2. Waking up while TUN is still missing must NOT release guard
    tunState = 'missing';
    await svc.resumeFromWake('http://127.0.0.1:3030');
    assert.ok(!guardActions.includes('release'));

    // 3. Once TUN becomes ready again, checkTun/resumeFromWake releases guard and restores enabled state
    tunState = 'ready';
    await svc.resumeFromWake('http://127.0.0.1:3030');
    assert.ok(guardActions.includes('release'));
    assert.equal(svc.report().enabled, true);

    svc.stopTunWatch();
  });
});

test('buildHealthReport ignores account self-check unless explicitly triggered, and recalculates verdict/findings when provided', async () => {
  await withTempDir(async (stateDir) => {
    const monitor = createSessionMonitor({
      stateDir,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        currentExit: { ip: '203.0.113.55', countryCode: 'US', city: 'Los Angeles', org: 'Cloud Hosting', networkType: 'datacenter' },
        tunState: 'ready',
        quicBlockedPrograms: 3,
        timezoneSynced: true,
        claudeProcessCount: 1,
      }),
      inspectIdentities: async () => ({
        scannedAt: '2026-12-05T07:00:00.000Z',
        accounts: [{
          accountUuid: 'acct-1',
          organizationUuid: 'org-local-1111',
          email: 'local@example.com',
          displayName: 'Local',
          billingType: 'stripe_subscription',
          seatTier: null,
          boundDeviceId: null,
          sources: ['Claude Code'],
        }],
        deviceIds: [],
        totalAccounts: 1,
        totalDeviceIds: 0,
        clean: false,
      }),
    });

    // 1. Routine report must NOT include accountCheck
    const baseline = await monitor.generateReport();
    assert.equal(baseline.report.accountCheck, undefined);
    assert.equal(baseline.report.verdict, 'attention'); // only datacenter_exit (medium)
    assert.ok(!baseline.report.localFindings.some((f) => f.category === 'account'));

    // 2. Manual account check: new account (<30d) on datacenter IP + org mismatch + pending KYC -> upgrades verdict to high_risk
    monitor.setAccountCheck({
      checkedAt: '2026-12-05T07:10:00.000Z',
      proxyAddress: 'http://127.0.0.1:7890',
      alive: true,
      httpStatus: 200,
      email: 'webuser@example.com',
      organizationUuid: 'org-web-2222',
      organizationName: 'Web Org',
      organizationCount: 1,
      createdAt: '2026-11-25T00:00:00.000Z',
      accountAgeDays: 10,
      capabilities: ['chat', 'claude_pro'],
      hasChatCapability: true,
      plan: 'Pro',
      billingType: 'google_play_subscription',
      rateLimitTier: 'pro',
      activeFlags: [],
      subscriptionStatus: 'active',
      billingInterval: 'monthly',
      subscriptionChannel: 'google_play',
      holdNotice: null,
      holdNoticeChecked: true,
      accessBlock: null,
      kycStatus: 'pending',
      kycCreatedAt: '2026-12-01T00:00:00.000Z',
      kycVerificationUrl: 'https://withpersona.com/verify?inquiry-id=inq_test123',
    });

    const enriched = await monitor.generateReport();
    assert.equal(enriched.report.verdict, 'high_risk');
    assert.ok(enriched.report.accountCheck);
    const findingIds = new Set(enriched.report.localFindings.map((f) => f.id));
    assert.ok(findingIds.has('account_new_on_datacenter'));
    assert.ok(findingIds.has('account_web_local_mismatch'));
    assert.ok(findingIds.has('account_kyc_pending'));
    assert.match(enriched.report.markdown, /Claude 账号自检（手动触发 · 仅经代理）/);
    assert.match(enriched.report.markdown, /127\.0\.0\.1:7890/);
    assert.doesNotMatch(enriched.report.markdown, /webuser@example\.com/);

    // 3. Clearing history clears in-memory accountCheck as well
    await monitor.resetHistory({ reason: 'manual' });
    assert.equal(monitor.snapshot().accountCheck, undefined);
  });
});

test('EnvironmentRuntime.inspectClaudeAccount strictly refuses direct or mismatched-proxy execution and parses proxied response', async () => {
  const { EnvironmentRuntime } = await import('./environment-runtime.mjs');

  // 1. No active proxy configured -> refuse
  const noProxyRuntime = new EnvironmentRuntime({ stateDir: process.cwd(), networkProxy: null });
  await assert.rejects(() => noProxyRuntime.inspectClaudeAccount(), /代理节点/);

  // 2. Managed browser connected WITHOUT proxy (networkKey: null) -> refuse
  const activeProxy = { url: new URL('http://127.0.0.1:7890') };
  const runtime = new EnvironmentRuntime({ stateDir: process.cwd(), networkProxy: activeProxy });
  runtime.clients.set('web', {
    kind: 'web',
    child: { exitCode: null },
    client: { closed: false, send: async () => { throw new Error('must not evaluate without proxy'); } },
    networkKey: null,
    sessions: new Map([['s1', { targetId: 't1', type: 'page' }]]),
    tasks: new Set(),
  });
  await assert.rejects(() => runtime.inspectClaudeAccount(), /无代理直连模式/);

  // 3. Managed browser bound to a DIFFERENT proxy -> refuse
  runtime.clients.get('web').networkKey = 'http://127.0.0.1:9999/';
  await assert.rejects(() => runtime.inspectClaudeAccount(), /代理节点与系统已选代理不一致/);

  // 4. Managed browser bound to exact active proxy -> succeeds and returns sanitized account check
  let evalCalls = 0;
  runtime.clients.set('web', {
    kind: 'web',
    child: { exitCode: null },
    client: {
      closed: false,
      send: async (method, params) => {
        assert.equal(method, 'Runtime.evaluate');
        evalCalls += 1;
        if (params.expression === "location.origin === 'https://claude.ai'") {
          return { result: { value: true } };
        }
        return {
          result: {
            value: {
              ok: true,
              status: 200,
              primaryOrg: {
                uuid: '171fa8ff-9229-4331-a1cc-6079ff0d493e',
                name: 'Test Org',
                created_at: '2026-06-01T10:00:00.000Z',
                capabilities: ['chat', 'claude_pro'],
                billing_type: 'google_play_subscription',
                rate_limit_tier: 'pro',
                active_flags: [],
              },
              organizationCount: 1,
              accountEmail: 'tester@example.com',
              appStart: { ok: true, status: 200, hold_notice: null, access_block: null },
              kyc: { ok: true, status: 200, kyc_status: 'verified', created_at: '2026-11-30T14:52:40Z', vendor_inquiry_url: 'https://withpersona.com/verify?inquiry-id=inq_ok' },
              subscription: { ok: true, status: 200, sub_status: 'active', billing_interval: 'monthly', subscription_details_url: 'https://play.google.com/store/account/subscriptions' },
            },
          },
        };
      },
    },
    networkKey: activeProxy.url.href,
    sessions: new Map([['s1', { targetId: 't1', type: 'page' }]]),
    tasks: new Set(),
  });

  const result = await runtime.inspectClaudeAccount();
  assert.equal(evalCalls, 2);
  assert.equal(result.alive, true);
  assert.equal(result.proxyAddress, 'http://127.0.0.1:7890');
  assert.equal(result.plan, 'Pro');
  assert.equal(result.subscriptionChannel, 'google_play');
  assert.equal(result.kycStatus, 'verified');
  assert.equal(result.holdNotice, null);
  assert.equal(result.holdNoticeChecked, true);
  assert.equal(result.kycVerificationUrl, 'https://withpersona.com/verify?inquiry-id=inq_ok');

  // 5. Max 5x via rate_limit_tier + reject malicious kycVerificationUrl
  runtime.clients.get('web').client.send = async (method, params) => {
    if (params.expression === "location.origin === 'https://claude.ai'") return { result: { value: true } };
    return {
      result: {
        value: {
          ok: true,
          status: 200,
          primaryOrg: {
            uuid: 'org-max5x',
            name: 'Max 5x Org',
            created_at: null,
            capabilities: ['chat'],
            billing_type: 'stripe_subscription',
            rate_limit_tier: 'default_claude_max_5x',
            active_flags: [],
          },
          organizationCount: 1,
          accountEmail: 'max@example.com',
          appStart: { ok: true, status: 200, hold_notice: null, access_block: null },
          kyc: { ok: true, status: 200, kyc_status: 'not_required', created_at: null, vendor_inquiry_url: 'https://evilwithpersona.com/verify?inquiry-id=inq_bad' },
          subscription: { ok: true, status: 200, sub_status: 'active', billing_interval: 'monthly', subscription_details_url: null },
        },
      },
    };
  };
  const max5xRes = await runtime.inspectClaudeAccount();
  assert.equal(max5xRes.plan, 'Max 5x');
  assert.equal(max5xRes.accountAgeDays, null);
  assert.equal(max5xRes.kycVerificationUrl, null);

  // 6. HTTP 403 forbidden + datacenter exit must NOT emit false-positive account_new_on_datacenter (Number(null) === 0 bug)
  const report403 = buildHealthReport({
    active: true,
    tunState: 'ready',
    quicBlockedPrograms: 2,
    timezoneSynced: true,
    currentExit: { ip: '203.0.113.88', countryCode: 'US', city: 'LA', org: 'DC', networkType: 'datacenter' },
    accountCheck: {
      checkedAt: '2026-12-05T07:50:00.000Z',
      proxyAddress: 'http://127.0.0.1:7890',
      alive: false,
      httpStatus: 403,
      email: null,
      organizationUuid: null,
      organizationName: null,
      organizationCount: 0,
      createdAt: null,
      accountAgeDays: null,
      capabilities: [],
      hasChatCapability: false,
      plan: 'Unknown',
      billingType: null,
      rateLimitTier: null,
      activeFlags: ['http_403'],
      subscriptionStatus: null,
      billingInterval: null,
      subscriptionChannel: null,
      holdNotice: 'http_403_forbidden',
      holdNoticeChecked: true,
      accessBlock: 'http_403',
      kycStatus: 'unavailable',
      kycCreatedAt: null,
      kycVerificationUrl: null,
    },
  });
  assert.equal(report403.verdict, 'high_risk');
  assert.ok(report403.localFindings.some((f) => f.id === 'account_restricted_or_hold'));
  assert.ok(!report403.localFindings.some((f) => f.id === 'account_new_on_datacenter'));
});

test('EnvironmentRuntime.inspectClaudeAccount auto-opens temp tab or auto-launches browser and cleans up unless user action is needed', async () => {
  const { EnvironmentRuntime } = await import('./environment-runtime.mjs');
  const activeProxy = { url: new URL('http://127.0.0.1:7890') };

  const okPayload = {
    ok: true,
    status: 200,
    primaryOrg: {
      uuid: 'org-auto',
      name: 'Auto Org',
      created_at: '2025-01-01T00:00:00.000Z',
      capabilities: ['chat', 'claude_pro'],
      billing_type: 'stripe_subscription',
      rate_limit_tier: 'pro',
      active_flags: [],
    },
    organizationCount: 1,
    accountEmail: 'auto@example.com',
    appStart: { ok: true, status: 200, hold_notice: null, access_block: null },
    kyc: { ok: true, status: 200, kyc_status: 'verified', created_at: null, vendor_inquiry_url: null },
    subscription: { ok: true, status: 200, sub_status: 'active', billing_interval: 'monthly', subscription_details_url: null },
  };

  // 1. Already-running browser without claude.ai tab -> autoOpenTab creates temp tab and closes it on success
  const closedTargets = [];
  const runtime = new EnvironmentRuntime({ stateDir: process.cwd(), networkProxy: activeProxy });
  const sessions = new Map([['s-google', { targetId: 't-google', type: 'page' }]]);
  runtime.clients.set('web', {
    kind: 'web',
    child: { exitCode: null },
    networkKey: activeProxy.url.href,
    sessions,
    tasks: new Set(),
    client: {
      closed: false,
      send: async (method, params, sessionId) => {
        if (method === 'Target.createTarget') {
          assert.equal(params.url, 'https://claude.ai/');
          sessions.set('s-temp', { targetId: 't-temp', type: 'page' });
          return { targetId: 't-temp' };
        }
        if (method === 'Target.closeTarget') {
          closedTargets.push(params.targetId);
          return { success: true };
        }
        if (method === 'Runtime.evaluate' && params.expression === "location.origin === 'https://claude.ai'") {
          return { result: { value: sessionId === 's-temp' } };
        }
        return { result: { value: okPayload } };
      },
    },
  });

  const autoTabRes = await runtime.inspectClaudeAccount({ autoOpenTab: true, navigationTimeoutMs: 500, pollIntervalMs: 10 });
  assert.equal(autoTabRes.alive, true);
  assert.equal(autoTabRes.email, 'auto@example.com');
  assert.deepEqual(closedTargets, ['t-temp']);

  // 2. Unauthenticated -> keeps temp tab open for user login instead of closing it
  sessions.delete('s-temp');
  closedTargets.length = 0;
  runtime.clients.get('web').client.send = async (method, params, sessionId) => {
    if (method === 'Target.createTarget') {
      sessions.set('s-temp-login', { targetId: 't-temp-login', type: 'page' });
      return { targetId: 't-temp-login' };
    }
    if (method === 'Target.closeTarget') {
      closedTargets.push(params.targetId);
      return { success: true };
    }
    if (method === 'Runtime.evaluate' && params.expression === "location.origin === 'https://claude.ai'") {
      return { result: { value: sessionId === 's-temp-login' } };
    }
    return { result: { value: { ok: false, reason: 'unauthenticated', status: 401 } } };
  };
  await assert.rejects(
    () => runtime.inspectClaudeAccount({ autoOpenTab: true, navigationTimeoutMs: 500, pollIntervalMs: 10 }),
    /尚未登录/,
  );
  assert.deepEqual(closedTargets, []);

  // 3. Cloudflare challenge -> keeps temp tab open and does NOT misreport as 403 banned
  sessions.delete('s-temp-login');
  runtime.clients.get('web').client.send = async (method, params, sessionId) => {
    if (method === 'Target.createTarget') {
      sessions.set('s-temp-cf', { targetId: 't-temp-cf', type: 'page' });
      return { targetId: 't-temp-cf' };
    }
    if (method === 'Target.closeTarget') {
      closedTargets.push(params.targetId);
      return { success: true };
    }
    if (method === 'Runtime.evaluate' && params.expression === "location.origin === 'https://claude.ai'") {
      return { result: { value: sessionId === 's-temp-cf' } };
    }
    return { result: { value: { ok: false, reason: 'cloudflare_challenge', status: 403 } } };
  };
  await assert.rejects(
    () => runtime.inspectClaudeAccount({ autoOpenTab: true, navigationTimeoutMs: 500, pollIntervalMs: 10 }),
    /Cloudflare 人机验证/,
  );
  assert.deepEqual(closedTargets, []);

  // 4. No running browser + autoLaunch: true -> launches normal browser, succeeds, and closes temp browser
  const launchRuntime = new EnvironmentRuntime({ stateDir: process.cwd(), networkProxy: activeProxy });
  let launchArgs = null;
  let browserClosed = false;
  let disconnected = false;
  launchRuntime.load = async () => {};
  launchRuntime.launch = async (kind, origin, opts) => {
    launchArgs = { kind, origin, opts };
    const inst = {
      kind: 'web',
      child: { exitCode: null, kill: () => {}, once: () => {} },
      networkKey: activeProxy.url.href,
      sessions: new Map([['s-auto', { targetId: 't-auto', type: 'page' }]]),
      tasks: new Set(),
      client: {
        closed: false,
        disconnect: () => { disconnected = true; },
        send: async (method, params) => {
          if (method === 'Browser.close') {
            browserClosed = true;
            inst.child.exitCode = 0;
            return {};
          }
          if (method === 'Runtime.evaluate' && params.expression === "location.origin === 'https://claude.ai'") {
            return { result: { value: true } };
          }
          return { result: { value: okPayload } };
        },
      },
    };
    launchRuntime.clients.set('web', inst);
    return inst;
  };
  const autoLaunchRes = await launchRuntime.inspectClaudeAccount({
    autoLaunch: true,
    autoOpenTab: true,
    origin: 'http://127.0.0.1:3000',
    navigationTimeoutMs: 500,
    pollIntervalMs: 10,
  });
  assert.equal(autoLaunchRes.alive, true);
  assert.equal(launchArgs.kind, 'web');
  assert.equal(launchArgs.opts.startPage, 'https://claude.ai/');
  assert.equal(browserClosed, true);
  assert.equal(disconnected, true);
  assert.equal(launchRuntime.clients.has('web'), false);
});

test('UTF-8 PowerShell encoding, split-tunnel corporate VPN info level, Electron --type filtering, and peak breakdown', async () => {
  await withTempDir(async (stateDir) => {
    // 1. PowerShell UTF-8 encoding + Electron arbitrary --type / --squirrel filtering
    let capturedInstanceCmd = '';
    const instances = await countClaudeInstances({
      platform: 'win32',
      webPages: 0,
      run: async (_cmd, args) => {
        capturedInstanceCmd = String(args?.[args.length - 1] || '');
        return {
          stdout: JSON.stringify([
            { name: 'claude.exe', exe: 'C:\\WindowsApps\\Claude\\claude.exe', cmd: '"claude.exe"' },
            { name: 'claude.exe', exe: 'C:\\WindowsApps\\Claude\\claude.exe', cmd: '"claude.exe" --type=broker' },
            { name: 'claude.exe', exe: 'C:\\WindowsApps\\Claude\\claude.exe', cmd: '"claude.exe" --type=network' },
            { name: 'claude.exe', exe: 'C:\\WindowsApps\\Claude\\claude.exe', cmd: '"claude.exe" --squirrel-updated 1.0.0' },
            { name: 'claude.exe', exe: 'C:\\Claude-Data\\claude-code\\2.1\\claude.exe', cmd: '"claude.exe"' },
          ]),
        };
      },
    });
    assert.match(capturedInstanceCmd, /OutputEncoding = \[System\.Text\.Encoding\]::UTF8/);
    assert.deepEqual(instances, { total: 2, desktop: 1, claudeCode: 1, web: 0 });

    // 2. Split-tunnel corporate VPN (not in defaultRouteIfIndexes) -> info level + UTF-8 Chinese name + description
    let capturedConflictCmd = '';
    const splitConflicts = await detectEnvironmentConflicts({
      platform: 'win32',
      tunState: 'ready',
      run: async (_cmd, args) => {
        capturedConflictCmd = String(args?.[args.length - 1] || '');
        return {
          stdout: JSON.stringify({
            adapters: [
              { Name: 'FlClash', InterfaceDescription: 'Wintun Userspace Tunnel', InterfaceIndex: 12 },
              { Name: '本地连接 2', InterfaceDescription: 'Huawei SVN Virtual Adapter', InterfaceIndex: 25 },
            ],
            defaultRouteIfIndexes: [12],
            procs: ['FlClashCore'],
            proxyOn: false,
            proxyServer: '',
          }),
        };
      },
    });
    assert.match(capturedConflictCmd, /OutputEncoding = \[System\.Text\.Encoding\]::UTF8/);
    assert.equal(splitConflicts.length, 1);
    assert.equal(splitConflicts[0].id, 'corp_vpn_adapter');
    assert.equal(splitConflicts[0].level, 'info');
    assert.match(splitConflicts[0].detail, /本地连接 2 \(Huawei SVN Virtual Adapter\)/);
    assert.match(splitConflicts[0].detail, /未接管系统默认路由/);

    // 3. Default-route corporate VPN (in defaultRouteIfIndexes) -> warning level
    const competingConflicts = await detectEnvironmentConflicts({
      platform: 'win32',
      tunState: 'ready',
      run: async () => ({
        stdout: JSON.stringify({
          adapters: [
            { Name: '本地连接 2', InterfaceDescription: 'SecoClient Virtual Adapter', InterfaceIndex: 25 },
          ],
          defaultRouteIfIndexes: [25],
          procs: ['FlClashCore'],
          proxyOn: false,
          proxyServer: '',
        }),
      }),
    });
    assert.equal(competingConflicts.length, 1);
    assert.equal(competingConflicts[0].level, 'warning');
    assert.match(competingConflicts[0].detail, /本地连接 2 \(SecoClient Virtual Adapter\)/);

    // 4. Peak breakdown preserved when current count drops and included in report evidence
    let clock = Date.parse('2026-12-07T08:00:00.000Z');
    let curCount = 5;
    let curInst = { desktop: 1, claudeCode: 4, web: 0 };
    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        currentExit: { ip: '198.51.100.1', countryCode: 'US', city: 'Los Angeles', org: 'Test ISP', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 3,
        timezoneSynced: true,
        claudeProcessCount: curCount,
        claudeInstances: curInst,
      }),
    });
    await monitor.startSession();
    clock += 15_000;
    curCount = 1;
    curInst = { desktop: 1, claudeCode: 0, web: 0 };
    const snap = await monitor.sampleNow();
    assert.equal(snap.claudeProcessCount, 1);
    assert.equal(snap.claudeProcessPeak, 5);
    assert.deepEqual(snap.claudeInstances, { desktop: 1, claudeCode: 0, web: 0 });
    assert.deepEqual(snap.claudePeakInstances, { desktop: 1, claudeCode: 4, web: 0 });
    assert.equal(snap.claudePeakAt, '2026-12-07T08:00:00.000Z');

    const { report } = await monitor.generateReport();
    const finding = report.localFindings.find((f) => f.id === 'high_concurrency');
    assert.ok(finding, 'expected high_concurrency finding');
    assert.match(finding.evidence, /峰值构成：桌面 1 \/ Code 4 \/ 网页 0/);
  });
});

test('formatLocalTimestamp and buildHealthReport render evidence timestamps in local time', () => {
  const claudeIso = '2026-12-07T14:38:03.000Z';
  const protIso = '2026-12-08T01:48:14.000Z';
  const expectedClaude = formatLocalTimestamp(claudeIso);
  const expectedProt = formatLocalTimestamp(protIso);
  assert.match(expectedClaude, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.match(expectedProt, /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/);
  assert.equal(formatLocalTimestamp(null, '—'), '—');

  const report = buildHealthReport({
    active: true,
    durationMs: 19_000,
    tunState: 'ready',
    guardActive: true,
    quicBlockedPrograms: 3,
    timezoneSynced: true,
    bootWake: {
      scannedAt: '2026-12-08T01:48:33.000Z',
      lastBootAt: '2026-12-07T10:00:00.000Z',
      claudeAutostartEnabled: false,
      autostartEntries: [],
      claudeStartedBeforeGuard: true,
      earliestClaudeStartedAt: claudeIso,
      protectionStartedAt: protIso,
      leadSeconds: 40211,
      wakeEvents: [],
    },
  });

  const finding = report.localFindings.find((f) => f.id === 'claude_started_before_guard');
  assert.ok(finding, 'expected claude_started_before_guard finding');
  assert.ok(finding.evidence.includes(expectedClaude), `expected local time ${expectedClaude} in ${finding.evidence}`);
  assert.ok(finding.evidence.includes(expectedProt), `expected local time ${expectedProt} in ${finding.evidence}`);
});

test('detectBypassSockets exempts 198.18.0.0/15 UDP and IPv6 TUN IPs, and createSessionMonitor serializes concurrent load/persist', async () => {
  const rows = [
    { proto: 'TCP', local: '[fd00:1::2]:51000', localIp: 'fd00:1::2%12', remote: '160.79.104.10', port: 443, pid: 10 },
    { proto: 'UDP', local: '198.18.0.2:5353', localIp: '198.18.0.2', port: 5353, pid: 10 },
    { proto: 'UDP', local: '192.168.1.25:3478', localIp: '192.168.1.25', port: 3478, pid: 10 },
  ];
  const findings = await detectBypassSockets({
    platform: 'win32',
    run: async () => ({ stdout: JSON.stringify(rows) }),
    listInterfaces: () => ({ Mihomo: [{ address: 'fd00:1::2%12', family: 'IPv6', internal: false }] }),
  });
  assert.equal(findings.length, 1);
  assert.equal(findings[0].proto, 'UDP');
  assert.equal(findings[0].local, '192.168.1.25:3478');

  await withTempDir(async (stateDir) => {
    const pre = createSessionMonitor({ stateDir, intervalMs: 0 });
    await pre.recordEvent({ level: 'warning', kind: 'pre_event', title: 'Pre-existing' });
    const monitor = createSessionMonitor({ stateDir, intervalMs: 0 });
    await Promise.all([
      monitor.load(),
      monitor.recordEvent({ level: 'info', kind: 'concurrent_event', title: 'Concurrent' }),
    ]);
    const loadedEvents = monitor.getEvents();
    assert.ok(loadedEvents.some((e) => e.kind === 'pre_event'));
    assert.ok(loadedEvents.some((e) => e.kind === 'concurrent_event'));
  });
});

test('screen-off and sleep-wake TUN transitions engage guard without false tunDropCount or risk alarms, and real drops deduplicate', async () => {
  await withTempDir(async (stateDir) => {
    let clock = Date.parse('2026-12-16T08:00:00.000Z');
    let tunState = 'ready';
    let blocked = false;

    const tun = {
      status: () => ({ state: tunState }),
      refresh: async () => ({ state: tunState }),
      subscribe: () => () => {},
      stopWatch: () => {},
    };

    const monitor = createSessionMonitor({
      stateDir,
      now: () => clock,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        platform: 'win32',
        currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'Los Angeles', org: 'Clean ISP', networkType: 'residential' },
        tunState,
        tunPowerTransition: Boolean(service.report().tun?.powerTransition),
        quicBlockedPrograms: 3,
        timezoneSynced: true,
        claudeProcessCount: 0,
      }),
    });

    const service = createProtectionService({
      stateDir,
      now: () => clock,
      wakeGraceMs: 15_000,
      runtime: { policy: {}, enabled: false, clients: new Map(), load: async () => {}, restore: async () => ({ results: [] }), close: async () => ({ results: [] }) },
      browserCloak: { sync: async () => ({ results: [], requestProbe: { state: 'verified' } }), close: async () => {} },
      localGuard: {
        isEnabled: () => true,
        engage: async () => { blocked = true; },
        release: async () => { blocked = false; },
        blockProxy: async () => { blocked = true; },
      },
      tun,
      sessionMonitor: monitor,
      platform: 'win32',
      currentZone: async () => 'Pacific Standard Time',
      setZone: async () => {},
      canTest: () => true,
      detectExit: async () => ({ primary: { ip: '203.0.113.10', countryCode: 'US', timezone: 'America/Los_Angeles', hosting: false }, consistentCountry: true }),
      gatewayRequest: async (endpoint) => (endpoint === '/__checkcc/simulation' ? { state: 'passed' } : { cloak: { enabled: false } }),
    });
    service.test = async () => ({ state: 'passed' });

    await service.start('http://localhost:3000');
    assert.equal(blocked, false);
    assert.equal(monitor.snapshot().tunDropCount, 0);

    // 1. 屏幕息屏期间 TUN 暂停 -> 立刻合闸保护，但不增加 tunDropCount / riskCount
    service.setDisplayPower(false);
    assert.equal(service.report().enabled, true, '仅息屏且 TUN 正常时不得中断运行中的保护');
    assert.equal(blocked, false);

    clock += 5_000;
    tunState = 'missing';
    await service.checkTun();
    await monitor.sampleNow();
    assert.equal(blocked, true, '息屏期间 TUN 消失仍必须立即合闸');
    assert.equal(monitor.snapshot().tunDropCount, 0, '息屏期间 TUN 暂停不得计入掉线次数');
    assert.equal(monitor.snapshot().riskCount, 0, '息屏期间 TUN 暂停不得计入风险事件');
    assert.ok(monitor.snapshot().recentEvents.some((e) => e.kind === 'tun_power_paused'));

    // 2. 亮屏且 TUN 恢复 -> 自动恢复放行，仍保持 0 掉线
    clock += 5_000;
    tunState = 'ready';
    service.setDisplayPower(true);
    await service.checkTun();
    assert.equal(blocked, false);
    assert.equal(service.report().enabled, true);
    assert.equal(monitor.snapshot().tunDropCount, 0);
    assert.equal(monitor.snapshot().riskCount, 0);

    // 3. 系统休眠 -> 唤醒瞬间 TUN 尚未就绪 -> 保持锁闸、不计入掉线、恢复后自动放行
    clock += 30_000;
    await service.suspendForSleep();
    assert.equal(blocked, true);
    tunState = 'missing';
    await service.resumeFromWake('http://localhost:3000');
    await monitor.sampleNow();
    assert.equal(blocked, true, '唤醒瞬间 TUN 未就绪必须保持锁闸');
    assert.equal(monitor.snapshot().tunDropCount, 0);
    assert.equal(monitor.snapshot().riskCount, 0);

    clock += 2_000;
    tunState = 'ready';
    await service.checkTun();
    assert.equal(blocked, false);
    assert.equal(service.report().enabled, true);
    assert.equal(monitor.snapshot().tunDropCount, 0);

    // 4. 离开唤醒宽限期后，正常亮屏使用中 TUN 真实掉线 -> 精确计为 1 次（sampleNow + notifyTunDropped 不重复计数）
    clock += 30_000;
    tunState = 'missing';
    await monitor.sampleNow();
    await service.checkTun();
    assert.equal(blocked, true);
    assert.equal(monitor.snapshot().tunDropCount, 1, '同一次真实掉线不得被 sampleNow 与 notifyTunDropped 重复计数');
    assert.equal(monitor.snapshot().riskCount, 1);

    service.stopTunWatch();
    await monitor.stopSession();
  });
});
