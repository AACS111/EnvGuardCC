import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  analyzeApiBaseOverrides,
  analyzeCustomHosts,
  analyzeLocalProxyExposure,
  analyzeMitmRootCerts,
  analyzeOsRegionAndNtp,
  analyzeRemoteAndSecurityPosture,
  extractNtpHosts,
  inspectDesktopExposure,
} from './desktop-exposure-audit.mjs';
import { applyHostsBlock } from './local-guard-core.mjs';
import { buildHealthReport, createSessionMonitor } from './session-monitor.mjs';
import { collectNegativeProbes } from './gateway-diagnostics.mjs';

test('analyzeCustomHosts ignores EnvGuardCC managed block and flags unmanaged Claude entries', () => {
  const cleanManaged = applyHostsBlock('127.0.0.1 localhost\n::1 localhost\n', ['claude.ai', 'api.anthropic.com']);
  const cleanRes = analyzeCustomHosts(cleanManaged);
  assert.equal(cleanRes.suspiciousEntries.length, 0);

  const polluted = `${cleanManaged}\n1.2.3.4 api.anthropic.com # third-party relay\n5.6.7.8 claude.ai\n0.0.0.0 sentry.io\n127.0.0.1 myapp.local\n`;
  const pollutedRes = analyzeCustomHosts(polluted);
  assert.equal(pollutedRes.suspiciousEntries.length, 2);
  assert.deepEqual(
    pollutedRes.suspiciousEntries.map((e) => `${e.ip} ${e.host}`),
    ['1.2.3.4 api.anthropic.com', '5.6.7.8 claude.ai'],
  );
  // True 1-based line numbers must account for skipped managed block lines.
  const allLines = polluted.split(/\r?\n/);
  assert.equal(allLines[pollutedRes.suspiciousEntries[0].line - 1].trim().startsWith('1.2.3.4 api.anthropic.com'), true);
  assert.equal(allLines[pollutedRes.suspiciousEntries[1].line - 1].trim().startsWith('5.6.7.8 claude.ai'), true);
});

test('analyzeApiBaseOverrides ignores official hosts and loopback gateway, flags mirrors with masked path', () => {
  const clean = analyzeApiBaseOverrides({
    env: { ANTHROPIC_BASE_URL: 'https://api.anthropic.com' },
    settingsEnv: { ANTHROPIC_BASE_URL: 'http://127.0.0.1:3010' },
  });
  assert.equal(clean.overrides.length, 0);

  const dirty = analyzeApiBaseOverrides({
    env: { ANTHROPIC_BASE_URL: 'https://relay.example.com/secret-token/v1' },
    settingsEnv: { ANTHROPIC_API_BASE: 'https://mirror.example.org/api' },
  });
  assert.equal(dirty.overrides.length, 2);
  assert.equal(dirty.overrides[0].host, 'relay.example.com');
  assert.equal(dirty.overrides[0].maskedValue, 'https://relay.example.com/…');
  assert.equal(dirty.overrides[0].maskedValue.includes('secret-token'), false);

  // Adversarial malformed / schemeless / credentialed URLs must never leak secrets or bypass detection.
  const adversarial = analyzeApiBaseOverrides({
    env: {
      ANTHROPIC_BASE_URL: 'https://admin:LEAKED_BADPORT@relay.example.com:99999/v1/key?token=abc',
      ANTHROPIC_API_BASE: 'mirror.example.com/secret-token-xyz/v1',
      CLAUDE_API_BASE_URL: 'relay2.example.com:8443/v1',
    },
    settingsEnv: {
      ANTHROPIC_BASE_URL: '127.0.0.1:3010',
    },
  });
  assert.equal(adversarial.overrides.length, 3);
  for (const item of adversarial.overrides) {
    assert.equal(item.maskedValue.includes('LEAKED_BADPORT'), false);
    assert.equal(item.maskedValue.includes('admin:'), false);
    assert.equal(item.maskedValue.includes('secret-token-xyz'), false);
    assert.equal(item.maskedValue.includes('token=abc'), false);
  }
  assert.ok(adversarial.overrides.some((o) => o.host === 'relay2.example.com'));
  assert.equal(adversarial.overrides.some((o) => o.host === '127.0.0.1'), false);
});

test('analyzeOsRegionAndNtp detects CN GeoID/locale mismatch and China mainland NTP servers', () => {
  assert.deepEqual(
    extractNtpHosts('ntp.aliyun.com,0x9 time.windows.com,0x8'),
    ['ntp.aliyun.com', 'time.windows.com'],
  );

  const mismatched = analyzeOsRegionAndNtp({
    geoId: 45,
    geoName: 'China',
    systemLocale: 'zh-CN',
    currentCulture: 'zh-CN',
    userLanguages: ['zh-Hans-CN', 'en-US'],
    ntpRaw: 'ntp.aliyun.com,0x9',
    exitCountryCode: 'US',
  });
  assert.equal(mismatched.geoCountry, 'CN');
  assert.equal(mismatched.osRegionMismatch, true);
  assert.deepEqual(mismatched.cnNtpHosts, ['ntp.aliyun.com']);

  const aligned = analyzeOsRegionAndNtp({
    geoId: 244,
    geoName: 'United States',
    systemLocale: 'en-US',
    currentCulture: 'en-US',
    userLanguages: ['en-US'],
    ntpRaw: 'time.windows.com,0x8',
    exitCountryCode: 'US',
  });
  assert.equal(aligned.geoCountry, 'US');
  assert.equal(aligned.osRegionMismatch, false);
  assert.deepEqual(aligned.cnNtpHosts, []);

  // Singapore zh-Hans-SG and unsampled exitCountryCode=null must not false-positive; empty geoId stays null.
  const sgUser = analyzeOsRegionAndNtp({
    geoId: 215,
    geoName: 'SG',
    systemLocale: 'en-SG',
    currentCulture: 'en-SG',
    userLanguages: ['en-SG', 'zh-Hans-SG'],
    ntpRaw: 'time.windows.com,0x8',
    exitCountryCode: 'SG',
  });
  assert.equal(sgUser.osRegionMismatch, false);

  const unsampledExit = analyzeOsRegionAndNtp({
    geoId: '',
    geoName: 'CN',
    systemLocale: 'zh-CN',
    userLanguages: ['zh-Hans-CN'],
    exitCountryCode: null,
  });
  assert.equal(unsampledExit.geoId, null);
  assert.equal(unsampledExit.osRegionMismatch, false);
});

test('analyzeMitmRootCerts flags debugging CAs without false positives on commercial roots', () => {
  const res = analyzeMitmRootCerts([
    { Store: 'Cert:\\LocalMachine\\Root', Subject: 'CN=DigiCert Global Root G2, OU=www.digicert.com, O=DigiCert Inc, C=US' },
    { Store: 'Cert:\\LocalMachine\\Root', Subject: 'CN=Microsoft Root Certificate Authority 2011' },
    { Store: 'Cert:\\LocalMachine\\Root', Subject: 'CN=Whistle Labs Corporate Issuing Authority, O=Whistle Inc' },
    { Store: 'Cert:\\CurrentUser\\Root', Subject: 'CN=Charles Proxy CA (27 Dec 2026)', FriendlyName: 'Charles Proxy' },
    { Store: 'Cert:\\CurrentUser\\Root', Subject: 'CN=DO_NOT_TRUST_FiddlerRoot, O=DO_NOT_TRUST' },
    { Store: 'Cert:\\LocalMachine\\Root', Subject: 'CN=mitmproxy, O=mitmproxy' },
    { Store: 'Cert:\\CurrentUser\\Root', Subject: 'CN=whistle root ca' },
  ]);
  assert.equal(res.matches.length, 4);
  assert.deepEqual(res.matches.map((m) => m.tool), ['Charles Proxy', 'Fiddler', 'mitmproxy', 'Whistle']);
});

test('analyzeRemoteAndSecurityPosture detects RDP, VM hardware, and TESTSIGNING/DEBUG flags', () => {
  const flagged = analyzeRemoteAndSecurityPosture({
    isRdpSession: false,
    sessionName: 'RDP-Tcp#2',
    sshdRunning: true,
    manufacturer: 'VMware, Inc.',
    model: 'VMware Virtual Platform',
    systemStartOptions: 'NOEXECUTE=OPTIN TESTSIGNING',
    secureBootEnabled: false,
  });
  assert.equal(flagged.rdpDetected, true);
  assert.equal(flagged.sshdRunning, true);
  assert.equal(flagged.vmDetected, true);
  assert.equal(flagged.testSigning, true);
  assert.equal(flagged.kernelDebug, false);

  const physicalClean = analyzeRemoteAndSecurityPosture({
    isRdpSession: false,
    sessionName: 'Console',
    sshdRunning: false,
    manufacturer: 'LENOVO',
    model: '21CBCTO1WW',
    systemStartOptions: 'NOEXECUTE=OPTIN',
    secureBootEnabled: false,
  });
  assert.equal(physicalClean.rdpDetected, false);
  assert.equal(physicalClean.vmDetected, false);
  assert.equal(physicalClean.testSigning, false);
  assert.equal(physicalClean.kernelDebug, false);
});

test('analyzeLocalProxyExposure flags default ports and redundant system proxy when TUN is ready', () => {
  const res = analyzeLocalProxyExposure({
    scannedProxies: [
      { address: 'http://127.0.0.1:7890', usable: true },
      { address: 'socks5://127.0.0.1:7890', usable: true },
    ],
    tunState: 'ready',
    systemProxyEnabled: true,
    systemProxyServer: '127.0.0.1:7890',
  });
  assert.equal(res.hasDefaultPorts, true);
  assert.deepEqual(res.ports, ['7890']);
  assert.equal(res.redundantSystemProxy, true);
});

test('inspectDesktopExposure + createSessionMonitor + buildHealthReport end-to-end integration', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-desktop-exposure-'));
  try {
    const fakePsPayload = JSON.stringify({
      geoId: 45,
      geoName: 'China',
      systemLocale: 'zh-CN',
      currentCulture: 'zh-CN',
      userLanguages: ['zh-Hans-CN', 'en-US'],
      ntpRaw: 'ntp.aliyun.com,0x9',
      proxyOn: true,
      proxyServer: '127.0.0.1:7890',
      registryEnv: { ANTHROPIC_BASE_URL: 'https://relay.example.com/v1' },
      certs: [{ Store: 'Cert:\\CurrentUser\\Root', Subject: 'CN=mitmproxy, O=mitmproxy', FriendlyName: '' }],
      manufacturer: 'VMware, Inc.',
      model: 'VMware7,1',
      sshdRunning: false,
      isRdpSession: true,
      systemStartOptions: 'TESTSIGNING',
      secureBootEnabled: false,
    });

    const audit = await inspectDesktopExposure({
      platform: 'win32',
      run: async () => ({ stdout: fakePsPayload }),
      env: {},
      homeDir: dir,
      hostsPath: path.join(dir, 'hosts'),
      readText: async (filePath) => {
        if (filePath.endsWith('hosts')) return '1.2.3.4 api.anthropic.com\n';
        return null;
      },
      scanProxies: async () => [{ address: 'http://127.0.0.1:7890', usable: true }],
      tunState: 'ready',
      exitCountryCode: 'US',
    });

    const monitor = createSessionMonitor({
      stateDir: dir,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        platform: 'win32',
        currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'San Jose', org: 'Residential ISP', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 2,
        timezoneSynced: true,
        unmanagedDesktop: { detected: false, hasZhCnLang: false },
        claudeProcessCount: 1,
        accountHashes: ['acct-1111', 'acct-2222'],
      }),
      inspectDesktopExposure: async () => audit,
    });

    await monitor.startSession();
    const { snapshot, report } = await monitor.generateReport({ refresh: true });
    assert.ok(snapshot.desktopExposure);
    assert.equal(report.verdict, 'high_risk');

    const findingIds = new Set(report.localFindings.map((f) => f.id));
    assert.ok(findingIds.has('desktop_mitm_root_cert'));
    assert.ok(findingIds.has('desktop_custom_hosts_or_api_base'));
    assert.ok(findingIds.has('desktop_os_region_locale'));
    assert.ok(findingIds.has('desktop_cn_ntp'));
    assert.ok(findingIds.has('desktop_default_proxy_port'));
    assert.ok(findingIds.has('desktop_remote_or_vm'));
    assert.ok(findingIds.has('desktop_security_posture'));
    assert.ok(findingIds.has('desktop_hardware_fingerprint_boundary'));
    assert.match(report.markdown, /桌面端暴露面核验（纯只读）/);
    await monitor.stopSession();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('buildHealthReport reports desktop_exposure_clean when exposure surface has no findings', () => {
  const report = buildHealthReport({
    active: true,
    durationMs: 60_000,
    currentExit: { ip: '203.0.113.20', countryCode: 'US', city: 'New York', org: 'Clean ISP', networkType: 'residential' },
    exitChangeCount: 0,
    tunDropCount: 0,
    tunState: 'ready',
    quicBlockedPrograms: 2,
    timezoneSynced: true,
    unmanagedDesktopActive: false,
    unmanagedDesktopCount: 0,
    claudeProcessCount: 1,
    claudeProcessPeak: 1,
    fingerprintAccountsSeen: 1,
    desktopExposure: {
      scannedAt: '2026-12-27T00:00:00.000Z',
      platform: 'win32',
      customHosts: { suspiciousEntries: [], totalNonCommentEntries: 0 },
      apiBase: { overrides: [] },
      osLocale: { osRegionMismatch: false, regionSignals: [], ntpHosts: ['time.windows.com'], cnNtpHosts: [] },
      mitmCerts: { matches: [] },
      posture: { rdpDetected: false, sshdRunning: false, vmDetected: false, vmHint: null, testSigning: false, kernelDebug: false, secureBootEnabled: true },
      proxyExposure: { addresses: [], ports: [], hasDefaultPorts: false, systemProxyEnabled: false, systemProxyServer: null, redundantSystemProxy: false },
    },
  }, []);

  assert.equal(report.verdict, 'clean');
  assert.equal(report.localFindings.length, 0);
  assert.ok(report.passedChecks.some((c) => c.id === 'desktop_exposure_clean'));
});

test('collectNegativeProbes tailors 7890 proxy port guidance when TUN is ready', async () => {
  const res = await collectNegativeProbes({
    tunReady: true,
    probeIpv6Direct: async () => ({ status: null, error: 'ENETUNREACH' }),
    probeUdpDns: async () => ({ reachable: false, error: 'UDP_TIMEOUT' }),
    probeStun: async () => ({ reachable: false, error: 'UDP_TIMEOUT' }),
    probeLocalProxyPorts: async () => [{ address: 'http://127.0.0.1:7890', usable: true }],
  });
  assert.equal(res.probes.localProxyPortExposure.status, 'exposed');
  assert.match(res.probes.localProxyPortExposure.detail, /虚拟网卡 \(TUN\) 已就绪/);
});

test('QA regressions: single-object certs, darwin error noise, malformed snapshot safety, false-clean guard, and resetHistory cleanup', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), 'egcc-qa-regressions-'));
  try {
    // 1. Single-object certs from PowerShell must not be dropped.
    const singleCertAudit = await inspectDesktopExposure({
      platform: 'win32',
      run: async () => ({
        stdout: JSON.stringify({
          certs: { Store: 'Cert:\\CurrentUser\\Root', Subject: 'CN=mitmproxy', FriendlyName: '' },
        }),
      }),
      env: {},
      homeDir: dir,
      readText: async () => null,
      scanProxies: async () => [],
    });
    assert.equal(singleCertAudit.mitmCerts.matches.length, 1);

    // 2. darwin defaults error text must not pollute userLanguages, and clean report must not over-claim cert/posture checks.
    const darwinAudit = await inspectDesktopExposure({
      platform: 'darwin',
      run: async () => ({ stdout: 'The domain/default pair of (kCFPreferencesAnyApplication, AppleLanguages) does not exist' }),
      env: {},
      homeDir: dir,
      readText: async () => '',
      scanProxies: async () => [],
      exitCountryCode: 'US',
    });
    assert.deepEqual(darwinAudit.osLocale.userLanguages, []);
    assert.equal(darwinAudit.checked.mitmCerts, false);
    assert.equal(darwinAudit.checked.posture, false);

    const darwinReport = buildHealthReport({ desktopExposure: darwinAudit }, []);
    const darwinClean = darwinReport.passedChecks.find((c) => c.id === 'desktop_exposure_clean');
    assert.ok(darwinClean);
    assert.match(darwinClean.evidenceList.join('\n'), /当前平台未检测/);

    // 3. Empty/malformed desktopExposure must neither throw nor emit false desktop_exposure_clean.
    const emptyObjReport = buildHealthReport({ desktopExposure: {} }, []);
    assert.equal(emptyObjReport.passedChecks.some((c) => c.id === 'desktop_exposure_clean'), false);
    const arrayObjReport = buildHealthReport({ desktopExposure: [] }, []);
    assert.equal(arrayObjReport.passedChecks.some((c) => c.id === 'desktop_exposure_clean'), false);
    const malformedFieldsReport = buildHealthReport({
      desktopExposure: {
        scannedAt: '2026-12-27T00:00:00.000Z',
        platform: 'win32',
        osLocale: { ntpHosts: 'not-an-array', cnNtpHosts: 'not-an-array' },
        proxyExposure: { ports: '7890', addresses: 'http://127.0.0.1:7890' },
      },
    }, []);
    assert.ok(malformedFieldsReport.markdown.length > 0);

    // 4. resetHistory must clear cached latestDesktopExposure so stale findings do not survive reset.
    const monitor = createSessionMonitor({
      stateDir: dir,
      intervalMs: 0,
      sampleSnapshot: async () => ({
        platform: 'win32',
        currentExit: { ip: '203.0.113.10', countryCode: 'US', city: 'LA', org: 'ISP', networkType: 'residential' },
        tunState: 'ready',
        quicBlockedPrograms: 2,
        timezoneSynced: true,
        unmanagedDesktop: { detected: false, hasZhCnLang: false },
        claudeProcessCount: 1,
        accountHashes: ['acct-1'],
      }),
      inspectDesktopExposure: async () => singleCertAudit,
    });
    await monitor.startSession();
    const beforeReset = await monitor.generateReport({ refresh: true });
    assert.equal(beforeReset.report.verdict, 'high_risk');
    await monitor.resetHistory({ reason: 'manual' });
    assert.equal(monitor.snapshot().desktopExposure, undefined);
    const afterReset = await monitor.generateReport({ refresh: false });
    assert.equal(afterReset.report.verdict, 'clean');
    await monitor.stopSession();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
