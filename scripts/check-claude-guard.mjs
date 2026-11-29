// fail-closed 守卫的纯函数与生命周期测试。
// 重点不是「命令能跑」，而是：规则可预期、幂等、回读为准、失败必须暴露。
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  CLAUDE_GUARD_GROUP_PREFIX, claudeGuardSpecs, claudeGuardArmScript, claudeGuardReleaseScript, claudeGuardCountsScript,
  createClaudeGuard, discoverClaudeTargets, guardGroupName, hostsBlockText, hostsBlocked, mergeClaudeGuardTargets, stripHostsBlock,
  CLAUDE_GUARD_DOMAINS, CLAUDE_DIRECT_BLOCK_ADDRESSES, claudeDirectSpecs, PACKAGE_SID_SCRIPT, enableFirewallScript,
  describeGuardFailure,
} from "../scripts/net-core/claude-guard.mjs";

const token = "testtoken01";
const ruleCount = script => (script.match(/New-NetFirewallRule -PolicyStore/g) ?? []).length;

test('守卫命令失败必须给可读原因，不能回退成整条 PowerShell 命令', () => {
  const scriptText = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ProgressPreference = 'SilentlyContinue'; try { Get-NetFirewallRule -Group 'EnvGuardCC-Claude-Guard-x' }";
  // 超时被 kill：stderr 为空，message 是整条命令行。
  const killed = Object.assign(new Error(`Command failed: C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -NoProfile -NonInteractive -Command ${scriptText}`), { killed: true, signal: 'SIGTERM' });
  const timeout = describeGuardFailure(killed, { timeoutMs: 45000 });
  assert.match(timeout, /超时/);
  assert.match(timeout, /45/);
  assert.doesNotMatch(timeout, /Command failed|OutputEncoding|Get-NetFirewallRule/);

  // PowerShell 真实报错：只保留末尾关键行。
  const thrown = Object.assign(new Error(`Command failed: powershell.exe -Command ${scriptText}`), {
    stderr: "\r\nAt line:1 char:1\r\n+ if ($directCount -lt 6) { throw '常驻桌面阻断未确认，拒绝撤防。' }\r\n+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n常驻桌面阻断未确认，拒绝撤防。\r\n",
  });
  const detail = describeGuardFailure(thrown);
  assert.match(detail, /常驻桌面阻断未确认/);
  assert.doesNotMatch(detail, /Command failed|OutputEncoding/);

  // 防火墙关闭走专门的提示，不显示异常原文。
  assert.match(describeGuardFailure({ stderr: "throw '[FIREWALL_DISABLED] ...'" }), /Windows 防火墙未开启/);

  // 连 stderr 都没有：说明是签名异常/ENOENT，也不能泄露命令文本。
  const bare = describeGuardFailure(Object.assign(new Error(`Command failed: powershell.exe -Command ${scriptText}`), { code: 'ENOENT' }));
  assert.match(bare, /错误码 ENOENT/);
  assert.doesNotMatch(bare, /Command failed|OutputEncoding/);
});

test('撤防规则核验失败时保留 hosts 阻断并记录失败阶段', async () => {
  let content = '', rejectRelease = false;
  const logs = [];
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: 'mock-hosts', logger: line => logs.push(line),
    readText: async () => content, writeText: async (_file, next) => { content = next; },
    exec: async (_file, args) => {
      if (rejectRelease) throw new Error('direct verification failed');
      return { stdout: JSON.stringify({ count: ruleCount(args.at(-1)) }) };
    },
  });
  await guard.arm({ token, programs: ['C:/Claude.exe'] });
  rejectRelease = true;
  await assert.rejects(guard.release({ keepDirect: true }), /direct verification failed/);
  assert.equal(hostsBlocked(content), true, '规则核验失败不能先清除浏览器 hosts 保护');
  assert.ok(logs.some(line => /release.*rules.*failed.*ms=/.test(line)), '失败日志需要规则阶段耗时');
});

test('PowerShell 非零退出仍记录白名单计时，不输出异常中的凭证或完整脚本', async () => {
  const logs = [];
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: null, logger: line => logs.push(line),
    exec: async () => { throw Object.assign(new Error('failed'), { stderr: '[guard-timing] body-ms=12 filter-ms=7 filter-rules=2\nsecret=do-not-log' }); },
  });
  await assert.rejects(guard.arm({ token, programs: ['C:/Claude.exe'] }));
  assert.ok(logs.some(line => /body-ms=12 filter-ms=7 filter-rules=2/.test(line)));
  assert.equal(logs.some(line => line.includes('do-not-log')), false);
});

test('实际 PowerShell 核对过滤器漂移：巡检拒绝误报，撤防拒绝放行', { skip: process.platform !== 'win32' }, () => {
  const specs = claudeDirectSpecs({ token, programs: ['C:/Claude.exe'] });
  const group = specs[0].group;
  const name = `${group}-${createHash('sha256').update(JSON.stringify(specs[0])).digest('hex').slice(0, 24)}`;
  for (const field of ['program', 'address', 'protocol', 'service', 'interface']) {
    const prelude = `
$global:removed = $false
function Get-Service { [pscustomobject]@{ Status = 'Running' } }
function Get-NetFirewallProfile { 1..3 | ForEach-Object { [pscustomobject]@{ Enabled = 'True'; AllowLocalFirewallRules = 'True' } } }
function Get-NetFirewallRule { param($Group, $PolicyStore, $ErrorAction)
  if ('${group}' -in $Group) { [pscustomobject]@{ Name = '${name}'; Enabled = 'True'; Action = 'Block'; Direction = 'Outbound'; Profile = 'Any' } }
}
function Get-NetFirewallApplicationFilter { [pscustomobject]@{ Program = '${field === 'program' ? 'C:/Other.exe' : 'C:/Claude.exe'}'; Package = 'Any' } }
function Get-NetFirewallAddressFilter { [pscustomobject]@{ RemoteAddress = @(${(field === 'address' ? ['127.0.0.1'] : CLAUDE_DIRECT_BLOCK_ADDRESSES).map(value => `'${value}'`).join(',')}); LocalAddress = 'Any' } }
function Get-NetFirewallPortFilter { [pscustomobject]@{ Protocol = '${field === 'protocol' ? 'TCP' : 'Any'}'; LocalPort = 'Any'; RemotePort = 'Any' } }
function Get-NetFirewallServiceFilter { [pscustomobject]@{ Service = '${field === 'service' ? 'OtherService' : 'Any'}' } }
function Get-NetFirewallInterfaceTypeFilter { [pscustomobject]@{ InterfaceType = 'Any' } }
function Get-NetFirewallInterfaceFilter { [pscustomobject]@{ InterfaceAlias = '${field === 'interface' ? 'WLAN' : 'Any'}' } }
function Set-NetFirewallRule { throw 'repair denied' }
function New-NetFirewallRule { throw 'repair denied' }
function Remove-NetFirewallRule { param($Group, $ErrorAction) $global:removed = $true }
`;
    const status = claudeGuardCountsScript([{ group, specs }]);
    const release = claudeGuardReleaseScript(guardGroupName(token), { directGroup: group, directSpecs: specs });
    const source = `${prelude}\n$counts = (& { ${status} } | ConvertFrom-Json)\n$accepted = $false\ntry { & { ${release} } | Out-Null; $accepted = $true } catch {}\nConvertTo-Json -Compress -InputObject @{ count = $counts.'${group}'; accepted = $accepted; removed = $global:removed }`;
    const result = JSON.parse(execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', source], { windowsHide: true, timeout: 20000, encoding: 'utf8' }));
    assert.equal(result.count, 0, `${field} 漂移必须被巡检识别`);
    assert.equal(result.accepted, false, `${field} 修复失败必须拒绝撤防`);
    assert.equal(result.removed, false, `${field} 未确认前不能删除临时阻断`);
  }
});

test('常驻桌面规则覆盖全部端口和 IPv6，IPv4 仅放行 loopback 与配置的 fake-IP', () => {
  const specs = claudeDirectSpecs({ token, programs: ['C:/Claude.exe'], packages: ['Claude_family'] });
  assert.equal(specs.length, 2);
  assert.ok(specs.every(spec => spec.port === 'Any' && spec.protocol === 'Any' && spec.group.endsWith('-Direct')));
  const address = ip => ip.split('.').reduce((value, part) => value * 256 + Number(part), 0);
  const blocked = ip => CLAUDE_DIRECT_BLOCK_ADDRESSES.filter(range => range.includes('.')).some(range => {
    const [start, end] = range.split('-').map(address);
    return address(ip) >= start && address(ip) <= end;
  });
  for (const ip of ['1.1.1.1', '192.168.1.1', '198.17.255.255', '198.19.0.0', '255.255.255.255']) assert.ok(blocked(ip), ip);
  for (const ip of ['127.0.0.1', '127.255.255.255', '198.18.0.0', '198.18.255.255']) assert.equal(blocked(ip), false, ip);
  assert.ok(CLAUDE_DIRECT_BLOCK_ADDRESSES.includes('::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'));
  assert.match(claudeGuardArmScript(specs), /-Package \(\[EnvGuardPackageSid\]::Resolve/);
});

test('Windows 原生 API 将包族名转换为 WFP 需要的 SID；仅调用转换，不改防火墙', { skip: process.platform !== 'win32' }, () => {
  const output = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', PACKAGE_SID_SCRIPT + "\n[EnvGuardPackageSid]::Resolve('Claude_testfamily')"], { windowsHide: true, timeout: 20000, encoding: 'utf8' }).trim();
  assert.match(output, /^S-1-15-2-(?:\d+-){6}\d+$/);
});

test('允许隧道后仍保留常驻规则，宿主重启恢复规则，明确停止才全部删除', async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'egcc-direct-guard-'));
  const groups = new Map();
  const exec = async (_file, args) => {
    const script = args.at(-1);
    for (const match of script.matchAll(/New-NetFirewallRule[^\n]+?-Group '([^']+)'/g)) {
      if (!groups.has(match[1])) groups.set(match[1], 0);
    }
    for (const group of groups.keys()) {
      const created = [...script.matchAll(/New-NetFirewallRule[^\n]+?-Group '([^']+)'/g)].filter(match => match[1] === group).length;
      if (created) groups.set(group, created);
    }
    for (const removed of script.matchAll(/Remove-NetFirewallRule -Group '([^']+)'/g)) groups.delete(removed[1]);
    const queried = [...new Set([...script.matchAll(/Get-NetFirewallRule -Group ([^\n]+?) -(?:PolicyStore|ErrorAction)/g)]
      .flatMap(match => [...match[1].matchAll(/'([^']+)'/g)].map(item => item[1])))];
    const count = group => groups.get(group) ?? 0;
    // 合并撤防脚本同时回读常驻组与全阻断组。
    if (script.includes('directCount = $directCount')) {
      const directGroup = queried.find(group => group.endsWith('-Direct'));
      const group = queried.find(item => !item.endsWith('-Direct'));
      return { stdout: JSON.stringify({ count: count(group), directCount: count(directGroup) }) };
    }
    // 多分组回读脚本按分组返回，单个脚本仍返回总数。
    if (/\$count0/.test(script)) return { stdout: JSON.stringify(Object.fromEntries(queried.map(group => [group, count(group)]))) };
    return { stdout: JSON.stringify({ count: queried.reduce((total, group) => total + count(group), 0) }) };
  };
  const options = { platform: 'win32', stateDir, hostsPath: null, exec };
  const guard = createClaudeGuard(options);
  await guard.arm({ token, programs: ['C:/Claude.exe'] });
  await guard.release({ keepDirect: true });
  assert.equal(groups.has(guardGroupName(token)), false);
  assert.equal(groups.get(`${guardGroupName(token)}-Direct`), 1);
  assert.equal(guard.snapshot().desired, 'protected');
  const restarted = createClaudeGuard(options);
  groups.clear();
  await restarted.reconcile();
  assert.equal(groups.get(`${guardGroupName(token)}-Direct`), 1);
  await restarted.arm({ token: 'differenttoken', programs: ['C:/Claude.exe'] });
  assert.ok(groups.has(guardGroupName(token)), '重开应用复用原 token');
  await restarted.release();
  assert.equal(groups.size, 0);
});

test('目标合并保留默认域名，不能把 hosts 防护字段丢掉', async () => {
  const merged = await mergeClaudeGuardTargets({ packages: [], programs: [], domains: CLAUDE_GUARD_DOMAINS });
  assert.deepEqual(merged.domains, CLAUDE_GUARD_DOMAINS);
});

test('迁移旧布防时先确认常驻规则与 hosts，应用退出才移除两者', async t => {
  const stateDir = await mkdtemp(path.join(tmpdir(), 'egcc-persistent-guard-'));
  const { rm, readFile } = await import('node:fs/promises');
  t.after(() => rm(stateDir, { recursive: true, force: true }));
  const group = guardGroupName(token);
  await writeFile(path.join(stateDir, 'claude-guard.json'), JSON.stringify({ token, desired: 'armed' }));
  let hosts = '127.0.0.1 localhost\r\n';
  const commands = [];
  const guard = createClaudeGuard({ platform: 'win32', stateDir, hostsPath: 'hosts',
    readText: async () => hosts, writeText: async (_file, content) => { hosts = content; },
    exec: async (_file, args) => {
      const script = args.at(-1);
      commands.push(script);
      if (commands.length === 1) {
        assert.equal(hostsBlocked(hosts), false, '常驻规则不再写 hosts，浏览器由运行期按隧道状态切换');
        assert.ok(script.indexOf('常驻桌面阻断未确认') < script.indexOf(`Remove-NetFirewallRule -Group '${group}'`));
        return { stdout: JSON.stringify({ count: 0, directCount: 1 }) };
      }
      return { stdout: '{"count":0}' };
    },
  });
  await guard.load();
  const protectedState = await guard.protect({ token: 'newtoken1234', programs: ['C:/Claude.exe'] });
  assert.equal(protectedState.directProtected, true);
  assert.equal(protectedState.hostsBlocked, false);
  assert.equal(guard.snapshot().persistent, true);
  assert.equal(JSON.parse(await readFile(path.join(stateDir, 'claude-guard.json'), 'utf8')).token, token);
  assert.equal(commands.length, 1, '迁移和建立常驻规则共用一次 PowerShell');
  await guard.release();
  assert.ok(commands.some(script => script.includes(`Remove-NetFirewallRule -Group '${group}-Direct'`)));
  assert.equal(hostsBlocked(hosts), false);
  assert.equal(guard.snapshot().persistent, false);
});

test('常驻与临时规则一次布防，逐条回读；任一条缺失仍拒绝成功', async () => {
  const calls = [];
  let missing = 0;
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: null, exec: async (_file, args) => {
    const script = args.at(-1);
    calls.push(script);
    return { stdout: JSON.stringify({ count: ruleCount(script) - missing }) };
  } });
  const result = await guard.arm({ token, programs: ['C:/Claude.exe'], packages: ['Claude_family'] });
  assert.equal(calls.length, 1, '两组规则共享一次 PowerShell 执行');
  assert.equal(result.count, 4);
  assert.equal(result.directProtected, true);
  assert.equal(ruleCount(calls[0]), 6);
  assert.equal((calls[0].match(/if \(Test-GuardRule /g) ?? []).length, 6);
  assert.match(calls[0], /-Group 'EnvGuardCC-Claude-Guard-testtoken01-Direct','EnvGuardCC-Claude-Guard-testtoken01'/);
  missing = 1;
  await assert.rejects(guard.arm({ token, programs: ['C:/Claude.exe'], packages: ['Claude_family'] }), /未全部生效/);
  assert.equal(guard.snapshot().armed, null);
});

test('撤防复核常驻规则，正确时不重写；被删后先修复，修复失败不撤全阻断', async () => {
  const calls = [];
  let missing = false, repairFails = false;
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: null, exec: async (_file, args) => {
    const script = args.at(-1); calls.push(script);
    // 合并撤防脚本：先核对/补齐常驻规则，不足时在脚本内抛错，不会走到删除。
    if (script.includes('directCount = $directCount')) {
      if (repairFails) throw new Error('常驻桌面阻断未确认，拒绝撤防。');
      return { stdout: JSON.stringify({ count: 0, directCount: 1 }) };
    }
    if (script.includes('New-NetFirewallRule')) return { stdout: JSON.stringify({ count: ruleCount(script) }) };
    if (script.includes('Remove-NetFirewallRule')) return { stdout: '{"count":0}' };
    return { stdout: JSON.stringify({ count: missing ? 0 : 1 }) };
  } });
  await guard.arm({ token, programs: ['C:/Claude.exe'] });
  calls.length = 0;
  await guard.release({ keepDirect: true });
  assert.equal(calls.length, 1, '常驻核对与全阻断删除共用一个 PowerShell 进程');
  // 补齐只在回读不足的条件块里，规则完整时不会重写。
  const guardStart = calls[0].indexOf('if ($directCount -lt 1) {'), guardNew = calls[0].indexOf('New-NetFirewallRule');
  assert.ok(guardStart >= 0 && guardNew > guardStart, '补齐只在回读不足的条件块里，规则完整时不会重写');
  assert.equal(guard.snapshot().directProtected, true);
  missing = true; calls.length = 0;
  await guard.release({ keepDirect: true });
  const script = calls[0];
  const repair = script.indexOf('New-NetFirewallRule');
  assert.ok(repair >= 0, '常驻规则缺失时先补齐');
  assert.ok(script.indexOf('Remove-NetFirewallRule') > repair, '先修复常驻规则，再删除全阻断');
  repairFails = true; calls.length = 0;
  await assert.rejects(guard.release({ keepDirect: true }), /拒绝放行|拒绝撤防/);
  assert.equal(calls.length, 1);
  const blocking = calls[0];
  assert.ok(blocking.includes("throw '常驻桌面阻断未确认，拒绝撤防。'"), '补齐失败时脚本自身抛错');
  assert.ok(blocking.indexOf('throw') < blocking.indexOf('Remove-NetFirewallRule'), '抛错在删除全阻断之前');
});

test('安装多个客户端版本时按原分组执行，避免合并超过 Windows 命令行长度', async () => {
  const calls = [];
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: null, exec: async (_file, args) => {
    const script = args.at(-1); calls.push(script);
    return { stdout: JSON.stringify({ count: ruleCount(script) }) };
  } });
  const programs = Array.from({ length: 8 }, (_,i) => `C:/Applications/Claude-${i}/Claude.exe`);
  assert.equal((await guard.arm({ token, programs })).count, 16);
  assert.equal(calls.length, 2);
  assert.ok(calls.every(script => script.length < 32767));
});

test('Windows 原生解析器接受合并规则脚本，不执行防火墙操作', { skip: process.platform !== 'win32' }, () => {
  const selectors = { token, programs: ["C:/Claude's App/Claude.exe"], packages: ['Claude_family'] };
  const source = claudeGuardArmScript([...claudeDirectSpecs(selectors), ...claudeGuardSpecs(selectors)]);
  const encoded = Buffer.from(source).toString('base64');
  const parse = `$tokens = $null; $errors = $null; [void][System.Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}')), [ref]$tokens, [ref]$errors); if ($errors.Count) { throw ($errors | Out-String) }; 'parsed'`;
  assert.equal(execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', parse], { windowsHide: true, timeout: 20000, encoding: 'utf8' }).trim(), 'parsed');
});

test('多分组巡检脚本与合并撤防脚本都能被 Windows 原生解析器接受', { skip: process.platform !== 'win32' }, () => {
  const selectors = { token, programs: ["C:/Claude's App/Claude.exe"], packages: ['Claude_family'] };
  const scripts = [
    claudeGuardCountsScript([
      { group: guardGroupName(token), specs: claudeGuardSpecs(selectors) },
      { group: `${guardGroupName(token)}-Direct`, specs: claudeDirectSpecs(selectors) },
    ]),
    claudeGuardReleaseScript(guardGroupName(token), { directGroup: `${guardGroupName(token)}-Direct`, directSpecs: claudeDirectSpecs(selectors) }),
  ];
  for (const source of scripts) {
    const encoded = Buffer.from(source).toString('base64');
    const parse = `$tokens = $null; $errors = $null; [void][System.Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${encoded}')), [ref]$tokens, [ref]$errors); if ($errors.Count) { throw ($errors | Out-String) }; 'parsed'`;
    assert.equal(execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', parse], { windowsHide: true, timeout: 20000, encoding: 'utf8' }).trim(), 'parsed');
  }
});

test('防火墙回读缺失 count 时拒绝把未知当作零条规则', async () => {
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: null, exec: async () => ({ stdout: '{}' }) });
  await assert.rejects(guard.arm({ token, programs: ['C:/Claude.exe'] }), /有效规则数量/);
  assert.equal(guard.snapshot().armed, null);
});

test('防火墙关闭时布防报错，不会自动开启；只有明确确认才能执行开启命令', async () => {
  const calls = [];
  const guard = createClaudeGuard({ platform: 'win32', hostsPath: null, exec: async (_file, args) => {
    const script = args.at(-1); calls.push(script);
    if (script.includes('Set-NetFirewallProfile')) return { stdout: '{"count":3}' };
    throw Object.assign(new Error('PowerShell failed'), { stderr: '[FIREWALL_DISABLED] disabled' });
  } });
  await assert.rejects(guard.arm({ token, programs: ['C:/Claude.exe'] }), /Windows 防火墙未开启/);
  assert.equal(calls.some(script => script.includes('Set-NetFirewallProfile') || script.includes('Start-Service')), false);
  await assert.rejects(guard.enableFirewall(false), /明确确认/);
  await assert.rejects(guard.enableFirewall(undefined), /明确确认/);
  assert.equal(calls.length, 1);
  assert.deepEqual(await guard.enableFirewall(true), { enabled: true });
  const script = enableFirewallScript(true);
  assert.match(script, /Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True/);
  assert.doesNotMatch(script, /-AllowLocalFirewallRules True|Set-Service/);
});

test("令牌非法或缺少阻断目标时必须拒绝", () => {
  assert.throws(() => claudeGuardSpecs({ token: "sh!rt", programs: ["C:/Claude.exe"] }), /令牌无效/);
  assert.throws(() => claudeGuardSpecs({ token }), /缺少阻断目标/);
});

test("每个选择器生成 TCP+UDP 的 443 规则，且归属同一分组", () => {
  const specs = claudeGuardSpecs({ token, programs: ["C:/Claude.exe"], packages: ["Anthropic.Claude_1.0_x64__abc"] });
  assert.equal(specs.length, 4);
  assert.ok(specs.every(spec => spec.group === guardGroupName(token)));
  assert.ok(specs.every(spec => spec.port === 443));
  assert.deepEqual([...new Set(specs.map(spec => spec.protocol))].sort(), ["TCP", "UDP"]);
});

test("目标地址只接受 IP，非法值被丢弃；全部非法时按缺少目标处理", () => {
  const specs = claudeGuardSpecs({ token, addresses: ["160.79.104.10", "2600:1f18::1", "anthropic.com", ""] });
  assert.equal(specs.length, 2);
  assert.deepEqual(specs[0].addresses, ["160.79.104.10", "2600:1f18::1"]);
  assert.throws(() => claudeGuardSpecs({ token, addresses: ["anthropic.com"] }), /缺少阻断目标/);
});

test("重复布防更新稳定 Name，不先删除已有阻断", () => {
  const specs = claudeGuardSpecs({ token, programs: ["C:/Claude.exe"] });
  const script = claudeGuardArmScript(specs);
  assert.doesNotMatch(script, /Remove-NetFirewallRule/);
  assert.match(script, /Set-NetFirewallRule/);
  assert.match(script, /PolicyStore PersistentStore/);
  assert.match(script, /PolicyStore ActiveStore/);
  assert.match(script, /-Direction Outbound/);
  assert.match(script, /-Action Block/);
  assert.match(script, /Get-NetFirewallRule -Group/);
  assert.match(script, /ConvertTo-Json/);
});

test("撤防脚本按分组删除并回读剩余数量", () => {
  const script = claudeGuardReleaseScript(guardGroupName(token));
  assert.match(script, /Remove-NetFirewallRule -Group 'EnvGuardCC-Claude-Guard-testtoken01'/);
  assert.match(script, /Get-NetFirewallRule/);
});

test("arm 以回读数量为准：规则数不足时报错，不能当作已布防", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-guard-"));
  let mode = "partial";
  const exec = async (_file, args) => {
    const script = args.at(-1);
    if (script.includes("New-NetFirewallRule")) {
      return { stdout: JSON.stringify({ count: mode === "partial" ? 1 : ruleCount(script) }) };
    }
    return { stdout: JSON.stringify({ count: 0 }) };
  };
  const guard = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: null, logger: () => {} });
  await assert.rejects(guard.arm({ token, programs: ["C:/Claude.exe"] }), /未全部生效/);
  mode = "full";
  const armed = await guard.arm({ token, programs: ["C:/Claude.exe"] });
  assert.equal(armed.armed, true);
  assert.equal(armed.count, 2);
});

test("release 回读仍有残留时必须报错", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-guard-"));
  const exec = async (_file, args) => {
    const script = args.at(-1);
    if (script.includes("New-NetFirewallRule")) return { stdout: JSON.stringify({ count: ruleCount(script) }) };
    if (script.includes("Remove-NetFirewallRule")) return { stdout: JSON.stringify({ count: 2 }) };
    return { stdout: JSON.stringify({ count: 2 }) };
  };
  const guard = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: null, logger: () => {} });
  await guard.arm({ token, programs: ["C:/Claude.exe"] });
  await assert.rejects(guard.release(), /未删除/);
});

test("宿主重启后按落盘的 desired 收敛：期望布防但规则丢了会自动重建", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-guard-"));
  let present = 0;
  const exec = async (_file, args) => {
    const script = args.at(-1);
    if (script.includes("New-NetFirewallRule")) { present = 2; return { stdout: JSON.stringify({ count: ruleCount(script) }) }; }
    if (script.includes("Remove-NetFirewallRule")) { present = 0; return { stdout: JSON.stringify({ count: 0 }) }; }
    return { stdout: JSON.stringify({ count: present }) };
  };
  const first = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: null });
  await first.arm({ token, programs: ["C:/Claude.exe"] });
  present = 0; // 模拟规则被外部清除
  const restarted = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: null });
  const result = await restarted.reconcile();
  assert.equal(result.armed, true);
  assert.equal(present, 2);
});

test("非 Windows 平台明确不支持，不假装已布防", async () => {
  const guard = createClaudeGuard({ platform: "linux", stateDir: null, hostsPath: null });
  assert.equal(guard.supported, false);
  assert.deepEqual(await guard.status(), { supported: false, armed: false, directProtected: false, desired: "released", count: 0, hostsBlocked: false, error: null });
  await assert.rejects(guard.arm({ token, programs: ["/usr/bin/claude"] }), /没有实现系统级 fail-closed/);
});

test("分组名带固定前缀，便于卸载与恢复工具按组清理", () => {
  assert.ok(guardGroupName(token).startsWith(CLAUDE_GUARD_GROUP_PREFIX));
});

test("发现目标：Store 版取包族名，Claude Code CLI 取原生安装路径", async () => {
  const targets = await discoverClaudeTargets({
    platform: "win32", list: async () => [],
    home: "C:/Users/x",
    exec: async () => ({ stdout: JSON.stringify({ package: "Anthropic.Claude_1.0_x64__abc", exe: "C:/Program Files/WindowsApps/Claude/app/Claude.exe" }) }),
    exists: async file => { if (!file.endsWith('claude.exe')) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); },
  });
  assert.deepEqual(targets.packages, ["Anthropic.Claude_1.0_x64__abc"]);
  assert.equal(targets.programs.length, 2);
  assert.equal(targets.programs[0], "C:/Program Files/WindowsApps/Claude/app/Claude.exe");
  assert.match(targets.programs[1], /[\\/]\.local[\\/]bin[\\/]claude\.exe$/);
});

test("发现目标：明确未安装时返回空；与探测失败区分", async () => {
  const targets = await discoverClaudeTargets({
    platform: "win32", list: async () => [],
    exec: async () => ({ stdout: '[]' }),
    exists: async () => { throw Object.assign(new Error("ENOENT"), { code: 'ENOENT' }); },
  });
  assert.deepEqual(targets, { packages: [], programs: [] });
});

test('安装探测超时、权限错误或损坏 JSON 不得降级为空目标', async () => {
  for (const exec of [async () => { throw new Error('timeout'); }, async () => ({ stdout: '{}' }), async () => ({ stdout: 'bad json' })]) {
    await assert.rejects(discoverClaudeTargets({ platform: 'win32', exec }), /无法识别 Claude/);
  }
});

test('防护发现覆盖自定义桌面路径及多个 Store 版本，使用系统 PowerShell', async () => {
  const targets = await discoverClaudeTargets({ platform: 'win32', list: async () => [], env: { CHECKCC_DESKTOP_PATH: 'C:/custom/Claude.exe' }, exec: async (file, args) => {
    assert.match(file, /powershell\.exe$/i); assert.doesNotMatch(file, /pwsh/i);
    assert.match(args.at(-1), /ErrorActionPreference = 'Stop'/);
    return { stdout: JSON.stringify([{ package: 'one', exe: 'C:/one.exe' }, { package: 'two', exe: 'C:/two.exe' }]) };
  }, exists: async file => { if (file !== 'C:/custom/Claude.exe') throw Object.assign(new Error('missing'), { code: 'ENOENT' }); } });
  assert.deepEqual(targets.packages, ['one', 'two']);
  assert.deepEqual(targets.programs, ['C:/one.exe', 'C:/two.exe', 'C:/custom/Claude.exe']);
});

test('普通桌面版本目录全部受保护，较新版本优先供启动器选择', async () => {
  const targets = await discoverClaudeTargets({ platform: 'win32', env: { LOCALAPPDATA: 'C:/local' },
    exec: async () => ({ stdout: '[]' }),
    list: async () => ['app-1.9', 'app-1.10', 'logs'].map(name => ({ name, isDirectory: () => true })),
    exists: async file => { if (!file.includes('app-')) throw Object.assign(new Error('missing'), { code: 'ENOENT' }); },
  });
  assert.equal(targets.programs.length, 2);
  assert.match(targets.programs[0], /app-1\.10/);
  assert.match(targets.programs[1], /app-1\.9/);
});

test("发现目标：非 Windows 返回空，不冒充支持", async () => {
  assert.deepEqual(await discoverClaudeTargets({ platform: "darwin" }), { packages: [], programs: [] });
});

test("自定义目标合并：去重、过滤空值，文件不存在时用默认值", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-targets-"));
  const base = { packages: ["pkgA"], programs: ["C:/Claude.exe"], addresses: [] };
  assert.deepEqual(await mergeClaudeGuardTargets(base, { stateDir }), { ...base, domains: CLAUDE_GUARD_DOMAINS });
  await writeFile(path.join(stateDir, "claude-guard-targets.json"), JSON.stringify({
    packages: ["pkgA", "pkgB"], programs: ["C:/Claude.exe", "  "], addresses: ["203.0.113.9"],
  }));
  const merged = await mergeClaudeGuardTargets(base, { stateDir });
  assert.deepEqual(merged.packages, ["pkgA", "pkgB"]);
  assert.deepEqual(merged.programs, ["C:/Claude.exe"]);
  assert.deepEqual(merged.addresses, ["203.0.113.9"]);
});

test("自定义目标文件损坏时必须报错，不能静默忽略用户配置", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-targets-"));
  await writeFile(path.join(stateDir, "claude-guard-targets.json"), "{broken");
  await assert.rejects(mergeClaudeGuardTargets({ packages: [], programs: [] }, { stateDir }), /无法读取/);
});

test("hosts 段覆盖默认 Anthropic 域名，且不含共享的人机验证通道", () => {
  const text = hostsBlockText();
  for (const domain of ["anthropic.com", "api.anthropic.com", "claude.ai", "claudeusercontent.com"]) {
    assert.match(text, new RegExp(`0\.0\.0\.0 ${domain.replaceAll(".", "\.")}`));
    assert.match(text, new RegExp(`::1 ${domain.replaceAll(".", "\.")}`));
  }
  assert.doesNotMatch(text, /challenges\.cloudflare\.com/, "Cloudflare 共享验证通道不能进默认集合");
  assert.throws(() => hostsBlockText([]), /域名集合为空/);
});

test("hosts 段可重复清理，且不动用户自己的行", () => {
  const original = "127.0.0.1 localhost\r\n10.0.0.5 intranet\r\n";
  const once = original + hostsBlockText(["claude.ai"], "t1");
  assert.equal(hostsBlocked(once), true);
  const cleaned = stripHostsBlock(once);
  assert.equal(hostsBlocked(cleaned), false);
  assert.match(cleaned, /10\.0\.0\.5 intranet/);
  assert.doesNotMatch(cleaned, /claude\.ai/);
  assert.equal(stripHostsBlock(cleaned), cleaned, "重复清理必须幂等");
});

test("布防同时写防火墙规则与 hosts；撤防两者都清干净", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-guard-"));
  const hostsFile = path.join(stateDir, "hosts");
  const fs = await import("node:fs/promises");
  await fs.writeFile(hostsFile, "127.0.0.1 localhost\r\n");
  let present = 0;
  const exec = async (_file, args) => {
    const script = args.at(-1);
    if (script.includes("New-NetFirewallRule")) { present = ruleCount(script); return { stdout: JSON.stringify({ count: present }) }; }
    if (script.includes("Remove-NetFirewallRule")) { present = 0; return { stdout: JSON.stringify({ count: 0 }) }; }
    return { stdout: JSON.stringify({ count: present }) };
  };
  const guard = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: hostsFile });
  const armed = await guard.arm({ token, programs: ["C:/Claude.exe"], domains: ["claude.ai"] });
  assert.equal(armed.armed, true);
  assert.equal(armed.hostsBlocked, true);
  assert.match(await fs.readFile(hostsFile, "utf8"), /0\.0\.0\.0 claude\.ai/);
  const released = await guard.release();
  assert.equal(released.armed, false);
  const after = await fs.readFile(hostsFile, "utf8");
  assert.doesNotMatch(after, /claude\.ai/);
  assert.match(after, /127\.0\.0\.1 localhost/);
});

test("只有域名也能布防：浏览器入口不依赖进程规则", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-guard-"));
  const hostsFile = path.join(stateDir, "hosts");
  const fs = await import("node:fs/promises");
  await fs.writeFile(hostsFile, "");
  const exec = async () => { throw new Error("不应创建防火墙规则"); };
  const guard = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: hostsFile });
  const armed = await guard.arm({ token, domains: ["claude.ai"] });
  assert.equal(armed.armed, true);
  assert.equal(armed.count, 0);
  assert.match(await fs.readFile(hostsFile, "utf8"), /claude\.ai/);
});

test("hosts 写不进去时必须报错，不能只布一半还报成功", async () => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-claude-guard-"));
  const exec = async () => ({ stdout: JSON.stringify({ count: 2 }) });
  const guard = createClaudeGuard({
    platform: "win32", stateDir, exec,
    hostsPath: path.join(stateDir, "hosts"),
    readText: async () => "",
    writeText: async () => { throw new Error("EPERM"); },
  });
  await assert.rejects(guard.arm({ token, programs: ["C:/Claude.exe"], domains: ["claude.ai"] }), /hosts：EPERM/);
});

test("隧道接管前单独阻断 hosts，接管后恢复原文并删除备份", async t => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-hosts-backup-"));
  const fs = await import("node:fs/promises");
  t.after(() => fs.rm(stateDir, { recursive: true, force: true }));
  const hostsFile = path.join(stateDir, "hosts");
  const original = "# 用户自定义\r\n127.0.0.1 local.test\r\n";
  await fs.writeFile(hostsFile, original);
  const exec = async () => ({ stdout: JSON.stringify({ count: 0, directCount: 1 }) });
  const guard = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: hostsFile });
  const protectedState = await guard.protect({ token, programs: ["C:/Claude.exe"], domains: ["claude.ai"] });
  assert.equal(protectedState.hostsBlocked, false);
  assert.equal(await fs.readFile(hostsFile, "utf8"), original, "建立常驻规则不得改动 hosts");
  assert.equal(await guard.setHostsBlocked(true), true, "阻断后返回当前处于阻断");
  const blocked = await fs.readFile(hostsFile, "utf8");
  assert.ok(hostsBlocked(blocked));
  assert.match(blocked, /local\.test/);
  assert.equal(await fs.readFile(`${hostsFile}.envguardcc-backup`, "utf8"), original);
  assert.equal(await guard.setHostsBlocked(false), false, "清除后返回当前未阻断");
  assert.equal(await fs.readFile(hostsFile, "utf8"), original);
  await assert.rejects(fs.readFile(`${hostsFile}.envguardcc-backup`, "utf8"), /ENOENT/);
});

test("hosts 采用原地覆盖写（不替换文件条目），且只读属性下也能阻断与恢复", async t => {
  const stateDir = await mkdtemp(path.join(tmpdir(), "checkcc-hosts-readonly-"));
  const fs = await import("node:fs/promises");
  t.after(async () => {
    await fs.chmod(path.join(stateDir, "hosts"), 0o666).catch(() => {});
    await fs.rm(stateDir, { recursive: true, force: true });
  });
  const hostsFile = path.join(stateDir, "hosts");
  const original = "127.0.0.1 localhost\r\n";
  await fs.writeFile(hostsFile, original);
  const beforeStat = await fs.stat(hostsFile);
  await fs.chmod(hostsFile, 0o444);
  const exec = async () => ({ stdout: JSON.stringify({ count: 0, directCount: 1 }) });
  const guard = createClaudeGuard({ platform: "win32", stateDir, exec, hostsPath: hostsFile });
  await guard.protect({ token, programs: ["C:/Claude.exe"], domains: ["claude.ai"] });
  assert.equal(await guard.setHostsBlocked(true), true, "只读 hosts 应自动清只读并完成写入");
  const blockedStat = await fs.stat(hostsFile);
  assert.equal(blockedStat.ino, beforeStat.ino, "原地覆盖不应替换原文件条目");
  assert.ok(hostsBlocked(await fs.readFile(hostsFile, "utf8")));
  await fs.chmod(hostsFile, 0o444);
  assert.equal(await guard.setHostsBlocked(false), false, "退出恢复遇到只读 hosts 也应成功清除");
  assert.equal(await fs.readFile(hostsFile, "utf8"), original);
  assert.equal((await fs.stat(hostsFile)).ino, beforeStat.ino, "恢复原文时同样应保持原文件条目");
});

test("hosts 写入失败不破坏常驻防火墙状态，后续写入成功后清除旧错误", async () => {
  let content = "127.0.0.1 localhost\r\n";
  let shouldFail = true;
  const exec = async () => ({ stdout: JSON.stringify({ count: 0, directCount: 1 }) });
  const guard = createClaudeGuard({
    platform: "win32",
    hostsPath: "mock-hosts",
    exec,
    readText: async () => content,
    writeText: async (_file, next) => {
      if (shouldFail) throw Object.assign(new Error("EPERM: operation not permitted"), { code: "EPERM" });
      content = next;
    },
  });
  await guard.protect({ token, programs: ["C:/Claude.exe"], domains: ["claude.ai"] });
  await assert.rejects(guard.setHostsBlocked(true), /EPERM/);
  assert.equal(guard.snapshot().directProtected, true, "hosts 写入失败不应抹掉常驻防火墙状态");
  assert.equal(guard.snapshot().hostsBlocked, null);
  assert.match(guard.snapshot().error ?? "", /EPERM/);
  shouldFail = false;
  assert.equal(await guard.setHostsBlocked(true), true);
  assert.equal(guard.snapshot().hostsBlocked, true);
  assert.equal(guard.snapshot().error, null, "hosts 写入恢复后应清除残留错误");
});
