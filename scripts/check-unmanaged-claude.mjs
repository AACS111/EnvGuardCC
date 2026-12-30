import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {
  createUnmanagedClaudeStatusReader,
  detectUnmanagedClaudeDesktop,
  inspectClaudeProcesses,
} from '../scripts/unmanaged-claude-detector.mjs';

const STATE_DIR = 'C:\\Users\\demo\\AppData\\Local\\EnvGuardCC\\state';
const MANAGED_PROFILE = path.win32.join(STATE_DIR, 'managed-claude-desktop');
const LEGACY_PROFILE = path.win32.join(STATE_DIR, 'protected-desktop');

test('inspectClaudeProcesses detects unmanaged Claude Desktop and --lang=zh-CN flag', () => {
  const result = inspectClaudeProcesses(
    [
      {
        ProcessId: 1001,
        ParentProcessId: 500,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Program Files\\WindowsApps\\Claude_pzs8sxrjxfjjc\\app\\Claude.exe',
        CommandLine: '"C:\\Program Files\\WindowsApps\\Claude_pzs8sxrjxfjjc\\app\\Claude.exe" --lang=zh-CN',
      },
      {
        ProcessId: 1002,
        ParentProcessId: 1001,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Program Files\\WindowsApps\\Claude_pzs8sxrjxfjjc\\app\\Claude.exe',
        CommandLine: '"C:\\Program Files\\WindowsApps\\Claude_pzs8sxrjxfjjc\\app\\Claude.exe" --type=renderer --lang=zh-CN',
      },
    ],
    { stateDir: STATE_DIR },
  );

  assert.equal(result.detected, true);
  assert.equal(result.desktopRunning, true);
  assert.equal(result.hasZhCnLang, true);
  assert.equal(result.count, 1);
  assert.deepEqual(result.pids, [1001]);
  assert.match(result.message, /--lang=zh-CN/);
});

test('inspectClaudeProcesses does not false-positive on EGCC-managed desktop or its Electron child processes', () => {
  const result = inspectClaudeProcesses(
    [
      {
        ProcessId: 2001,
        ParentProcessId: 900,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe',
        CommandLine: `"C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe" "--user-data-dir=${MANAGED_PROFILE}" --lang=en-US`,
      },
      {
        ProcessId: 2002,
        ParentProcessId: 2001,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe',
        CommandLine: '"C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe" --type=gpu-process --lang=zh-CN',
      },
      {
        ProcessId: 2003,
        ParentProcessId: 2001,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe',
        CommandLine: '"C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe" --type=renderer',
      },
      {
        ProcessId: 2004,
        ParentProcessId: 888,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe',
        CommandLine: `claude.exe --user-data-dir=${LEGACY_PROFILE}`,
      },
      {
        ProcessId: 2005,
        ParentProcessId: 888,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe',
        CommandLine: 'claude.exe',
      },
      {
        ProcessId: 2006,
        ParentProcessId: 888,
        Name: 'Claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe',
        CommandLine: `"C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\app-1.0\\Claude.exe" "--user-data-dir=${path.win32.join(STATE_DIR, 'profiles', 'prof-1', 'desktop')}"`,
      },
    ],
    { stateDir: STATE_DIR, managedPids: [2005] },
  );

  assert.equal(result.detected, false);
  assert.equal(result.desktopRunning, true);
  assert.equal(result.count, 0);
  assert.deepEqual(result.pids, []);
  assert.equal(result.message, null);
});

test('inspectClaudeProcesses ignores Claude Code CLI binaries named claude.exe', () => {
  const result = inspectClaudeProcesses(
    [
      {
        ProcessId: 3001,
        ParentProcessId: 700,
        Name: 'claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\.local\\bin\\claude.exe',
        CommandLine: '"C:\\Users\\demo\\.local\\bin\\claude.exe" --dangerously-skip-permissions',
      },
      {
        ProcessId: 3002,
        ParentProcessId: 701,
        Name: 'claude.exe',
        ExecutablePath: 'C:\\Users\\demo\\AppData\\Roaming\\Claude\\claude-code\\2.1.0\\claude.exe',
        CommandLine: 'claude.exe',
      },
    ],
    { stateDir: STATE_DIR },
  );

  assert.equal(result.detected, false);
  assert.equal(result.desktopRunning, false);
  assert.equal(result.count, 0);
});

test('detectUnmanagedClaudeDesktop skips PowerShell when tasklist reports no Claude.exe, and runs CIM when present', async () => {
  const calls = [];
  const absent = await detectUnmanagedClaudeDesktop({
    platform: 'win32',
    stateDir: STATE_DIR,
    run: async (cmd, args) => {
      calls.push([cmd, args]);
      return { stdout: 'INFO: No tasks are running which match the specified criteria.\r\n' };
    },
  });
  assert.equal(absent.detected, false);
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], 'tasklist.exe');

  const cimCalls = [];
  const present = await detectUnmanagedClaudeDesktop({
    platform: 'win32',
    stateDir: STATE_DIR,
    run: async (cmd) => {
      cimCalls.push(cmd);
      if (cmd === 'tasklist.exe') {
        return { stdout: '"Claude.exe","4100","Console","1","80,000 K"\r\n' };
      }
      return {
        stdout: JSON.stringify({
          ProcessId: 4100,
          ParentProcessId: 400,
          Name: 'Claude.exe',
          ExecutablePath: 'C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\Claude.exe',
          CommandLine: '"C:\\Users\\demo\\AppData\\Local\\AnthropicClaude\\Claude.exe" --lang=zh-CN',
        }),
      };
    },
  });
  const expectedPsExe = path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  assert.equal(cimCalls.length, 2);
  assert.equal(cimCalls[0], 'tasklist.exe');
  assert.equal(cimCalls[1].toLowerCase(), expectedPsExe.toLowerCase());
  assert.equal(present.detected, true);
  assert.equal(present.hasZhCnLang, true);
  assert.deepEqual(present.pids, [4100]);
});

test('createUnmanagedClaudeStatusReader caches within TTL and supports invalidation', async () => {
  let reads = 0;
  let fakeNow = 1000;
  const reader = createUnmanagedClaudeStatusReader(
    async () => {
      reads++;
      return { detected: reads > 1, hasZhCnLang: reads > 1, count: reads > 1 ? 1 : 0, pids: [], message: reads > 1 ? 'warn' : null };
    },
    { now: () => fakeNow, intervalMs: 4000 },
  );

  const r1 = await reader.read();
  fakeNow = 2000;
  const r2 = await reader.read();
  assert.equal(reads, 1);
  assert.equal(r1.detected, false);
  assert.equal(r2.detected, false);

  reader.invalidate();
  const r3 = await reader.read();
  assert.equal(reads, 2);
  assert.equal(r3.detected, true);
});

test('detectUnmanagedClaudeDesktop marks probeFailed on PowerShell timeout and status reader preserves confirmed state', async () => {
  const timedOut = await detectUnmanagedClaudeDesktop({
    platform: 'win32',
    stateDir: STATE_DIR,
    run: async (cmd) => {
      if (cmd === 'tasklist.exe') {
        return { stdout: '"Claude.exe","4100","Console","1","80,000 K"\r\n' };
      }
      throw Object.assign(new Error('ETIMEDOUT'), { killed: true });
    },
  });
  assert.equal(timedOut.detected, false);
  assert.equal(timedOut.probeFailed, true);

  let call = 0;
  let fakeNow = 1000;
  const reader = createUnmanagedClaudeStatusReader(
    async () => {
      call++;
      if (call === 1) {
        return { detected: true, desktopRunning: true, hasZhCnLang: true, count: 1, pids: [4100], message: 'warn', probeFailed: false };
      }
      return { detected: false, desktopRunning: false, hasZhCnLang: false, count: 0, pids: [], message: null, probeFailed: true };
    },
    { now: () => fakeNow, intervalMs: 4000 },
  );
  const first = await reader.read();
  assert.equal(first.detected, true);
  fakeNow = 10_000;
  const second = await reader.read();
  assert.equal(second.detected, true, '瞬时探测超时不应覆盖已确认的 detected=true 状态');
  assert.equal(reader.peek().detected, true);
});
