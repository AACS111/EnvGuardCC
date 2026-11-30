import test from 'node:test';
import assert from 'node:assert/strict';
import { startDesktopServices } from '../desktop/start-services.mjs';

test('桌面启动将用户选择的自动保护状态传给本机助手', async () => {
  const calls = [];
  for (const autoStartProtection of [false, true]) await startDesktopServices({ autoStartProtection, configureProtection: async enabled => calls.push(enabled) });
  assert.deepEqual(calls, [false, true]);
});

test('退出期间不启动保护，并保留真实启动错误', async () => {
  const configureProtection = async () => { throw new Error('出口采样失败'); };
  await startDesktopServices({ autoStartProtection: true, configureProtection, stopping: () => true });
  await assert.rejects(startDesktopServices({ autoStartProtection: true, configureProtection }), /出口采样失败/);
});
