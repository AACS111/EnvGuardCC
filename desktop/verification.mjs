import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';

// Keep the real hosts/gatekeeper lifecycle, but never install privileged
// services or write system networking configuration during a WebView smoke run.
export async function smokeHelperOptions(env = process.env) {
  if (env.CHECKCC_DESKTOP_SMOKE !== '1') return {};
  const data = env.CHECKCC_DESKTOP_USER_DATA;
  const report = env.CHECKCC_SMOKE_REPORT;
  if (!data || !report || !path.isAbsolute(data) || !path.isAbsolute(report)
    || path.dirname(report) !== data || env.CHECKCC_STATE_DIR !== path.join(data, 'state')) {
    throw new Error('桌面冒烟测试需要独立的数据、状态和报告目录。');
  }
  const { createLocalGuard } = await import('../scripts/local-guard.mjs');
  return {
    createGuard: ({ stateDir, gatekeeper }) => createLocalGuard({
      stateDir, gatekeeper, platform: 'darwin', hostsPath: path.join(stateDir, 'smoke-hosts'),
      writePosixHosts: async (file, content) => {
        await mkdir(stateDir, { recursive: true });
        await writeFile(file, content);
      },
    }),
  };
}
