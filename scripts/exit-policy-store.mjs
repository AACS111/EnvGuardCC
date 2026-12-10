import { randomUUID } from "node:crypto";
import { copyFile, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";
import {
  bindAnchorIfEmpty,
  createAnchorFromExit,
  defaultExitPolicy,
  evaluateExitPolicy,
  EXIT_ANCHOR_MODES,
  normalizeExitPolicy,
} from "../src/detection/exit-policy.mjs";

const policyFile = (stateDir) => path.join(stateDir, "exit-policy.json");

function isValidStoredPolicyShape(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  if (typeof raw.mode !== "string" || !EXIT_ANCHOR_MODES.includes(raw.mode)) return false;
  if (raw.circuitBreak !== undefined && raw.circuitBreak !== null && (typeof raw.circuitBreak !== "object" || Array.isArray(raw.circuitBreak))) {
    return false;
  }
  if (raw.anchor !== undefined && raw.anchor !== null) {
    if (typeof raw.anchor !== "object" || Array.isArray(raw.anchor)) return false;
    if (raw.anchor.ip !== undefined && raw.anchor.ip !== null) {
      if (typeof raw.anchor.ip !== "string" || isIP(raw.anchor.ip.trim()) === 0) return false;
    }
  }
  const normalized = normalizeExitPolicy(raw);
  if (raw.anchor !== undefined && raw.anchor !== null && !normalized.anchor) return false;
  if (raw.mode === "static" && raw.anchor !== undefined && raw.anchor !== null && !normalized.anchor?.ip) {
    return false;
  }
  return true;
}

async function backupCorruptedPolicy(stateDir) {
  if (!stateDir) return;
  const file = policyFile(stateDir);
  try {
    await copyFile(file, `${file}.corrupted.${Date.now()}.bak`);
  } catch (error) {
    if (error?.code !== "ENOENT") {
      throw new Error("备份已损坏的出口锚定策略文件失败，已中止覆盖。", { cause: error });
    }
  }
}

export async function readExitPolicy(stateDir) {
  if (!stateDir) return defaultExitPolicy();
  try {
    const raw = JSON.parse(await readFile(policyFile(stateDir), "utf8"));
    if (!isValidStoredPolicyShape(raw)) {
      throw Object.assign(new SyntaxError("exit-policy.json 结构无效"), { code: "EXIT_POLICY_CORRUPTED" });
    }
    return normalizeExitPolicy(raw);
  } catch (error) {
    if (error?.code === "ENOENT") return defaultExitPolicy();
    const isCorrupt = error instanceof SyntaxError || error?.code === "EXIT_POLICY_CORRUPTED";
    throw Object.assign(
      new Error("读取出口锚定策略文件失败（可能已损坏或无权限），为防止策略降级已拒绝放行。", { cause: error }),
      isCorrupt ? { code: "EXIT_POLICY_CORRUPTED" } : {},
    );
  }
}

async function readPolicyWithRecoveryState(stateDir) {
  try {
    return { policy: await readExitPolicy(stateDir), corrupted: false };
  } catch (error) {
    if (error?.code !== "EXIT_POLICY_CORRUPTED") throw error;
    return { policy: defaultExitPolicy(), corrupted: true };
  }
}

export async function saveExitPolicy(stateDir, input) {
  const normalized = normalizeExitPolicy(input);
  if (!stateDir) return normalized;
  const file = policyFile(stateDir);
  const tmp = `${file}.${randomUUID()}.tmp`;
  await mkdir(stateDir, { recursive: true });
  try {
    await writeFile(tmp, JSON.stringify(normalized, null, 2), { mode: 0o600 });
    await rename(tmp, file);
  } finally {
    await rm(tmp, { force: true }).catch(() => {});
  }
  return normalized;
}

export async function updateExitPolicySettings(stateDir, patch = {}) {
  const allowCorruptRecovery = patch?.clearAnchor === true;
  const { policy: current, corrupted } = allowCorruptRecovery
    ? await readPolicyWithRecoveryState(stateDir)
    : { policy: await readExitPolicy(stateDir), corrupted: false };
  const next = normalizeExitPolicy({
    ...current,
    ...(patch.mode !== undefined ? { mode: patch.mode } : {}),
    ...(patch.autoCircuitBreak !== undefined ? { autoCircuitBreak: patch.autoCircuitBreak } : {}),
    ...(patch.closeBrowserOnBreak !== undefined ? { closeBrowserOnBreak: patch.closeBrowserOnBreak } : {}),
    ...(patch.clearAnchor === true ? { anchor: null, circuitBreak: null } : {}),
  });
  if (next.mode === "static" && next.anchor && !next.anchor.ip) {
    throw new Error("切换到静态出口模式前请清除缺少 IP 的旧锚点或重新确认当前出口。");
  }
  if (corrupted) await backupCorruptedPolicy(stateDir);
  return saveExitPolicy(stateDir, next);
}

export async function confirmExitAnchor(stateDir, exit) {
  const anchor = createAnchorFromExit(exit);
  if (!anchor) throw new Error("缺少有效的出口信息，无法绑定新锚点。");
  if (anchor.ip && isIP(anchor.ip) === 0) {
    throw new Error("出口 IP 格式无效，无法绑定新锚点。");
  }
  const current = await readExitPolicy(stateDir);
  if (current.mode === "static" && !anchor.ip) {
    throw new Error("静态出口模式需要有效的出口 IP，无法绑定新锚点。");
  }
  const next = {
    ...current,
    anchor,
    circuitBreak: null,
  };
  return saveExitPolicy(stateDir, next);
}

export async function ensureExitAnchorBound(stateDir, exit) {
  const current = await readExitPolicy(stateDir);
  const bound = bindAnchorIfEmpty(current, exit);
  if (bound.anchor !== current.anchor) {
    return saveExitPolicy(stateDir, bound);
  }
  return current;
}

export async function recordExitCircuitBreak(stateDir, evaluation) {
  const current = await readExitPolicy(stateDir);
  return saveExitPolicy(stateDir, {
    ...current,
    circuitBreak: {
      active: true,
      triggeredAt: new Date().toISOString(),
      violation: evaluation.violation || "drift",
      reason: evaluation.reason || "检测到出口策略违约，已触发熔断。",
      observedExit: evaluation.current || null,
    },
  });
}

export { evaluateExitPolicy };
