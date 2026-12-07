import { randomUUID } from "node:crypto";
import { mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  bindAnchorIfEmpty,
  createAnchorFromExit,
  defaultExitPolicy,
  evaluateExitPolicy,
  normalizeExitPolicy,
} from "../src/detection/exit-policy.mjs";

const policyFile = (stateDir) => path.join(stateDir, "exit-policy.json");

export async function readExitPolicy(stateDir) {
  if (!stateDir) return defaultExitPolicy();
  try {
    const raw = JSON.parse(await readFile(policyFile(stateDir), "utf8"));
    return normalizeExitPolicy(raw);
  } catch (error) {
    if (error?.code === "ENOENT") return defaultExitPolicy();
    return defaultExitPolicy();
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
  const current = await readExitPolicy(stateDir);
  const next = normalizeExitPolicy({
    ...current,
    ...(patch.mode !== undefined ? { mode: patch.mode } : {}),
    ...(patch.autoCircuitBreak !== undefined ? { autoCircuitBreak: patch.autoCircuitBreak } : {}),
    ...(patch.closeBrowserOnBreak !== undefined ? { closeBrowserOnBreak: patch.closeBrowserOnBreak } : {}),
    ...(patch.clearAnchor === true ? { anchor: null, circuitBreak: null } : {}),
  });
  return saveExitPolicy(stateDir, next);
}

export async function confirmExitAnchor(stateDir, exit) {
  const current = await readExitPolicy(stateDir);
  const anchor = createAnchorFromExit(exit);
  if (!anchor) throw new Error("缺少有效的出口信息，无法绑定新锚点。");
  return saveExitPolicy(stateDir, {
    ...current,
    anchor,
    circuitBreak: null,
  });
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
