'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { copyText } from '@/detection/local-helper';
import { sameIpAddress } from '@/detection/client-engine';
import {
  accountProfilesAction,
  accountProfilesRequest,
  clashProxiesRequest,
  type AccountProfile,
  type AccountProfilesState,
  type ClashProxiesResponse,
} from '@/detection/anti-ban';
import type {
  ClaudeAccountCheckResult,
  HealthReportResponse,
  LocalClaudeIdentities,
} from '@/detection/session-monitor';
import type { LocaleCode } from '@/i18n/messages';
import { ClaudeAccountCheckSection } from './ClaudeAccountCheckSection';
import { LocalIdentityCard } from './LocalIdentityCard';
import { isDialogBackdropEvent } from './RepairDialog';

export type AccountDialogMode =
  | { kind: 'profile'; profileId: string }
  | { kind: 'create' };

type Props = {
  locale: LocaleCode;
  connected: boolean;
  mode: AccountDialogMode;
  initialState?: AccountProfilesState | null;
  identities?: LocalClaudeIdentities | null;
  accountCheck?: ClaudeAccountCheckResult | null;
  onProfilesChanged?: (state: AccountProfilesState) => void;
  onProfileSwitched?: (state: AccountProfilesState, profile: AccountProfile) => void;
  onAccountCheckUpdated?: (updated: HealthReportResponse) => void;
  onClose: () => void;
};

type VerifiedExitInfo = {
  ip?: string | null;
  countryCode?: string | null;
  city?: string | null;
  org?: string | null;
};

function encodeClashNode(group?: string | null, node?: string | null): string {
  if (!group || !node) return '';
  return JSON.stringify([group, node]);
}

function decodeClashNode(value: string): { clashGroup: string | null; clashNode: string | null } {
  if (!value) return { clashGroup: null, clashNode: null };
  try {
    const parsed = JSON.parse(value);
    if (Array.isArray(parsed) && typeof parsed[0] === 'string' && typeof parsed[1] === 'string') {
      return { clashGroup: parsed[0], clashNode: parsed[1] };
    }
  } catch {
    // Ignore malformed value.
  }
  return { clashGroup: null, clashNode: null };
}

function ClashNodeSelect({
  value,
  onChange,
  clashProxies,
  connected,
  pending,
  loadingProxies,
  zh,
  currentGroup,
  currentNode,
}: {
  value: string;
  onChange: (next: string) => void;
  clashProxies: ClashProxiesResponse | null;
  connected: boolean;
  pending: boolean;
  loadingProxies: boolean;
  zh: boolean;
  currentGroup?: string | null;
  currentNode?: string | null;
}) {
  const groups = clashProxies?.groups ?? [];
  const hasCurrentInList = Boolean(
    currentGroup && currentNode && groups.some((g) => g.name === currentGroup && g.nodes.includes(currentNode)),
  );
  return (
    <select
      className="workspace-proxy-address workspace-clash-select"
      aria-label={zh ? '选择 Clash / VPN 代理节点' : 'Select Clash / VPN proxy node'}
      value={value}
      disabled={!connected || pending || loadingProxies}
      onChange={(event) => onChange(event.target.value)}
    >
      <option value="">
        {loadingProxies
          ? (zh ? '正在读取 Clash 代理节点…' : 'Loading Clash proxy nodes…')
          : groups.length > 0
            ? (zh ? '选择 Clash 代理节点（默认跟随当前）' : 'Select Clash proxy node (follow current)')
            : (zh ? '未读取到代理节点（跟随当前代理）' : 'No Clash nodes found (follow current)')}
      </option>
      {!hasCurrentInList && currentGroup && currentNode && (
        <option value={encodeClashNode(currentGroup, currentNode)}>
          {`${currentGroup} · ${currentNode}`}
        </option>
      )}
      {groups.map((group) => (
        <optgroup key={group.name} label={group.name}>
          {group.nodes.map((node) => (
            <option key={`${group.name}::${node}`} value={encodeClashNode(group.name, node)}>
              {node}{group.now === node ? (zh ? '（当前）' : ' (current)') : ''}
            </option>
          ))}
        </optgroup>
      ))}
    </select>
  );
}

export function AccountProfilesDialog({
  locale,
  connected,
  mode,
  initialState = null,
  identities,
  accountCheck = null,
  onProfilesChanged,
  onProfileSwitched,
  onAccountCheckUpdated,
  onClose,
}: Props) {
  const zh = locale.startsWith('zh');
  const text = (cn: string, en: string) => (zh ? cn : en);
  const dialog = useRef<HTMLDialogElement>(null);
  const backdropPointerDown = useRef(false);
  const onProfilesChangedRef = useRef(onProfilesChanged);
  useEffect(() => {
    onProfilesChangedRef.current = onProfilesChanged;
  }, [onProfilesChanged]);

  const listVersionRef = useRef(0);
  const connEpochRef = useRef(0);
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);
  const initialLoadRef = useRef<Promise<{ ok: boolean; state: AccountProfilesState | null; cancelled?: boolean }> | null>(null);
  const initialLoadFailedRef = useRef(false);
  const pendingRef = useRef(false);
  const [viewMode, setViewMode] = useState<AccountDialogMode>(mode);
  const [state, setState] = useState<AccountProfilesState | null>(initialState);
  const stateRef = useRef(state);
  useEffect(() => {
    stateRef.current = state;
  }, [state]);
  const [clashProxies, setClashProxies] = useState<ClashProxiesResponse | null>(null);
  const [loadingProxies, setLoadingProxies] = useState(false);
  const [nameDraft, setNameDraft] = useState('');
  const [clashSelectionDraft, setClashSelectionDraft] = useState('');
  const [editingProfileId, setEditingProfileId] = useState<string | null>(null);
  const editingProfileIdRef = useRef<string | null>(null);
  const editDirtyRef = useRef({ name: false, clash: false, boundIp: false });
  useEffect(() => {
    editingProfileIdRef.current = editingProfileId;
  }, [editingProfileId]);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editClashSelection, setEditClashSelection] = useState('');
  const [editBoundIp, setEditBoundIp] = useState('');
  const [verifyFirst, setVerifyFirst] = useState(true);
  const [pending, setPending] = useState(false);
  const [statusMessage, setStatusMessage] = useState('');
  const [error, setError] = useState('');
  const [copiedPath, setCopiedPath] = useState(false);
  const copiedTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [exitByProfile, setExitByProfile] = useState<Record<string, VerifiedExitInfo>>({});

  useEffect(() => () => {
    if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
  }, []);

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (!element.open) element.showModal();
    return () => {
      if (element.open) element.close();
      previousFocus?.focus({ preventScroll: true });
    };
  }, []);

  useEffect(() => {
    const epoch = ++connEpochRef.current;
    if (!connected) {
      initialLoadRef.current = null;
      initialLoadFailedRef.current = false;
      return;
    }
    let alive = true;
    initialLoadFailedRef.current = false;
    const version = ++listVersionRef.current;
    const req: Promise<{ ok: boolean; state: AccountProfilesState | null; cancelled?: boolean }> = accountProfilesRequest()
      .then((res) => {
        if (!alive || epoch !== connEpochRef.current) return { ok: false, state: null, cancelled: true };
        if (version !== listVersionRef.current) return { ok: true, state: stateRef.current };
        initialLoadFailedRef.current = false;
        stateRef.current = res;
        setState(res);
        setEditingProfileId((prev) => (prev && res.profiles.some((p) => p.id === prev) ? prev : null));
        if (editingProfileIdRef.current) {
          const refreshed = res.profiles.find((p) => p.id === editingProfileIdRef.current);
          if (refreshed) {
            if (!editDirtyRef.current.name) setEditName(refreshed.name);
            if (!editDirtyRef.current.clash) setEditClashSelection(encodeClashNode(refreshed.clashGroup, refreshed.clashNode));
            if (!editDirtyRef.current.boundIp) setEditBoundIp(refreshed.boundExitIp || '');
          } else {
            editingProfileIdRef.current = null;
          }
        }
        setConfirmDeleteId((prev) => (prev && res.profiles.some((p) => p.id === prev) ? prev : null));
        onProfilesChangedRef.current?.(res);
        setError('');
        return { ok: true, state: res };
      })
      .catch((failure) => {
        if (!alive || epoch !== connEpochRef.current) return { ok: false, state: null, cancelled: true };
        if (version !== listVersionRef.current) return { ok: true, state: stateRef.current };
        initialLoadFailedRef.current = true;
        setError(failure instanceof Error ? failure.message : String(failure));
        return { ok: false, state: null };
      })
      .finally(() => {
        if (initialLoadRef.current === req) initialLoadRef.current = null;
      });
    initialLoadRef.current = req;
    return () => {
      alive = false;
      connEpochRef.current += 1;
      if (initialLoadRef.current === req) initialLoadRef.current = null;
    };
  }, [connected]);

  const loadClashProxies = useCallback(async () => {
    if (!connected) return;
    setLoadingProxies(true);
    try {
      const res = await clashProxiesRequest();
      setClashProxies(res);
    } catch (failure) {
      setClashProxies({
        available: false,
        controller: null,
        groups: [],
        reason: failure instanceof Error ? failure.message : String(failure),
      });
    } finally {
      setLoadingProxies(false);
    }
  }, [connected]);

  useEffect(() => {
    if (!connected) return;
    let alive = true;
    void clashProxiesRequest()
      .then((res) => {
        if (alive) setClashProxies(res);
      })
      .catch((failure) => {
        if (!alive) return;
        setClashProxies({
          available: false,
          controller: null,
          groups: [],
          reason: failure instanceof Error ? failure.message : String(failure),
        });
      });
    return () => {
      alive = false;
    };
  }, [connected]);

  function applyProfilesState(next: AccountProfilesState, expectedEpoch?: number): boolean {
    if (!mountedRef.current || (expectedEpoch !== undefined && expectedEpoch !== connEpochRef.current)) return false;
    initialLoadFailedRef.current = false;
    listVersionRef.current += 1;
    stateRef.current = next;
    setState(next);
    onProfilesChanged?.(next);
    return true;
  }

  async function runAction<T = AccountProfilesState>(payload: Record<string, unknown>, onSuccess?: (res: T, epoch: number) => void | Promise<void>) {
    if (pendingRef.current) return;
    const startEpoch = connEpochRef.current;
    pendingRef.current = true;
    setPending(true);
    setError('');
    setStatusMessage('');
    try {
      const res = await accountProfilesAction<T>(payload);
      if (!mountedRef.current || connEpochRef.current !== startEpoch) return;
      if (onSuccess) await onSuccess(res, startEpoch);
      else applyProfilesState(res as unknown as AccountProfilesState, startEpoch);
    } catch (failure) {
      if (mountedRef.current && connEpochRef.current === startEpoch) {
        setError(failure instanceof Error ? failure.message : String(failure));
      }
    } finally {
      pendingRef.current = false;
      if (mountedRef.current) setPending(false);
    }
  }

  function startEdit(profile: AccountProfile) {
    setConfirmDeleteId(null);
    editDirtyRef.current = { name: false, clash: false, boundIp: false };
    editingProfileIdRef.current = profile.id;
    setEditingProfileId(profile.id);
    setEditName(profile.name);
    setEditClashSelection(encodeClashNode(profile.clashGroup, profile.clashNode));
    setEditBoundIp(profile.boundExitIp || '');
  }

  async function createProfile() {
    if (!nameDraft.trim()) return;
    const { clashGroup, clashNode } = decodeClashNode(clashSelectionDraft);
    await runAction<AccountProfilesState & { created?: AccountProfile }>(
      {
        action: 'create',
        name: nameDraft.trim(),
        clashGroup,
        clashNode,
      },
      (res, startEpoch) => {
        if (!applyProfilesState(res, startEpoch)) return;
        setNameDraft('');
        setClashSelectionDraft('');
        if (res.created) {
          setViewMode({ kind: 'profile', profileId: res.created.id });
          setStatusMessage(
            text(
              `已添加账号「${res.created.name}」。如需使用此账号，请点击上方「切换账号」。`,
              `Added "${res.created.name}". Click "Switch account" above to activate it.`,
            ),
          );
        } else {
          setStatusMessage(text('已添加独立账号配置。', 'Added isolated account profile.'));
        }
      },
    );
  }

  async function saveEdit(id: string) {
    if (!connected || pendingRef.current) return;
    const startEpoch = connEpochRef.current;
    const capturedLoad = initialLoadRef.current;
    const dirty = { ...editDirtyRef.current };
    const draft = { name: editName, clash: editClashSelection, boundIp: editBoundIp };
    pendingRef.current = true;
    setPending(true);
    setError('');
    setStatusMessage('');
    try {
      const loaded = capturedLoad ? await capturedLoad : null;
      if (!mountedRef.current) return;
      if (connEpochRef.current !== startEpoch || (loaded && !loaded.ok) || initialLoadFailedRef.current) {
        setError(
          connEpochRef.current !== startEpoch || loaded?.cancelled
            ? text('连接状态已变化，请确认最新配置后再保存。', 'Connection changed while syncing; review the latest profile and save again.')
            : text('未能同步最新账号配置，请重新打开弹窗后再保存。', 'Failed to sync latest profile settings; reopen and retry.'),
        );
        return;
      }
      if (editingProfileIdRef.current !== id) return;
      const loadedState = loaded?.state ?? stateRef.current;
      const currentProfile = loadedState?.profiles.find((p) => p.id === id) ?? stateRef.current?.profiles.find((p) => p.id === id);
      if (!currentProfile) {
        editingProfileIdRef.current = null;
        setEditingProfileId(null);
        return;
      }
      const nextName = dirty.name ? draft.name.trim() : currentProfile.name;
      const { clashGroup, clashNode } = dirty.clash
        ? decodeClashNode(draft.clash)
        : { clashGroup: currentProfile.clashGroup ?? null, clashNode: currentProfile.clashNode ?? null };
      const nextBoundIp = dirty.boundIp
        ? (draft.boundIp.trim() || null)
        : (currentProfile.boundExitIp ?? null);
      const res = await accountProfilesAction<AccountProfilesState>({
        action: 'update',
        id,
        name: nextName,
        clashGroup,
        clashNode,
        boundExitIp: nextBoundIp,
      });
      if (!applyProfilesState(res, startEpoch)) return;
      editingProfileIdRef.current = null;
      setEditingProfileId(null);
      setExitByProfile((prev) => {
        if (!(id in prev)) return prev;
        const next = { ...prev };
        delete next[id];
        return next;
      });
      setStatusMessage(text('已保存配置修改。', 'Profile updated.'));
    } catch (failure) {
      if (mountedRef.current && connEpochRef.current === startEpoch) {
        setError(failure instanceof Error ? failure.message : String(failure));
      }
    } finally {
      pendingRef.current = false;
      if (mountedRef.current) setPending(false);
    }
  }

  async function bindCurrentExit(profile: AccountProfile) {
    await runAction<AccountProfilesState & { verifiedExit?: VerifiedExitInfo }>({ action: 'bind-current-exit', id: profile.id }, (res, startEpoch) => {
      if (!applyProfilesState(res, startEpoch)) return;
      if (res?.verifiedExit) {
        setExitByProfile((prev) => ({ ...prev, [profile.id]: res.verifiedExit! }));
      }
      const boundIp = res?.verifiedExit?.ip || '—';
      setStatusMessage(text(`已为「${profile.name}」绑定出口 IP：${boundIp}。`, `Bound exit IP ${boundIp} to "${profile.name}".`));
    });
  }

  async function switchProfile(profile: AccountProfile) {
    await runAction<AccountProfilesState & { verifiedExit?: VerifiedExitInfo }>({ action: 'switch', id: profile.id }, (res, startEpoch) => {
      if (!applyProfilesState(res, startEpoch)) return;
      onProfileSwitched?.(res, profile);
      if (res?.verifiedExit) {
        setExitByProfile((prev) => ({ ...prev, [profile.id]: res.verifiedExit! }));
      }
      const nodeHint = profile.clashGroup && profile.clashNode
        ? text(`，并切换代理节点至 ${profile.clashNode}`, `, and switched proxy node to ${profile.clashNode}`)
        : '';
      setStatusMessage(
        profile.boundExitIp
          ? text(`已核验出口 IP（${profile.boundExitIp}）并切换到「${profile.name}」${nodeHint}。`, `Verified exit IP (${profile.boundExitIp}) and switched to "${profile.name}"${nodeHint}.`)
          : text(`已切换到「${profile.name}」${nodeHint}。`, `Switched to "${profile.name}"${nodeHint}.`),
      );
    });
  }

  async function verifyProfileExit(profile: AccountProfile) {
    const { id } = profile;
    const startEpoch = connEpochRef.current;
    const capturedLoad = initialLoadRef.current;
    setExitByProfile((prev) => {
      if (!(id in prev)) return prev;
      const next = { ...prev };
      delete next[id];
      return next;
    });
    await runAction<{ exit?: { primary?: VerifiedExitInfo } }>({ action: 'verify-exit', id }, async (res, actionEpoch) => {
      const loaded = capturedLoad ? await capturedLoad : null;
      if (!mountedRef.current) return;
      if (connEpochRef.current !== startEpoch || actionEpoch !== startEpoch || (loaded && !loaded.ok) || initialLoadFailedRef.current) {
        setError(
          connEpochRef.current !== startEpoch || actionEpoch !== startEpoch || loaded?.cancelled
            ? text('连接状态已变化，请确认最新配置后再核验。', 'Connection changed while syncing; review the latest profile and verify again.')
            : text('未能同步最新账号配置，请重新打开弹窗后再核验。', 'Failed to sync latest profile settings; reopen and retry.'),
        );
        return;
      }
      const loadedState = loaded?.state ?? stateRef.current;
      const latestProfile = loadedState?.profiles.find((p) => p.id === id) ?? stateRef.current?.profiles.find((p) => p.id === id);
      if (!latestProfile) {
        setError(text('该账号配置已不存在，请刷新后重试。', 'This profile no longer exists.'));
        return;
      }
      const primary = res?.exit?.primary;
      if (primary) {
        setExitByProfile((prev) => ({ ...prev, [id]: primary }));
        const boundIp = latestProfile.boundExitIp?.trim();
        const actualIp = primary.ip?.trim();
        if (boundIp && (!actualIp || !sameIpAddress(actualIp, boundIp))) {
          setError(
            text(
              `出口 IP 不一致：绑定 ${boundIp}，当前实测 ${actualIp || '未知'} (${primary.countryCode || '?'})`,
              `Exit IP mismatch: bound ${boundIp}, measured ${actualIp || 'unknown'} (${primary.countryCode || '?'})`,
            ),
          );
          return;
        }
        setStatusMessage(text(`核验成功：${primary.ip || '—'} (${primary.countryCode || '?'})`, `Verified exit: ${primary.ip || '—'} (${primary.countryCode || '?'})`));
      }
    });
  }

  async function launchOAuth(id: string) {
    await runAction<{ verifiedExit?: VerifiedExitInfo }>({ action: 'launch-oauth', id, verifyExitFirst: verifyFirst }, (res) => {
      if (res?.verifiedExit) {
        setExitByProfile((prev) => ({ ...prev, [id]: res.verifiedExit! }));
      }
      setStatusMessage(text('已在无痕模式下打开干净 OAuth 登录窗口。', 'Opened clean incognito OAuth login window.'));
    });
  }

  async function deleteProfile(profile: AccountProfile) {
    if (confirmDeleteId !== profile.id || !state?.profiles.some((p) => p.id === profile.id)) {
      setConfirmDeleteId(null);
      return;
    }
    setConfirmDeleteId(null);
    await runAction({ action: 'delete', id: profile.id }, (res, startEpoch) => {
      if (!applyProfilesState(res, startEpoch)) return;
      onClose();
    });
  }

  const selectedProfile =
    viewMode.kind === 'profile'
      ? (state?.profiles.find((p) => p.id === viewMode.profileId) ??
        state?.profiles.find((p) => p.id === state.activeId) ??
        state?.profiles[0] ??
        null)
      : null;

  const isActive = Boolean(selectedProfile && state && selectedProfile.id === state.activeId);
  const verified = selectedProfile ? exitByProfile[selectedProfile.id] : undefined;
  const primaryLocalAccount = identities?.accounts?.[0] ?? null;
  const profileDisplayTitle = selectedProfile
    ? (selectedProfile.builtin
        ? (primaryLocalAccount?.email || primaryLocalAccount?.displayName || text('账号 1', 'Account 1'))
        : selectedProfile.name)
    : text('账号信息与配置', 'Account Details');

  return (
    <dialog
      ref={dialog}
      className="repair-dialog workspace-settings"
      aria-labelledby="account-profiles-title"
      aria-describedby="account-profiles-description"
      onCancel={(event) => { event.preventDefault(); onClose(); }}
      onPointerDown={(event) => { backdropPointerDown.current = isDialogBackdropEvent(event); }}
      onClick={(event) => { if (backdropPointerDown.current && isDialogBackdropEvent(event)) onClose(); backdropPointerDown.current = false; }}
    >
      <header className="repair-dialog__header">
        <div>
          <h2 id="account-profiles-title">
            {viewMode.kind === 'create'
              ? text('新增账号配置', 'Add Account Profile')
              : profileDisplayTitle}
          </h2>
          <p id="account-profiles-description">
            {viewMode.kind === 'create'
              ? text(
                  '为新账号创建独立的受管浏览器目录、CLAUDE_CONFIG_DIR，并选择对应的 Clash / VPN 代理节点。',
                  'Create an isolated managed browser directory and CLAUDE_CONFIG_DIR, and select a Clash / VPN proxy node.',
                )
              : isActive
                ? text(
                    '当前正在使用此账号配置，可直接执行账号自检、核对本机设备标识或调整绑定节点。',
                    'This profile is active. Run account self-check, inspect local device IDs, or adjust proxy node settings.',
                  )
                : text(
                    '正在查看非当前账号的配置；切换账号后将同步应用其代理节点与隔离目录，并解锁账号自检。',
                    'Viewing an inactive profile. Switch to this account to apply its proxy node/isolation settings and unlock self-check.',
                  )}
          </p>
        </div>
        <button type="button" className="repair-button repair-button--quiet" onClick={onClose} aria-label={text('关闭', 'Close')}>×</button>
      </header>

      <div className="repair-dialog__body workspace-settings__body">
        {statusMessage && <p className="workspace-alert" data-tone="success" role="status">{statusMessage}</p>}
        {error && <p className="workspace-alert" data-tone="error" role="alert">{error}</p>}

        {viewMode.kind === 'create' ? (
          <section className="workspace-settings-group">
            <div className="workspace-settings-group__heading">
              <div>
                <h3>{text('新建独立账号配置', 'Create Isolated Profile')}</h3>
                <p>
                  {text(
                    '选择代理工具中的节点后，切换至该账号时会自动联动切换对应节点。',
                    'Switching to this account automatically switches your Clash / VPN client to the selected node.',
                  )}
                </p>
              </div>
              <button
                type="button"
                className="repair-button repair-button--quiet"
                disabled={!connected || loadingProxies}
                onClick={() => void loadClashProxies()}
              >
                {loadingProxies ? text('读取中…', 'Refreshing…') : text('刷新节点', 'Refresh nodes')}
              </button>
            </div>
            <div className="workspace-proxy-actions" style={{ marginTop: 12 }}>
              <input
                type="text"
                className="workspace-proxy-address"
                aria-label={text('账号名称', 'Account name')}
                placeholder={text('账号名称，如 账号 2（美西住宅）', 'Account name, e.g. Account 2 (US)')}
                value={nameDraft}
                disabled={!connected || pending}
                onChange={(event) => setNameDraft(event.target.value)}
              />
              <ClashNodeSelect
                value={clashSelectionDraft}
                onChange={setClashSelectionDraft}
                clashProxies={clashProxies}
                connected={connected}
                pending={pending}
                loadingProxies={loadingProxies}
                zh={zh}
              />
              <button
                type="button"
                className="repair-button repair-button--primary"
                disabled={!connected || pending || !nameDraft.trim()}
                onClick={() => void createProfile()}
              >
                {pending ? text('添加中…', 'Adding…') : text('添加账号', 'Add account')}
              </button>
            </div>
            {clashProxies && !clashProxies.available && clashProxies.reason && (
              <p className="workspace-meta" style={{ marginTop: 8, marginBottom: 0 }}>
                {clashProxies.reason}
              </p>
            )}
          </section>
        ) : !selectedProfile ? (
          <section className="workspace-settings-group">
            <p className="workspace-meta">
              {connected ? text('正在加载账号配置…', 'Loading profile…') : text('本机服务未连接', 'Local service disconnected')}
            </p>
          </section>
        ) : (
          <>
            {!isActive && (
              <section className="workspace-settings-group workspace-account-switch-banner" role="region" aria-label={text('切换当前账号', 'Switch active account')}>
                <div className="workspace-settings-group__heading">
                  <div>
                    <h3>{text('切换为当前使用账号', 'Switch to This Account')}</h3>
                    <p>
                      {text(
                        `切换后将把「${profileDisplayTitle}」设为当前账号，同步应用其隔离目录${selectedProfile.clashNode ? `与代理节点（${selectedProfile.clashNode}）` : '与出口配置'}，并解锁账号自检。`,
                        `Activating "${profileDisplayTitle}" applies its isolated directories${selectedProfile.clashNode ? ` and proxy node (${selectedProfile.clashNode})` : ' and exit config'} and unlocks self-check.`,
                      )}
                    </p>
                  </div>
                  <button
                    type="button"
                    className="repair-button repair-button--primary"
                    disabled={!connected || pending}
                    aria-busy={pending}
                    onClick={() => void switchProfile(selectedProfile)}
                  >
                    {pending ? text('切换中…', 'Switching…') : text('切换账号', 'Switch account')}
                  </button>
                </div>
              </section>
            )}

            <ClaudeAccountCheckSection
              locale={locale}
              connected={connected}
              accountCheck={isActive ? accountCheck : null}
              lockedReason={
                isActive
                  ? undefined
                  : text(
                      '仅当前已切换使用的账号可执行账号自检；请先点击上方「切换账号」将此账号设为当前账号。',
                      'Account self-check is only available for the active account. Click "Switch account" above first.',
                    )
              }
              headingId="account-dialog-check-heading"
              variant="settings"
              onResult={(updated) => onAccountCheckUpdated?.(updated)}
            />

            <section className="workspace-settings-group">
              <div className="workspace-settings-group__heading">
                <div>
                  <h3>{text('账号隔离与出口配置', 'Profile Isolation & Exit Settings')}</h3>
                  <p>
                    {text(
                      '已绑定代理节点或出口 IP 的账号在切换时会自动同步并核验出口一致，防止误切节点。',
                      'Profiles with a bound proxy node or exit IP sync and verify exit consistency on switch.',
                    )}
                  </p>
                </div>
              </div>

              <dl className="workspace-fields">
                <div>
                  <dt>{text('代理节点', 'Proxy node')}</dt>
                  <dd>
                    <code>
                      {selectedProfile.clashGroup && selectedProfile.clashNode
                        ? `${selectedProfile.clashGroup} · ${selectedProfile.clashNode}`
                        : text('跟随当前代理', 'Follow current proxy')}
                    </code>
                  </dd>
                </div>
                <div>
                  <dt>{text('绑定出口 IP', 'Bound exit IP')}</dt>
                  <dd>
                    <code>{selectedProfile.boundExitIp || text('未绑定（不限制）', 'Unbound')}</code>
                    {selectedProfile.boundExitLabel ? ` (${selectedProfile.boundExitLabel})` : ''}
                  </dd>
                </div>
                {verified && (
                  <div>
                    <dt>{text('实测出口', 'Verified exit')}</dt>
                    <dd>
                      <code>{verified.ip || '—'}</code> ({[verified.countryCode, verified.city, verified.org].filter(Boolean).join(' · ')})
                    </dd>
                  </div>
                )}
              </dl>

              <div style={{ marginTop: 10, display: 'grid', gap: 4 }}>
                <span className="workspace-overview-subcard__label">CLAUDE_CONFIG_DIR</span>
                <div className="workspace-path-copy">
                  <code title={selectedProfile.claudeConfigDir}>{selectedProfile.claudeConfigDir}</code>
                  <button
                    type="button"
                    className="repair-button repair-button--quiet"
                    onClick={() => {
                      void copyText(selectedProfile.claudeConfigDir).then((ok) => {
                        if (!ok) return;
                        setCopiedPath(true);
                        if (copiedTimerRef.current) clearTimeout(copiedTimerRef.current);
                        copiedTimerRef.current = setTimeout(() => {
                          copiedTimerRef.current = null;
                          setCopiedPath(false);
                        }, 1800);
                      });
                    }}
                  >
                    {copiedPath ? text('已复制', 'Copied') : text('复制', 'Copy')}
                  </button>
                </div>
              </div>

              {editingProfileId === selectedProfile.id ? (
                <div className="workspace-proxy-actions" style={{ marginTop: 12 }}>
                  <input
                    type="text"
                    className="workspace-proxy-address"
                    aria-label={text('编辑配置名称', 'Edit profile name')}
                    value={editName}
                    disabled={pending}
                    onChange={(event) => {
                      editDirtyRef.current.name = true;
                      setEditName(event.target.value);
                    }}
                  />
                  <ClashNodeSelect
                    value={editClashSelection}
                    onChange={(next) => {
                      editDirtyRef.current.clash = true;
                      setEditClashSelection(next);
                    }}
                    clashProxies={clashProxies}
                    connected={connected}
                    pending={pending}
                    loadingProxies={loadingProxies}
                    zh={zh}
                    currentGroup={selectedProfile.clashGroup}
                    currentNode={selectedProfile.clashNode}
                  />
                  <input
                    type="text"
                    className="workspace-proxy-address"
                    aria-label={text('编辑绑定出口 IP', 'Edit bound exit IP')}
                    placeholder={text('绑定出口 IP（留空表示解绑）', 'Bound exit IP (empty = unbind)')}
                    value={editBoundIp}
                    disabled={pending}
                    onChange={(event) => {
                      editDirtyRef.current.boundIp = true;
                      setEditBoundIp(event.target.value);
                    }}
                  />
                  <button type="button" className="repair-button repair-button--primary" disabled={!connected || pending} onClick={() => void saveEdit(editingProfileId)}>
                    {text('保存', 'Save')}
                  </button>
                  <button
                    type="button"
                    className="repair-button repair-button--quiet"
                    disabled={pending}
                    onClick={() => {
                      editingProfileIdRef.current = null;
                      setEditingProfileId(null);
                    }}
                  >
                    {text('取消', 'Cancel')}
                  </button>
                </div>
              ) : (
                <>
                  <div className="workspace-proxy-actions" style={{ marginTop: 12, flexWrap: 'wrap' }}>
                    <button type="button" className="repair-button" disabled={!connected || pending} onClick={() => void bindCurrentExit(selectedProfile)}>
                      {selectedProfile.boundExitIp ? text('更新绑定 IP', 'Rebind current IP') : text('绑定当前出口 IP', 'Bind current exit IP')}
                    </button>
                    <button type="button" className="repair-button" disabled={!connected || pending} onClick={() => void verifyProfileExit(selectedProfile)}>
                      {text('核验出口 IP', 'Verify exit IP')}
                    </button>
                    <button type="button" className="repair-button" disabled={!connected || pending} onClick={() => void launchOAuth(selectedProfile.id)}>
                      {text('无痕 OAuth 登录', 'Incognito OAuth login')}
                    </button>
                    <button type="button" className="repair-button repair-button--quiet" disabled={!connected || pending} onClick={() => startEdit(selectedProfile)}>
                      {text('编辑', 'Edit')}
                    </button>
                    {!selectedProfile.builtin && (
                      confirmDeleteId === selectedProfile.id ? (
                        <>
                          <button
                            type="button"
                            className="repair-button repair-button--primary"
                            style={{ background: 'var(--repair-danger, #b91c1c)', borderColor: 'var(--repair-danger, #b91c1c)' }}
                            disabled={pending}
                            onClick={() => void deleteProfile(selectedProfile)}
                          >
                            {text('确认删除', 'Confirm delete')}
                          </button>
                          <button type="button" className="repair-button repair-button--quiet" disabled={pending} onClick={() => setConfirmDeleteId(null)}>
                            {text('取消', 'Cancel')}
                          </button>
                        </>
                      ) : (
                        <button type="button" className="repair-button repair-button--quiet" disabled={!connected || pending} onClick={() => { setEditingProfileId(null); setConfirmDeleteId(selectedProfile.id); }}>
                          {text('删除', 'Delete')}
                        </button>
                      )
                    )}
                  </div>
                  <label className="workspace-monitor" style={{ marginTop: 10, display: 'inline-flex', gap: 8, alignItems: 'center' }}>
                    <input type="checkbox" style={{ accentColor: 'var(--repair-accent, #a64c2c)' }} checked={verifyFirst} onChange={(event) => setVerifyFirst(event.target.checked)} />
                    <span>{text('无痕 OAuth 打开前先核验该配置出口 IP', 'Verify profile exit IP before launching incognito OAuth')}</span>
                  </label>
                </>
              )}
            </section>

            {connected && (
              <section className="workspace-settings-group" aria-labelledby="account-dialog-identity-heading">
                {isActive ? (
                  <LocalIdentityCard
                    identities={identities}
                    locale={locale}
                    headingId="account-dialog-identity-heading"
                    embedded
                    collapsibleDevices
                  />
                ) : (
                  <div className="workspace-identity-section workspace-identity-section--embedded">
                    <div className="workspace-section-heading">
                      <div className="workspace-identity-head">
                        <h3 id="account-dialog-identity-heading">
                          {text('本机账号与发送给 Claude 的设备标识', 'Local Claude Accounts & Outbound Device IDs')}
                        </h3>
                      </div>
                    </div>
                    <p className="workspace-meta" style={{ margin: 0 }}>
                      {text(
                        '切换为当前账号后，将实时展示该账号环境下的本机 Claude 账号与外发设备标识。',
                        'Switch to this account to inspect its live local Claude account and outbound device identifiers.',
                      )}
                    </p>
                  </div>
                )}
              </section>
            )}
          </>
        )}
      </div>
    </dialog>
  );
}
