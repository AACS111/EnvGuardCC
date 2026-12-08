// 统一检测网页标签页与 Tauri 桌面窗口（含隐藏到托盘、最小化）的可见性状态。
// Windows WebView2 在 window.hide() 后 document.hidden 常仍为 false，
// 因此需结合桌面宿主注入的 __ENVGUARD_WINDOW_HIDDEN__ 与 envguardcc:visibility 事件。

type VisibilityGlobal = typeof globalThis & {
  __ENVGUARD_WINDOW_HIDDEN__?: boolean;
};

export function isAppWindowHidden(): boolean {
  if (typeof document !== 'undefined' && document.hidden) return true;
  if (typeof globalThis !== 'undefined' && (globalThis as VisibilityGlobal).__ENVGUARD_WINDOW_HIDDEN__ === true) {
    return true;
  }
  return false;
}

export function subscribeAppVisibility(listener: () => void): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return () => {};
  }
  document.addEventListener('visibilitychange', listener);
  window.addEventListener('envguardcc:visibility', listener);
  return () => {
    document.removeEventListener('visibilitychange', listener);
    window.removeEventListener('envguardcc:visibility', listener);
  };
}
