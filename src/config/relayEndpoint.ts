// Centralized Relay & Standalone APK Origin Resolution.
// - In browser / web deployment: uses same-origin HTTP/WS relay automatically.
// - Inside an installed Capacitor Android APK (https://localhost):
//   Runs 100% standalone via Serverless Global MQTT-WSS Mesh + WebRTC P2P
//   with ZERO reliance on any ephemeral AI Studio preview server.
// - Users or builds may optionally supply a self-hosted relay server URL
//   via VITE_SHUSH_RELAY_URL or Settings -> Device & Storage.

const CUSTOM_RELAY_STORAGE_KEY = 'shush_custom_relay_origin_v1';

const ENV_RELAY_ORIGIN =
  ((import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_SHUSH_RELAY_URL)
    ?.trim()
    .replace(/\/+$/, '') || '';

export function normalizeRelayOriginInput(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  if (!trimmed) return '';
  try {
    const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
    const parsed = new URL(withScheme);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return '';
    return parsed.origin;
  } catch {
    return '';
  }
}

export function getCustomRelayOrigin(): string {
  if (typeof window !== 'undefined' && typeof localStorage !== 'undefined') {
    try {
      const saved = localStorage.getItem(CUSTOM_RELAY_STORAGE_KEY) || '';
      const normalized = normalizeRelayOriginInput(saved);
      if (normalized) return normalized;
    } catch {
      // Ignore storage failures
    }
  }
  return normalizeRelayOriginInput(ENV_RELAY_ORIGIN);
}

export function setCustomRelayOrigin(rawUrl: string): string {
  const normalized = normalizeRelayOriginInput(rawUrl);
  if (typeof window !== 'undefined' && typeof localStorage !== 'undefined') {
    try {
      if (normalized) {
        localStorage.setItem(CUSTOM_RELAY_STORAGE_KEY, normalized);
      } else {
        localStorage.removeItem(CUSTOM_RELAY_STORAGE_KEY);
      }
    } catch {
      // Ignore storage failures
    }
  }
  return normalized;
}

export function isNativeCapacitorRuntime(): boolean {
  if (typeof window === 'undefined') return false;
  const win = window as unknown as {
    Capacitor?: { isNativePlatform?: () => boolean };
    ShushAndroid?: unknown;
  };
  if (win.ShushAndroid) return true;
  if (win.Capacitor?.isNativePlatform?.()) return true;
  const { protocol, hostname, port } = window.location;
  if (protocol === 'capacitor:' || protocol === 'file:') return true;
  // Capacitor Android WebView serves bundled dist assets on https://localhost (no dev port)
  if (
    (hostname === 'localhost' || hostname === '127.0.0.1') &&
    !port &&
    typeof navigator !== 'undefined' &&
    (/; wv\)/i.test(navigator.userAgent) || /Android/i.test(navigator.userAgent))
  ) {
    return true;
  }
  return false;
}

export function hasHttpRelayAvailable(): boolean {
  if (typeof window === 'undefined') return Boolean(ENV_RELAY_ORIGIN);
  if (isNativeCapacitorRuntime()) {
    return Boolean(getCustomRelayOrigin());
  }
  return true;
}

export function getRelayHttpOrigin(): string {
  const custom = getCustomRelayOrigin();
  if (typeof window === 'undefined') return custom;
  if (isNativeCapacitorRuntime()) return custom;
  return custom || window.location.origin;
}

export function apiUrl(path: string): string {
  const normalized = path.startsWith('/') ? path : `/${path}`;
  if (typeof window === 'undefined') {
    return ENV_RELAY_ORIGIN ? `${ENV_RELAY_ORIGIN}${normalized}` : normalized;
  }
  const custom = getCustomRelayOrigin();
  if (isNativeCapacitorRuntime()) {
    return custom ? `${custom}${normalized}` : '';
  }
  return custom ? `${custom}${normalized}` : normalized;
}

export function getRelayWsUrl(): string {
  const origin = getRelayHttpOrigin();
  if (!origin) return '';
  const wsOrigin = origin.replace(/^https:/i, 'wss:').replace(/^http:/i, 'ws:');
  return `${wsOrigin}/ws`;
}

export function getPublicShareOrigin(): string {
  const custom = getCustomRelayOrigin();
  if (typeof window === 'undefined') return custom || 'shush://app';
  if (isNativeCapacitorRuntime()) {
    // Deep-link scheme inside standalone APKs launches the app directly without any preview server
    return custom || 'shush://app';
  }
  return custom || window.location.origin;
}

// Bridge to native Android MainActivity helper (when running inside the APK)
export interface ShushAndroidBridge {
  requestAllPermissions?: () => void;
  getPermissionStates?: () => string;
  isOnline?: () => boolean;
  consumePendingShare?: () => string;
  consumePendingDeepLink?: () => string;
  setSystemBarTheme?: (bgHex: string, isDark: boolean) => void;
  setPrivacyScreenEnabled?: (enabled: boolean) => void;
  getSecurityCapabilities?: () => string;
  enrollBiometricUnlock?: (
    requestId: string,
    secretToSeal: string,
    title: string,
    subtitle: string,
    preferredType: string
  ) => void;
  authenticateBiometricUnlock?: (
    requestId: string,
    title: string,
    subtitle: string,
    preferredType: string,
    allowDeviceFallback: boolean
  ) => void;
  verifyDeviceIdentity?: (
    requestId: string,
    title: string,
    subtitle: string,
    preferredType: string
  ) => void;
  syncBiometricSecret?: (newSecret: string) => boolean;
  clearBiometricKey?: () => void;
  openDeviceSecuritySettings?: () => void;
  fetchTenorMedia?: (
    requestId: string,
    kind: 'gifs' | 'stickers',
    mode: 'trending' | 'search',
    query: string
  ) => void;
  translateText?: (requestId: string, text: string, targetLang: string, sourceLang: string) => void;
  pickAndAuthGoogleDriveAccount?: (requestId: string, preferredEmail: string, scope: string) => void;
  getLinkedGoogleAccountEmail?: () => string;
  signOutGoogleDriveAccount?: (token: string) => void;
  minimizeApp?: () => void;
  startKeepAliveService?: (rendezvousId: string) => void;
  stopKeepAliveService?: () => void;
  clearNotifications?: () => void;
  setCallAudioMode?: (inCall: boolean, speakerOn: boolean) => void;
  saveFileToDownloads?: (dataUrl: string, fileName: string, mimeType: string) => boolean;
  beginNativeFileSave?: (transferId: string, fileName: string, mimeType: string) => boolean;
  appendNativeFileChunk?: (transferId: string, base64Chunk: string) => boolean;
  finishNativeFileSave?: (transferId: string) => boolean;
  abortNativeFileSave?: (transferId: string) => void;
  beginNativeTempOpen?: (transferId: string, fileName: string, mimeType: string) => boolean;
  appendNativeTempChunk?: (transferId: string, base64Chunk: string) => boolean;
  finishNativeTempOpen?: (transferId: string, mimeType: string) => boolean;
  abortNativeTempOpen?: (transferId: string) => void;
  updateFileTransferNotification?: (
    transferId: string,
    fileName: string,
    progressPct: number,
    totalSizeLabel: string,
    active: boolean
  ) => void;
  // Native Android integrations: notification privacy/quiet hours, quick-reply, media share, shortcuts, icon disguise
  syncNotificationPrefs?: (prefsJson: string) => void;
  pinContactShortcut?: (
    contactId: string,
    displayName: string,
    handle: string,
    avatarBase64?: string
  ) => boolean;
  setAppIconDisguise?: (disguiseId: string) => boolean;
  consumePendingSharePayload?: () => string;
  consumePendingNotificationAction?: () => string;
  copyToClipboard?: (text: string) => boolean;
  openExternalUrl?: (rawUrl: string) => boolean;
}

export function getShushAndroidBridge(): ShushAndroidBridge | null {
  if (typeof window === 'undefined') return null;
  const bridge = (window as unknown as { ShushAndroid?: ShushAndroidBridge }).ShushAndroid;
  return bridge || null;
}

export async function copyTextSafely(text: string): Promise<boolean> {
  const bridge = getShushAndroidBridge();
  if (bridge?.copyToClipboard) {
    try {
      if (bridge.copyToClipboard(text)) return true;
    } catch {
      // Fall through to browser clipboard APIs
    }
  }
  if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand copy fallback on WebView
    }
  }
  if (text && typeof document !== 'undefined' && document.body) {
    try {
      const ta = document.createElement('textarea');
      ta.value = text;
      ta.setAttribute('readonly', '');
      ta.style.position = 'fixed';
      ta.style.left = '-9999px';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand('copy');
      document.body.removeChild(ta);
      if (ok) return true;
    } catch {
      // Ignore execCommand failure
    }
  }
  return false;
}

export function openExternalUrlSafely(rawUrl: string): void {
  const clean = rawUrl.trim();
  if (!clean) return;
  const normalized = /^https?:\/\//i.test(clean) ? clean : `https://${clean}`;
  const bridge = getShushAndroidBridge();
  if (bridge?.openExternalUrl) {
    try {
      if (bridge.openExternalUrl(normalized)) return;
    } catch {
      // Fall through to window.open
    }
  }
  if (typeof window !== 'undefined') {
    window.open(normalized, '_blank', 'noopener,noreferrer');
  }
}
