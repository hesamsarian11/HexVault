export interface Settings {
  /** Minutes of inactivity before the vault locks. Never longer than the server allows. */
  autoLockMinutes: number;
  /** Seconds before a copied secret is cleared from the clipboard. 0 keeps it. */
  clipboardSeconds: number;
  /** Lock as soon as the tab has been hidden for this many minutes. 0 turns it off. */
  lockWhenHiddenMinutes: number;
}

const KEY = "hexvault.settings";

export const DEFAULT_SETTINGS: Settings = {
  autoLockMinutes: 15,
  clipboardSeconds: 30,
  lockWhenHiddenMinutes: 5,
};

export function loadSettings(): Settings {
  try {
    const raw = localStorage.getItem(KEY);
    if (!raw) return { ...DEFAULT_SETTINGS };
    const parsed = JSON.parse(raw) as Partial<Settings>;
    return {
      autoLockMinutes: clamp(parsed.autoLockMinutes, 1, 120, DEFAULT_SETTINGS.autoLockMinutes),
      clipboardSeconds: clamp(parsed.clipboardSeconds, 0, 300, DEFAULT_SETTINGS.clipboardSeconds),
      lockWhenHiddenMinutes: clamp(parsed.lockWhenHiddenMinutes, 0, 120, DEFAULT_SETTINGS.lockWhenHiddenMinutes),
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(settings: Settings): void {
  try {
    localStorage.setItem(KEY, JSON.stringify(settings));
  } catch {
    /* ignore */
  }
}

function clamp(value: unknown, min: number, max: number, fallback: number): number {
  if (typeof value !== "number" || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}
