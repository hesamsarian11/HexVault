let clearTimer: number | undefined;

export const CLIPBOARD_CLEAR_SECONDS = 30;

/**
 * Copies text and asks the clipboard to forget it after a delay. The browser
 * clipboard is not a secure boundary: clearing replaces whatever is there, and
 * other programs may already have read it.
 */
export async function copyText(text: string, clearAfterSeconds?: number): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    return false;
  }
  window.clearTimeout(clearTimer);
  if (clearAfterSeconds && clearAfterSeconds > 0) {
    clearTimer = window.setTimeout(() => {
      navigator.clipboard.writeText("").catch(() => undefined);
    }, clearAfterSeconds * 1000);
  }
  return true;
}
