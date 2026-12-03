import { useSettings } from "./settings-context";
import { copyText } from "../lib/clipboard";
import { Icon } from "./Icon";
import { useToast } from "./Toasts";
import { useTotp } from "./useTotp";

function grouped(code: string): string {
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

/** A live one-time code with a shrinking bar and a copy button. */
export function TotpDisplay({ id, compact }: { id: string; compact?: boolean }) {
  const toast = useToast();
  const { settings } = useSettings();
  const { code, period, remaining, error } = useTotp(id);

  if (error) return <span className="muted small">{error}</span>;
  return (
    <div className={compact ? "totp totp-compact" : "totp"}>
      <button
        type="button"
        className="totp-code mono"
        aria-label="Copy one-time code"
        disabled={!code}
        onClick={async () => {
          const ok = await copyText(code, settings.clipboardSeconds);
          if (ok) toast.ok("Code copied.");
          else toast.error("The browser refused clipboard access.");
        }}
      >
        {code ? grouped(code) : "······"}
        <Icon name="copy" size={15} />
      </button>
      <div className="totp-meta">
        <div className="bar" aria-hidden="true">
          <span className={remaining <= 5 ? "bar-low" : undefined} style={{ width: `${(remaining / period) * 100}%` }} />
        </div>
        <span className="muted small">{remaining}s</span>
      </div>
    </div>
  );
}
