import { useState } from "react";
import type { ReactNode } from "react";
import { currentTheme, setTheme } from "../lib/theme";
import type { Theme } from "../lib/theme";
import { useSettings } from "./settings-context";

function Row({ title, detail, children }: { title: string; detail: string; children: ReactNode }) {
  return (
    <div className="setting-row">
      <div>
        <strong>{title}</strong>
        <p className="muted small">{detail}</p>
      </div>
      {children}
    </div>
  );
}

export function SettingsPanel({ serverMinutes }: { serverMinutes: number }) {
  const { settings, update } = useSettings();
  const [theme, setCurrent] = useState<Theme>(currentTheme());
  const maxLock = Math.max(1, serverMinutes);

  return (
    <section className="tool">
      <header className="tool-head">
        <h2>Settings</h2>
        <p className="muted">Stored in this browser only. Nothing here is a secret.</p>
      </header>
      <section className="panel">
        <Row title="Appearance" detail="Dark or light.">
          <div className="segmented" role="group" aria-label="Theme">
            {(["dark", "light"] as const).map((value) => (
              <button
                key={value}
                type="button"
                aria-pressed={theme === value}
                onClick={() => {
                  setTheme(value);
                  setCurrent(value);
                }}
              >
                {value === "dark" ? "Dark" : "Light"}
              </button>
            ))}
          </div>
        </Row>
        <Row
          title="Lock after inactivity"
          detail={`Minutes without a click or key press. The server allows up to ${maxLock}.`}
        >
          <select
            value={Math.min(settings.autoLockMinutes, maxLock)}
            onChange={(event) => update({ autoLockMinutes: Number(event.target.value) })}
          >
            {[1, 2, 5, 10, 15, 30, 60]
              .filter((minutes) => minutes <= maxLock)
              .map((minutes) => (
                <option key={minutes} value={minutes}>
                  {minutes} min
                </option>
              ))}
          </select>
        </Row>
        <Row title="Lock when the tab is hidden" detail="Locks if you switch away for this long.">
          <select
            value={settings.lockWhenHiddenMinutes}
            onChange={(event) => update({ lockWhenHiddenMinutes: Number(event.target.value) })}
          >
            <option value={0}>Never</option>
            {[1, 2, 5, 10, 30].map((minutes) => (
              <option key={minutes} value={minutes}>
                {minutes} min
              </option>
            ))}
          </select>
        </Row>
        <Row title="Clear copied secrets" detail="The clipboard is overwritten after this delay. Other programs may already have read it.">
          <select
            value={settings.clipboardSeconds}
            onChange={(event) => update({ clipboardSeconds: Number(event.target.value) })}
          >
            <option value={0}>Never</option>
            {[10, 20, 30, 60, 120].map((seconds) => (
              <option key={seconds} value={seconds}>
                {seconds} s
              </option>
            ))}
          </select>
        </Row>
      </section>
    </section>
  );
}
