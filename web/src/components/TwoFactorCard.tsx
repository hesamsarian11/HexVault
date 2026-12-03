import { useEffect, useState } from "react";
import type { FormEvent } from "react";
import {
  messageOf,
  saveBlob,
  twoFactorBegin,
  twoFactorDisable,
  twoFactorEnable,
  twoFactorInfo,
} from "../api";
import type { TwoFactorInfo, TwoFactorSetup } from "../api";
import { copyText } from "../lib/clipboard";
import { Banner, Field } from "./fields";
import { Icon } from "./Icon";
import { useSettings } from "./settings-context";
import { useToast } from "./Toasts";

function spaced(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

/** Turns the sign-in second step on or off and shows recovery codes once. */
export function TwoFactorCard({ onChanged }: { onChanged: () => void }) {
  const toast = useToast();
  const { settings } = useSettings();
  const [info, setInfo] = useState<TwoFactorInfo | null>(null);
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null);
  const [recovery, setRecovery] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function reload() {
    try {
      setInfo(await twoFactorInfo());
    } catch (err) {
      setError(messageOf(err));
    }
  }

  useEffect(() => {
    void reload();
  }, []);

  async function begin() {
    setBusy(true);
    setError("");
    try {
      setSetup(await twoFactorBegin());
      setCode("");
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  async function confirm(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const result = await twoFactorEnable(code);
      setRecovery(result.recovery_codes);
      setSetup(null);
      setCode("");
      await reload();
      onChanged();
      toast.ok("Two-step verification is on.");
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  async function turnOff(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await twoFactorDisable(code);
      setCode("");
      await reload();
      onChanged();
      toast.ok("Two-step verification is off.");
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  async function copy(text: string, label: string) {
    const ok = await copyText(text, settings.clipboardSeconds);
    if (ok) toast.ok(`${label} copied.`);
    else toast.error("The browser refused clipboard access.");
  }

  function downloadCodes() {
    if (!recovery) return;
    const text = `HexVault recovery codes\nEach code works once. Keep this file offline.\n\n${recovery.join("\n")}\n`;
    saveBlob(new Blob([text], { type: "text/plain" }), "hexvault-recovery-codes.txt");
  }

  return (
    <section className="panel" aria-labelledby="two-factor-title">
      <header className="panel-head">
        <div>
          <h3 id="two-factor-title">Two-step verification</h3>
          <p className="muted">
            Ask for a code from an authenticator app after the password when opening this vault in the browser.
          </p>
        </div>
        {info ? (
          <span className={info.enabled ? "chip chip-ok" : "chip"}>{info.enabled ? "On" : "Off"}</span>
        ) : null}
      </header>

      {error ? <Banner kind="error">{error}</Banner> : null}

      {recovery ? (
        <div className="stack">
          <Banner kind="info">
            Save these recovery codes now. Each works once if you lose your phone, and they are not shown again.
          </Banner>
          <ul className="recovery mono">
            {recovery.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
          <div className="row">
            <button type="button" className="btn btn-soft" onClick={() => void copy(recovery.join("\n"), "Recovery codes")}>
              <Icon name="copy" size={16} /> Copy
            </button>
            <button type="button" className="btn btn-soft" onClick={downloadCodes}>
              <Icon name="download" size={16} /> Download
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setRecovery(null)}>
              I saved them
            </button>
          </div>
        </div>
      ) : setup ? (
        <form className="stack" onSubmit={confirm}>
          <ol className="steps">
            <li>
              In your authenticator app (Proton Authenticator, Aegis, 2FAS, Google Authenticator), add a key by hand.
            </li>
            <li>
              Enter this key:
              <div className="keybox mono">
                <span>{spaced(setup.secret)}</span>
                <button type="button" className="icon-btn" aria-label="Copy key" onClick={() => void copy(setup.secret, "Key")}>
                  <Icon name="copy" size={16} />
                </button>
              </div>
              <span className="muted small">
                Time-based, {setup.digits} digits, {setup.period} seconds, {setup.algorithm}.
              </span>
            </li>
            <li>Type the code the app shows to confirm.</li>
          </ol>
          <details className="more">
            <summary>Setup link for apps that accept one</summary>
            <p className="mono small wrap">{setup.uri}</p>
          </details>
          <Field label="Code from the app">
            {(id) => (
              <input
                id={id}
                className="code-input mono"
                value={code}
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="123 456"
                maxLength={8}
                required
                onChange={(event) => setCode(event.target.value)}
              />
            )}
          </Field>
          <div className="row">
            <button type="submit" className="btn btn-primary" disabled={busy || code.trim().length < 6}>
              {busy ? "Checking…" : "Turn on"}
            </button>
            <button type="button" className="btn btn-quiet" onClick={() => setSetup(null)}>
              Cancel
            </button>
          </div>
        </form>
      ) : info?.enabled ? (
        <form className="stack" onSubmit={turnOff}>
          <p className="muted small">{info.recovery_remaining} recovery codes left.</p>
          <Field label="To turn it off, enter a current code or a recovery code">
            {(id) => (
              <input
                id={id}
                className="code-input mono"
                value={code}
                autoComplete="one-time-code"
                maxLength={12}
                required
                onChange={(event) => setCode(event.target.value)}
              />
            )}
          </Field>
          <div className="row">
            <button type="submit" className="btn btn-danger-soft" disabled={busy || code.trim().length < 6}>
              Turn off
            </button>
          </div>
        </form>
      ) : (
        <div className="row">
          <button type="button" className="btn btn-primary" onClick={() => void begin()} disabled={busy || info === null}>
            Set up
          </button>
        </div>
      )}

      {info ? <p className="muted small scope-note">{info.note}</p> : null}
    </section>
  );
}
