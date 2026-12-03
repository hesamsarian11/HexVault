import { useState } from "react";
import type { FormEvent } from "react";
import {
  VaultApiError,
  createVault,
  listVaults,
  lock,
  messageOf,
  status,
  unlock,
  verifySecondStep,
} from "../api";
import type { KdfChoice, StatusReport } from "../api";
import { byteLength } from "../lib/format";
import { Banner, Field, KdfSelect, SecretInput, StrengthMeter } from "./fields";
import { Logo } from "./Logo";
import { ThemeToggle } from "./ThemeToggle";

interface GateProps {
  vaults: string[];
  notice: string;
  onVaultsChanged: (names: string[]) => void;
  onOpened: (report: StatusReport, ttlSeconds: number) => void;
}

const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,39}$/;

export function Gate({ vaults, notice, onVaultsChanged, onOpened }: GateProps) {
  const hasVaults = vaults.length > 0;
  const [mode, setMode] = useState<"unlock" | "create">(hasVaults ? "unlock" : "create");
  const [stage, setStage] = useState<"form" | "second">("form");
  const [ttl, setTtl] = useState(900);
  const [vault, setVault] = useState(vaults[0] ?? "personal");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("personal");
  const [label, setLabel] = useState("Personal");
  const [confirm, setConfirm] = useState("");
  const [kdf, setKdf] = useState<KdfChoice>("standard");
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function openWorkspace(ttlSeconds: number) {
    onOpened(await status(), ttlSeconds);
  }

  async function finish(vaultName: string, secret: string) {
    const session = await unlock(vaultName, secret);
    setPassword("");
    setConfirm("");
    if (session.two_factor_required) {
      setTtl(session.ttl_secs);
      setCode("");
      setStage("second");
      return;
    }
    await openWorkspace(session.ttl_secs);
  }

  async function onUnlock(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await finish(vault, password);
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  async function onCreate(event: FormEvent) {
    event.preventDefault();
    setError("");
    if (!NAME_PATTERN.test(name)) {
      setError("The folder name may use lowercase letters, digits, and dashes, and must start with a letter or digit.");
      return;
    }
    if (password !== confirm) {
      setError("The two passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await createVault({ name, password, label: label.trim(), kdf });
      onVaultsChanged(await listVaults());
      await finish(name, password);
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  async function onVerify(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      await verifySecondStep(code);
      setCode("");
      await openWorkspace(ttl);
    } catch (err) {
      setError(messageOf(err));
      if (err instanceof VaultApiError && err.status === 401) setStage("form");
    } finally {
      setBusy(false);
    }
  }

  async function cancelSecondStep() {
    await lock();
    setStage("form");
    setCode("");
    setError("");
  }

  const tooShort = password.length > 0 && byteLength(password) < 10;

  return (
    <div className="gate">
      <div className="gate-top">
        <ThemeToggle />
      </div>
      <main className="gate-card">
        <div className="gate-brand">
          <Logo size={40} />
          <div>
            <h1>HexVault</h1>
            <p className="muted">Your private, encrypted vault.</p>
          </div>
        </div>

        {notice ? <Banner kind="info">{notice}</Banner> : null}
        {error ? <Banner kind="error">{error}</Banner> : null}

        {stage === "second" ? (
          <form className="stack" onSubmit={onVerify}>
            <div>
              <h2>Two-step verification</h2>
              <p className="muted">
                {useRecovery
                  ? "Enter one of your recovery codes. Each one works once."
                  : "Enter the 6-digit code from your authenticator app."}
              </p>
            </div>
            <Field label={useRecovery ? "Recovery code" : "Authenticator code"}>
              {(id) => (
                <input
                  id={id}
                  className="code-input mono"
                  value={code}
                  autoFocus
                  required
                  autoComplete="one-time-code"
                  inputMode={useRecovery ? "text" : "numeric"}
                  placeholder={useRecovery ? "xxxx-xxxx" : "123 456"}
                  maxLength={useRecovery ? 12 : 8}
                  spellCheck={false}
                  onChange={(event) => setCode(event.target.value)}
                />
              )}
            </Field>
            <button className="btn btn-primary btn-block" type="submit" disabled={busy || code.trim().length < 6}>
              {busy ? "Checking…" : "Verify and open"}
            </button>
            <div className="row-between">
              <button
                type="button"
                className="link-btn"
                onClick={() => {
                  setUseRecovery((value) => !value);
                  setCode("");
                }}
              >
                {useRecovery ? "Use the authenticator app" : "Use a recovery code"}
              </button>
              <button type="button" className="link-btn muted-link" onClick={() => void cancelSecondStep()}>
                Cancel
              </button>
            </div>
          </form>
        ) : mode === "unlock" ? (
          <form className="stack" onSubmit={onUnlock}>
            {vaults.length > 1 ? (
              <Field label="Vault">
                {(id) => (
                  <select id={id} value={vault} onChange={(event) => setVault(event.target.value)}>
                    {vaults.map((item) => (
                      <option key={item} value={item}>
                        {item}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
            ) : null}
            <Field label="Password">
              {(id) => (
                <SecretInput
                  id={id}
                  value={password}
                  onChange={setPassword}
                  autoComplete="current-password"
                  required
                />
              )}
            </Field>
            <button className="btn btn-primary btn-block" type="submit" disabled={busy || !password}>
              {busy ? "Unlocking…" : "Unlock"}
            </button>
            <button
              type="button"
              className="link-btn muted-link center"
              onClick={() => {
                setMode("create");
                setError("");
              }}
            >
              Create another vault
            </button>
          </form>
        ) : (
          <form className="stack" onSubmit={onCreate}>
            <div className="grid-2">
              <Field label="Display name">
                {(id) => (
                  <input id={id} value={label} maxLength={128} onChange={(event) => setLabel(event.target.value)} />
                )}
              </Field>
              <Field label="Folder name" hint="Lowercase letters, digits, dashes.">
                {(id) => (
                  <input
                    id={id}
                    value={name}
                    required
                    maxLength={40}
                    spellCheck={false}
                    onChange={(event) => setName(event.target.value.toLowerCase())}
                  />
                )}
              </Field>
            </div>
            <Field
              label="Password"
              hint={tooShort ? "Use at least 10 bytes." : "At least 10 bytes. There is no way to recover it."}
            >
              {(id) => (
                <SecretInput
                  id={id}
                  value={password}
                  onChange={setPassword}
                  autoComplete="new-password"
                  required
                  minLength={10}
                />
              )}
            </Field>
            <StrengthMeter password={password} />
            <Field label="Repeat password">
              {(id) => (
                <SecretInput
                  id={id}
                  value={confirm}
                  onChange={setConfirm}
                  autoComplete="new-password"
                  required
                  minLength={10}
                />
              )}
            </Field>
            <KdfSelect value={kdf} onChange={setKdf} />
            <button
              className="btn btn-primary btn-block"
              type="submit"
              disabled={busy || byteLength(password) < 10 || !confirm}
            >
              {busy ? "Creating…" : "Create vault"}
            </button>
            {hasVaults ? (
              <button
                type="button"
                className="link-btn muted-link center"
                onClick={() => {
                  setMode("unlock");
                  setError("");
                }}
              >
                Use an existing vault
              </button>
            ) : null}
          </form>
        )}
        <p className="gate-foot muted">
          The browser never holds your key. It only talks to HexVault running on this machine.
        </p>
      </main>
    </div>
  );
}
