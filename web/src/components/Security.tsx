import { useState } from "react";
import type { FormEvent } from "react";
import { changeVaultPassword, messageOf, renameVault, runDoctor } from "../api";
import type { DoctorReport, KdfChoice, StatusReport } from "../api";
import { byteLength, formatBytes, plural } from "../lib/format";
import { Banner, Field, KdfSelect, SecretInput, StrengthMeter } from "./fields";
import { Icon } from "./Icon";
import { useToast } from "./Toasts";
import { TwoFactorCard } from "./TwoFactorCard";

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div className="stat">
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

export function Security({ status, onChanged }: { status: StatusReport; onChanged: () => void }) {
  const toast = useToast();
  const [report, setReport] = useState<DoctorReport | null>(null);
  const [verified, setVerified] = useState(false);
  const [checking, setChecking] = useState(false);
  const [label, setLabel] = useState(status.label ?? "");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [kdf, setKdf] = useState<KdfChoice>("standard");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function check(verify: boolean) {
    setChecking(true);
    setError("");
    try {
      setReport(await runDoctor(verify));
      setVerified(verify);
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setChecking(false);
    }
  }

  async function saveLabel(event: FormEvent) {
    event.preventDefault();
    setError("");
    try {
      await renameVault(label.trim());
      onChanged();
      toast.ok("Vault name updated.");
    } catch (err) {
      setError(messageOf(err));
    }
  }

  async function changePassword(event: FormEvent) {
    event.preventDefault();
    setError("");
    if (next !== confirm) {
      setError("The two passwords do not match.");
      return;
    }
    setBusy(true);
    try {
      await changeVaultPassword(next, kdf);
      setNext("");
      setConfirm("");
      onChanged();
      toast.ok("Password changed. The old password no longer opens this vault.");
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  const healthy =
    report !== null &&
    report.header_ok &&
    report.missing_chunks === 0 &&
    report.hash_mismatches === 0 &&
    report.orphan_dirs === 0 &&
    report.issues.length === 0;

  return (
    <section className="tool">
      <header className="tool-head">
        <h2>Security</h2>
        <p className="muted">How this vault is protected, and what it cannot do for you.</p>
      </header>
      {error ? <Banner kind="error">{error}</Banner> : null}

      <TwoFactorCard onChanged={onChanged} />

      <section className="panel">
        <header className="panel-head">
          <div>
            <h3>Encryption</h3>
            <p className="muted">These values are public. They sit in the vault header.</p>
          </div>
          <span className="chip chip-ok">
            <Icon name="shield" size={14} /> Encrypted at rest
          </span>
        </header>
        <dl className="stats">
          <Stat label="Key derivation" value={`${status.kdf_alg} ${status.kdf_version}`} />
          <Stat label="Memory" value={formatBytes(status.m_cost_kib * 1024)} />
          <Stat label="Passes · lanes" value={`${status.t_cost} · ${status.p_cost}`} />
          <Stat label="Chunk size" value={formatBytes(status.chunk_size)} />
          <Stat label="Format" value={`version ${status.format_version}`} />
          <Stat label="Unlock slots" value={status.slot_kinds.join(", ") || "password"} />
        </dl>
        <p className="muted small mono wrap">Vault id {status.vault_id}</p>
      </section>

      <section className="panel stack">
        <header className="panel-head">
          <div>
            <h3>Integrity check</h3>
            <p className="muted">
              The quick check looks at structure. The full check decrypts every object and compares its SHA-256.
            </p>
          </div>
        </header>
        <div className="row">
          <button type="button" className="btn btn-soft" disabled={checking} onClick={() => void check(false)}>
            Quick check
          </button>
          <button type="button" className="btn btn-primary" disabled={checking} onClick={() => void check(true)}>
            {checking ? "Checking…" : "Decrypt and verify"}
          </button>
        </div>
        {report ? (
          <div className={healthy ? "result result-ok" : "result result-bad"} role="status">
            <strong>
              <Icon name={healthy ? "check" : "alert"} size={16} />{" "}
              {healthy ? (verified ? "Every object verified" : "Structure looks fine") : "Problems found"}
            </strong>
            <ul>
              <li>{plural(report.object_count, "object")}</li>
              <li>Header {report.header_ok ? "readable" : "damaged"}</li>
              <li>{plural(report.missing_chunks, "missing chunk")}</li>
              <li>{plural(report.hash_mismatches, "hash mismatch", "hash mismatches")}</li>
              <li>{plural(report.orphan_dirs, "leftover folder")}</li>
              {report.issues.map((issue) => (
                <li key={issue}>{issue}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </section>

      <form className="panel stack" onSubmit={changePassword}>
        <header className="panel-head">
          <div>
            <h3>Change password</h3>
            <p className="muted">There is no recovery. Choose one you will not lose.</p>
          </div>
        </header>
        <Field label="New password">
          {(id) => <SecretInput id={id} value={next} onChange={setNext} autoComplete="new-password" required minLength={10} />}
        </Field>
        <StrengthMeter password={next} />
        <Field label="Repeat new password">
          {(id) => <SecretInput id={id} value={confirm} onChange={setConfirm} autoComplete="new-password" required minLength={10} />}
        </Field>
        <KdfSelect value={kdf} onChange={setKdf} />
        <div className="row">
          <button className="btn btn-primary" type="submit" disabled={busy || byteLength(next) < 10 || !confirm}>
            {busy ? "Re-sealing key…" : "Change password"}
          </button>
        </div>
      </form>

      <form className="panel stack" onSubmit={saveLabel}>
        <header className="panel-head">
          <div>
            <h3>Vault name</h3>
            <p className="muted">Shown in the sidebar. Stored inside the encrypted catalog.</p>
          </div>
        </header>
        <Field label="Display name">
          {(id) => <input id={id} value={label} maxLength={128} onChange={(event) => setLabel(event.target.value)} />}
        </Field>
        <div className="row">
          <button className="btn btn-soft" type="submit" disabled={label.trim() === (status.label ?? "")}>
            Save name
          </button>
        </div>
      </form>

      <section className="panel">
        <header className="panel-head">
          <div>
            <h3>Limits you should know</h3>
          </div>
        </header>
        <ul className="limits">
          {status.limitations.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>
    </section>
  );
}
