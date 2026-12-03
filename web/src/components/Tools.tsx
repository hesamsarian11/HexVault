import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import { exportPackage, generatePassword, importPackage, messageOf, saveBlob } from "../api";
import type { KdfChoice } from "../api";
import { copyText } from "../lib/clipboard";
import { byteLength, formatBytes, plural } from "../lib/format";
import { Banner, Field, KdfSelect, SecretInput, StrengthMeter } from "./fields";
import { Icon } from "./Icon";
import { useSettings } from "./settings-context";
import { useToast } from "./Toasts";

export function Generator({ onSave }: { onSave: (password: string) => void }) {
  const toast = useToast();
  const { settings } = useSettings();
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function generate(nextLength = length, nextSymbols = symbols) {
    setBusy(true);
    setError("");
    try {
      setValue((await generatePassword(nextLength, nextSymbols)).password);
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    void generate();
    // Generate once when the tool opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <section className="tool">
      <header className="tool-head">
        <h2>Password generator</h2>
        <p className="muted">Characters come from the operating system random source inside the HexVault process, not from the browser.</p>
      </header>
      {error ? <Banner kind="error">{error}</Banner> : null}
      <div className="generated" aria-live="polite">
        <output className="generated-value mono">{value || "…"}</output>
        <div className="generated-actions">
          <button
            type="button"
            className="icon-btn"
            aria-label="Generate another"
            disabled={busy}
            onClick={() => void generate()}
          >
            <Icon name="refresh" />
          </button>
          <button
            type="button"
            className="icon-btn"
            aria-label="Copy password"
            disabled={!value}
            onClick={async () => {
              const ok = await copyText(value, settings.clipboardSeconds);
              if (ok) toast.ok("Copied.");
              else toast.error("The browser refused clipboard access.");
            }}
          >
            <Icon name="copy" />
          </button>
        </div>
      </div>
      <StrengthMeter password={value} />
      <div className="generator-controls">
        <label className="range">
          <span>Length: {length}</span>
          <input
            type="range"
            min={8}
            max={128}
            value={length}
            onChange={(event) => setLength(Number(event.target.value))}
            onPointerUp={() => void generate()}
            onKeyUp={() => void generate()}
          />
        </label>
        <label className="check">
          <input
            type="checkbox"
            checked={symbols}
            onChange={(event) => {
              setSymbols(event.target.checked);
              void generate(length, event.target.checked);
            }}
          />
          Include symbols
        </label>
      </div>
      <div className="form-actions start">
        <button type="button" className="btn btn-primary" disabled={!value} onClick={() => onSave(value)}>
          <Icon name="key" size={16} /> Save as a password entry
        </button>
      </div>
    </section>
  );
}

export function Packages({ vault, onImported }: { vault: string; onImported: () => void }) {
  const toast = useToast();
  const [exportPassword, setExportPassword] = useState("");
  const [exportConfirm, setExportConfirm] = useState("");
  const [kdf, setKdf] = useState<KdfChoice>("standard");
  const [importPassword, setImportPassword] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [busy, setBusy] = useState<"" | "export" | "import">("");
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  async function doExport(event: FormEvent) {
    event.preventDefault();
    setError("");
    if (exportPassword !== exportConfirm) {
      setError("The two package passwords do not match.");
      return;
    }
    setBusy("export");
    try {
      saveBlob(await exportPackage(exportPassword, kdf), `${vault}.hvault`);
      setExportPassword("");
      setExportConfirm("");
      toast.ok("Package saved. It is a copy under its own password.");
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy("");
    }
  }

  async function doImport(event: FormEvent) {
    event.preventDefault();
    if (!file) return;
    setError("");
    setBusy("import");
    try {
      const result = await importPackage(file, importPassword);
      setImportPassword("");
      setFile(null);
      toast.ok(`${plural(result.imported, "object")} imported and re-encrypted.`);
      onImported();
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy("");
    }
  }

  return (
    <section className="tool">
      <header className="tool-head">
        <h2>Packages</h2>
        <p className="muted">
          A package is a password-protected copy of your vault. It is not anonymous, and anyone who
          intercepts it can keep it.
        </p>
      </header>
      {error ? <Banner kind="error">{error}</Banner> : null}
      <div className="stack-lg">
        <form className="panel stack" onSubmit={doExport}>
          <h3>
            <Icon name="download" size={18} /> Export
          </h3>
          <p className="muted small">Every object is copied and sealed under a separate password.</p>
          <Field label="Package password" hint="At least 10 bytes. It does not have to match the vault password.">
            {(id) => (
              <SecretInput id={id} value={exportPassword} onChange={setExportPassword} autoComplete="new-password" required minLength={10} />
            )}
          </Field>
          <StrengthMeter password={exportPassword} />
          <Field label="Repeat package password">
            {(id) => (
              <SecretInput id={id} value={exportConfirm} onChange={setExportConfirm} autoComplete="new-password" required minLength={10} />
            )}
          </Field>
          <KdfSelect value={kdf} onChange={setKdf} />
          <button
            className="btn btn-primary"
            type="submit"
            disabled={busy !== "" || byteLength(exportPassword) < 10 || !exportConfirm}
          >
            {busy === "export" ? "Sealing…" : "Download package"}
          </button>
        </form>

        <form className="panel stack" onSubmit={doImport}>
          <h3>
            <Icon name="upload" size={18} /> Import
          </h3>
          <p className="muted small">
            Objects are re-encrypted into this vault. A wrong password changes nothing.
          </p>
          <div className="file-pick">
            <button type="button" className="btn btn-soft" onClick={() => inputRef.current?.click()}>
              <Icon name="package" size={16} /> {file ? "Choose another file" : "Choose a .hvault file"}
            </button>
            {file ? (
              <span className="muted small">
                {file.name} · {formatBytes(file.size)}
              </span>
            ) : null}
            <input
              ref={inputRef}
              type="file"
              hidden
              onChange={(event) => setFile(event.target.files?.[0] ?? null)}
            />
          </div>
          <Field label="Package password">
            {(id) => (
              <SecretInput id={id} value={importPassword} onChange={setImportPassword} autoComplete="current-password" required />
            )}
          </Field>
          <button className="btn btn-primary" type="submit" disabled={busy !== "" || !file || !importPassword}>
            {busy === "import" ? "Opening package…" : "Import package"}
          </button>
        </form>
      </div>
    </section>
  );
}
