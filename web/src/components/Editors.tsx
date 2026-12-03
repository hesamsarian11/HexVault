import { useEffect, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  generatePassword,
  getNote,
  getPassword,
  getRecord,
  messageOf,
  patchObject,
  saveNote,
  savePassword,
  saveRecord,
  uploadFile,
} from "../api";
import type { RecordField, VaultObject } from "../api";
import { formatBytes, parseTags, plural, tagsToText } from "../lib/format";
import { Banner, Field, SecretInput, StrengthMeter } from "./fields";
import { Icon } from "./Icon";

interface EditorProps {
  existing: VaultObject | null;
  onSaved: (object: VaultObject) => void;
  onCancel: () => void;
}

function FormActions({
  busy,
  disabled,
  label,
  onCancel,
}: {
  busy: boolean;
  disabled?: boolean;
  label: string;
  onCancel: () => void;
}) {
  return (
    <div className="form-actions">
      <button type="button" className="btn btn-quiet" onClick={onCancel}>
        Cancel
      </button>
      <button type="submit" className="btn btn-primary" disabled={busy || disabled}>
        {busy ? "Saving…" : label}
      </button>
    </div>
  );
}

function Filing({
  folder,
  tags,
  onFolder,
  onTags,
}: {
  folder: string;
  tags: string;
  onFolder: (value: string) => void;
  onTags: (value: string) => void;
}) {
  return (
    <div className="grid-2">
      <Field label="Folder">
        {(id) => (
          <input
            id={id}
            value={folder}
            placeholder="taxes/2026"
            onChange={(event) => onFolder(event.target.value)}
          />
        )}
      </Field>
      <Field label="Tags" hint="Separate with commas.">
        {(id) => (
          <input
            id={id}
            value={tags}
            placeholder="home, tax"
            onChange={(event) => onTags(event.target.value)}
          />
        )}
      </Field>
    </div>
  );
}

export function NoteEditor({ existing, onSaved, onCancel }: EditorProps) {
  const [ready, setReady] = useState(existing === null);
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [folder, setFolder] = useState("");
  const [tags, setTags] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const existingId = existing?.id ?? null;

  useEffect(() => {
    if (!existingId) return;
    let live = true;
    getNote(existingId)
      .then((note) => {
        if (!live) return;
        setTitle(note.title);
        setBody(note.body);
        setFolder(note.folder);
        setTags(tagsToText(note.tags));
        setReady(true);
      })
      .catch((err: unknown) => live && setError(messageOf(err)));
    return () => {
      live = false;
    };
  }, [existingId]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSaved(await saveNote(existingId, { title: title.trim(), body, folder: folder.trim(), tags: parseTags(tags) }));
    } catch (err) {
      setError(messageOf(err));
      setBusy(false);
    }
  }

  return (
    <form className="stack" onSubmit={submit}>
      {error ? <Banner kind="error">{error}</Banner> : null}
      {!ready && !error ? <p className="muted">Decrypting…</p> : null}
      <fieldset className="plain" disabled={!ready || busy}>
        <div className="stack">
          <Field label="Title">
            {(id) => (
              <input id={id} value={title} required maxLength={512} autoFocus onChange={(e) => setTitle(e.target.value)} />
            )}
          </Field>
          <Field label="Note">
            {(id) => (
              <textarea id={id} className="note-area" value={body} required rows={10} onChange={(e) => setBody(e.target.value)} />
            )}
          </Field>
          <Filing folder={folder} tags={tags} onFolder={setFolder} onTags={setTags} />
        </div>
      </fieldset>
      <FormActions busy={busy} disabled={!ready} label={existing ? "Save changes" : "Save note"} onCancel={onCancel} />
    </form>
  );
}

export function PasswordEditor({
  existing,
  onSaved,
  onCancel,
  prefill,
}: EditorProps & { prefill?: string }) {
  const [ready, setReady] = useState(existing === null);
  const [title, setTitle] = useState("");
  const [username, setUsername] = useState("");
  const [secret, setSecret] = useState(prefill ?? "");
  const [url, setUrl] = useState("");
  const [notes, setNotes] = useState("");
  const [totp, setTotp] = useState("");
  const [folder, setFolder] = useState("");
  const [tags, setTags] = useState("");
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const existingId = existing?.id ?? null;

  useEffect(() => {
    if (!existingId) return;
    let live = true;
    getPassword(existingId)
      .then((entry) => {
        if (!live) return;
        setTitle(entry.title);
        setUsername(entry.username);
        setSecret(entry.password);
        setUrl(entry.url);
        setNotes(entry.notes);
        setTotp(entry.totp);
        setFolder(entry.folder);
        setTags(tagsToText(entry.tags));
        setReady(true);
      })
      .catch((err: unknown) => live && setError(messageOf(err)));
    return () => {
      live = false;
    };
  }, [existingId]);

  async function generate() {
    setError("");
    try {
      setSecret((await generatePassword(length, symbols)).password);
    } catch (err) {
      setError(messageOf(err));
    }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSaved(
        await savePassword(existingId, {
          title: title.trim(),
          username,
          password: secret,
          url: url.trim(),
          notes,
          totp: totp.trim(),
          folder: folder.trim(),
          tags: parseTags(tags),
        }),
      );
    } catch (err) {
      setError(messageOf(err));
      setBusy(false);
    }
  }

  return (
    <form className="stack" onSubmit={submit}>
      {error ? <Banner kind="error">{error}</Banner> : null}
      {!ready && !error ? <p className="muted">Decrypting…</p> : null}
      <fieldset className="plain" disabled={!ready || busy}>
        <div className="stack">
          <div className="grid-2">
            <Field label="Title">
              {(id) => <input id={id} value={title} required autoFocus onChange={(e) => setTitle(e.target.value)} />}
            </Field>
            <Field label="Username or email">
              {(id) => <input id={id} value={username} autoComplete="off" onChange={(e) => setUsername(e.target.value)} />}
            </Field>
          </div>
          <Field label="Password">
            {(id) => (
              <SecretInput id={id} mono value={secret} onChange={setSecret} autoComplete="off" required />
            )}
          </Field>
          <StrengthMeter password={secret} />
          <div className="generator-row">
            <button type="button" className="btn btn-soft" onClick={generate}>
              <Icon name="spark" size={16} /> Generate
            </button>
            <label className="inline-field">
              <span>Length</span>
              <input
                type="number"
                min={8}
                max={128}
                value={length}
                onChange={(e) => setLength(Math.min(128, Math.max(8, Number(e.target.value) || 20)))}
              />
            </label>
            <label className="check">
              <input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} />
              Symbols
            </label>
          </div>
          <Field label="Website">
            {(id) => <input id={id} value={url} placeholder="example.com" onChange={(e) => setUrl(e.target.value)} />}
          </Field>
          <Field
            label="Authenticator key (optional)"
            hint="Paste the setup key or an otpauth:// link from the site. HexVault will show the live 6-digit code."
          >
            {(id) => (
              <SecretInput id={id} mono value={totp} onChange={setTotp} autoComplete="off" placeholder="JBSW Y3DP EHPK 3PXP" />
            )}
          </Field>
          <Field label="Notes">
            {(id) => <textarea id={id} value={notes} rows={3} onChange={(e) => setNotes(e.target.value)} />}
          </Field>
          <Filing folder={folder} tags={tags} onFolder={setFolder} onTags={setTags} />
        </div>
      </fieldset>
      <FormActions busy={busy} disabled={!ready} label={existing ? "Save changes" : "Save password"} onCancel={onCancel} />
    </form>
  );
}

interface FieldRow extends RecordField {
  rowId: number;
}

const PRESETS: { label: string; fields: RecordField[] }[] = [
  {
    label: "Bank account",
    fields: [
      { key: "institution", value: "", sensitive: false },
      { key: "account number", value: "", sensitive: true },
      { key: "PIN", value: "", sensitive: true },
    ],
  },
  {
    label: "Wi-Fi",
    fields: [
      { key: "network", value: "", sensitive: false },
      { key: "password", value: "", sensitive: true },
    ],
  },
  {
    label: "Software license",
    fields: [
      { key: "product", value: "", sensitive: false },
      { key: "license key", value: "", sensitive: true },
    ],
  },
  {
    label: "Identity",
    fields: [
      { key: "full name", value: "", sensitive: false },
      { key: "document number", value: "", sensitive: true },
      { key: "expires", value: "", sensitive: false },
    ],
  },
];

export function RecordEditor({ existing, onSaved, onCancel }: EditorProps) {
  const counter = useRef(1);
  const withIds = (fields: RecordField[]): FieldRow[] =>
    fields.map((field) => {
      counter.current += 1;
      return { ...field, rowId: counter.current };
    });
  const [ready, setReady] = useState(existing === null);
  const [title, setTitle] = useState("");
  const [rows, setRows] = useState<FieldRow[]>(() => withIds([{ key: "", value: "", sensitive: false }]));
  const [folder, setFolder] = useState("");
  const [tags, setTags] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const existingId = existing?.id ?? null;

  useEffect(() => {
    if (!existingId) return;
    let live = true;
    getRecord(existingId)
      .then((record) => {
        if (!live) return;
        setTitle(record.title);
        setRows(withIds(record.fields));
        setFolder(record.folder);
        setTags(tagsToText(record.tags));
        setReady(true);
      })
      .catch((err: unknown) => live && setError(messageOf(err)));
    return () => {
      live = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [existingId]);

  function update(rowId: number, patch: Partial<RecordField>) {
    setRows((list) => list.map((row) => (row.rowId === rowId ? { ...row, ...patch } : row)));
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    const fields = rows
      .filter((row) => row.key.trim() !== "")
      .map(({ key, value, sensitive }) => ({ key: key.trim(), value, sensitive }));
    if (fields.length === 0) {
      setError("Add at least one field with a label.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      onSaved(await saveRecord(existingId, { title: title.trim(), folder: folder.trim(), tags: parseTags(tags), fields }));
    } catch (err) {
      setError(messageOf(err));
      setBusy(false);
    }
  }

  return (
    <form className="stack" onSubmit={submit}>
      {error ? <Banner kind="error">{error}</Banner> : null}
      {!ready && !error ? <p className="muted">Decrypting…</p> : null}
      <fieldset className="plain" disabled={!ready || busy}>
        <div className="stack">
          <Field label="Title">
            {(id) => <input id={id} value={title} required autoFocus onChange={(e) => setTitle(e.target.value)} />}
          </Field>
          {!existing ? (
            <div className="preset-row" role="group" aria-label="Start from a template">
              {PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  className="chip chip-button"
                  onClick={() => setRows(withIds(preset.fields))}
                >
                  {preset.label}
                </button>
              ))}
            </div>
          ) : null}
          <div className="field-rows">
            {rows.map((row) => (
              <div key={row.rowId} className="field-row">
                <input
                  aria-label="Field label"
                  placeholder="Label"
                  value={row.key}
                  onChange={(e) => update(row.rowId, { key: e.target.value })}
                />
                <input
                  aria-label="Field value"
                  placeholder="Value"
                  value={row.value}
                  type={row.sensitive ? "password" : "text"}
                  autoComplete="off"
                  onChange={(e) => update(row.rowId, { value: e.target.value })}
                />
                <label className="check" title="Hidden values stay out of search">
                  <input
                    type="checkbox"
                    checked={row.sensitive}
                    onChange={(e) => update(row.rowId, { sensitive: e.target.checked })}
                  />
                  Hidden
                </label>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Remove field"
                  disabled={rows.length === 1}
                  onClick={() => setRows((list) => list.filter((item) => item.rowId !== row.rowId))}
                >
                  <Icon name="x" size={16} />
                </button>
              </div>
            ))}
            <button
              type="button"
              className="btn btn-soft"
              disabled={rows.length >= 64}
              onClick={() => setRows((list) => [...list, ...withIds([{ key: "", value: "", sensitive: false }])])}
            >
              <Icon name="plus" size={16} /> Add field
            </button>
          </div>
          <Filing folder={folder} tags={tags} onFolder={setFolder} onTags={setTags} />
        </div>
      </fieldset>
      <FormActions busy={busy} disabled={!ready} label={existing ? "Save changes" : "Save record"} onCancel={onCancel} />
    </form>
  );
}

export function FileMetaEditor({ existing, onSaved, onCancel }: EditorProps & { existing: VaultObject }) {
  const [name, setName] = useState(existing.name);
  const [folder, setFolder] = useState(existing.folder);
  const [tags, setTags] = useState(tagsToText(existing.tags));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function submit(event: FormEvent) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSaved(await patchObject(existing.id, { name: name.trim(), folder: folder.trim(), tags: parseTags(tags) }));
    } catch (err) {
      setError(messageOf(err));
      setBusy(false);
    }
  }

  return (
    <form className="stack" onSubmit={submit}>
      {error ? <Banner kind="error">{error}</Banner> : null}
      <Field label="File name" hint="Only the label changes. The encrypted data stays as it is.">
        {(id) => <input id={id} value={name} required autoFocus onChange={(e) => setName(e.target.value)} />}
      </Field>
      <Filing folder={folder} tags={tags} onFolder={setFolder} onTags={setTags} />
      <FormActions busy={busy} label="Save changes" onCancel={onCancel} />
    </form>
  );
}

export function UploadPanel({
  onDone,
  onPartial,
  onCancel,
}: {
  onDone: (objects: VaultObject[]) => void;
  onPartial: () => void;
  onCancel: () => void;
}) {
  const [files, setFiles] = useState<File[]>([]);
  const [folder, setFolder] = useState("");
  const [tags, setTags] = useState("");
  const [progress, setProgress] = useState<Record<number, number>>({});
  const [busy, setBusy] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [error, setError] = useState("");
  const inputRef = useRef<HTMLInputElement>(null);

  function add(list: FileList | null) {
    if (!list) return;
    setFiles((current) => [...current, ...Array.from(list)]);
  }

  async function start() {
    setBusy(true);
    setError("");
    const stored: VaultObject[] = [];
    let remaining = files;
    try {
      for (let index = 0; index < files.length; index += 1) {
        const file = files[index];
        if (!file) continue;
        const stable = index;
        stored.push(
          await uploadFile(file, folder.trim(), tags, (fraction) =>
            setProgress((current) => ({ ...current, [stable]: fraction })),
          ),
        );
        setProgress((current) => ({ ...current, [stable]: 1 }));
        remaining = files.slice(index + 1);
      }
      onDone(stored);
    } catch (err) {
      setError(messageOf(err));
      setFiles(remaining);
      setProgress({});
      setBusy(false);
      if (stored.length > 0) onPartial();
    }
  }

  const total = files.reduce((sum, file) => sum + file.size, 0);

  return (
    <div className="stack">
      {error ? <Banner kind="error">{error}</Banner> : null}
      <div
        className={dragging ? "dropzone dragging" : "dropzone"}
        onDragOver={(event) => {
          event.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(event) => {
          event.preventDefault();
          setDragging(false);
          add(event.dataTransfer.files);
        }}
      >
        <Icon name="upload" size={26} />
        <p>
          <strong>Drop files here</strong>
          <span className="muted"> or </span>
          <button type="button" className="link-btn" onClick={() => inputRef.current?.click()}>
            choose from your computer
          </button>
        </p>
        <p className="muted small">Files are sealed in 1 MiB chunks as they arrive. There is no size cap.</p>
        <input
          ref={inputRef}
          type="file"
          multiple
          hidden
          onChange={(event) => {
            add(event.target.files);
            event.target.value = "";
          }}
        />
      </div>

      {files.length > 0 ? (
        <ul className="upload-list">
          {files.map((file, index) => (
            <li key={`${file.name}-${index}`}>
              <div className="upload-name">
                <Icon name="file" size={16} />
                <span>{file.name}</span>
                <span className="muted small">{formatBytes(file.size)}</span>
              </div>
              <div className="bar" aria-hidden="true">
                <span style={{ width: `${Math.round((progress[index] ?? 0) * 100)}%` }} />
              </div>
            </li>
          ))}
        </ul>
      ) : null}

      <Filing folder={folder} tags={tags} onFolder={setFolder} onTags={setTags} />

      <div className="form-actions">
        <span className="muted small">{files.length > 0 ? `${plural(files.length, "file")} · ${formatBytes(total)}` : ""}</span>
        <button type="button" className="btn btn-quiet" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
        <button type="button" className="btn btn-primary" onClick={start} disabled={busy || files.length === 0}>
          {busy ? "Sealing…" : "Seal into vault"}
        </button>
      </div>
    </div>
  );
}
