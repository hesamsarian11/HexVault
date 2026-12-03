import { useEffect, useState } from "react";
import type { ReactNode } from "react";
import {
  fileBlob,
  getNote,
  getPassword,
  getRecord,
  previewBlob,
  saveBlob,
  messageOf,
} from "../api";
import type { VaultObject } from "../api";
import { copyText } from "../lib/clipboard";
import { formatBytes, formatDateTime, safeHttpUrl } from "../lib/format";
import { estimateStrength } from "../lib/strength";
import { Banner } from "./fields";
import { Icon } from "./Icon";
import { KINDS } from "./kinds";
import { useSettings } from "./settings-context";
import { TotpDisplay } from "./TotpDisplay";
import { useToast } from "./Toasts";
import { useLoad } from "./useLoad";

interface DetailProps {
  object: VaultObject;
  favorite: boolean;
  onToggleFavorite: () => void;
  onEdit: () => void;
  onDelete: () => void;
  onTag: (tag: string) => void;
  onBack: () => void;
}

export function Detail({ object, favorite, onToggleFavorite, onEdit, onDelete, onTag, onBack }: DetailProps) {
  const meta = KINDS[object.kind];
  const key = `${object.id}:${object.updated_unix}`;
  const shownTags = object.tags.filter((tag) => tag !== "favorite");
  return (
    <article className="detail" aria-label={object.name}>
      <header className="detail-head">
        <button type="button" className="icon-btn back-btn" aria-label="Back to the list" onClick={onBack}>
          <Icon name="back" />
        </button>
        <span className={`kind-badge kind-${object.kind}`}>
          <Icon name={meta.icon} size={20} />
        </span>
        <div className="detail-title">
          <h2>{object.name}</h2>
          <p className="muted small">
            {meta.label} · updated {formatDateTime(object.updated_unix)}
          </p>
        </div>
        <div className="detail-actions">
          <button
            type="button"
            className={favorite ? "icon-btn star on" : "icon-btn star"}
            aria-label={favorite ? "Remove from favorites" : "Add to favorites"}
            aria-pressed={favorite}
            onClick={onToggleFavorite}
          >
            <Icon name={favorite ? "starFill" : "star"} size={18} />
          </button>
          <button type="button" className="btn btn-soft" onClick={onEdit}>
            <Icon name="edit" size={16} /> {object.kind === "file" ? "Rename" : "Edit"}
          </button>
          <button type="button" className="btn btn-danger-soft" onClick={onDelete}>
            <Icon name="trash" size={16} /> Delete
          </button>
        </div>
      </header>

      {object.folder || shownTags.length > 0 ? (
        <div className="filing">
          {object.folder ? (
            <span className="chip">
              <Icon name="folder" size={14} /> {object.folder}
            </span>
          ) : null}
          {shownTags.map((tag) => (
            <button key={tag} type="button" className="chip chip-button" onClick={() => onTag(tag)}>
              <Icon name="tag" size={13} /> {tag}
            </button>
          ))}
        </div>
      ) : null}

      {object.kind === "note" && <NoteView key={key} object={object} />}
      {object.kind === "password" && <PasswordView key={key} object={object} />}
      {object.kind === "record" && <RecordView key={key} object={object} />}
      {object.kind === "file" && <FileView key={key} object={object} />}
    </article>
  );
}

function Loading({ error, loading }: { error: string; loading: boolean }) {
  if (error) return <Banner kind="error">{error}</Banner>;
  if (loading) return <p className="muted">Decrypting…</p>;
  return null;
}

function CopyButton({ text, label, secret }: { text: string; label: string; secret?: boolean }) {
  const toast = useToast();
  const { settings } = useSettings();
  return (
    <button
      type="button"
      className="icon-btn"
      aria-label={`Copy ${label}`}
      title={`Copy ${label}`}
      onClick={async () => {
        const clear = secret ? settings.clipboardSeconds : undefined;
        const ok = await copyText(text, clear);
        if (!ok) toast.error("The browser refused clipboard access.");
        else if (clear) toast.ok(`Copied. The clipboard is cleared in ${clear} s.`);
        else toast.ok("Copied.");
      }}
    >
      <Icon name="copy" size={16} />
    </button>
  );
}

function ValueRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="value-row">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function NoteView({ object }: { object: VaultObject }) {
  const { data, error, loading } = useLoad(object.id, () => getNote(object.id));
  return (
    <section className="detail-body">
      <Loading error={error} loading={loading} />
      {data ? (
        <>
          <div className="body-tools">
            <CopyButton text={data.body} label="note text" />
          </div>
          <pre className="note-text">{data.body}</pre>
        </>
      ) : null}
    </section>
  );
}

const REVEAL_SECONDS = 20;

function useReveal() {
  const [shown, setShown] = useState(false);
  useEffect(() => {
    if (!shown) return;
    const timer = window.setTimeout(() => setShown(false), REVEAL_SECONDS * 1000);
    return () => window.clearTimeout(timer);
  }, [shown]);
  return [shown, setShown] as const;
}

function PasswordView({ object }: { object: VaultObject }) {
  const { data, error, loading } = useLoad(object.id, () => getPassword(object.id));
  const [shown, setShown] = useReveal();
  const link = data ? safeHttpUrl(data.url) : null;
  const strength = data ? estimateStrength(data.password) : null;
  return (
    <section className="detail-body">
      <Loading error={error} loading={loading} />
      {data ? (
        <dl className="values">
          {data.username ? (
            <ValueRow label="Username">
              <span className="value-text">{data.username}</span>
              <CopyButton text={data.username} label="username" />
            </ValueRow>
          ) : null}
          <ValueRow label="Password">
            <span className="value-text mono">{shown ? data.password : "•".repeat(Math.min(data.password.length, 24))}</span>
            <button
              type="button"
              className="icon-btn"
              aria-label={shown ? "Hide password" : `Show password for ${REVEAL_SECONDS} seconds`}
              aria-pressed={shown}
              onClick={() => setShown((value) => !value)}
            >
              <Icon name={shown ? "eyeOff" : "eye"} size={16} />
            </button>
            <CopyButton text={data.password} label="password" secret />
          </ValueRow>
          {data.totp ? (
            <ValueRow label="One-time code">
              <TotpDisplay id={object.id} />
            </ValueRow>
          ) : null}
          {strength ? (
            <ValueRow label="Strength">
              <span className={`chip strength-chip strength-${strength.score}`}>
                {strength.label} · about {strength.bits} bits
              </span>
            </ValueRow>
          ) : null}
          {data.url ? (
            <ValueRow label="Website">
              <span className="value-text">{data.url}</span>
              {link ? (
                <a className="icon-btn" href={link} target="_blank" rel="noopener noreferrer" aria-label="Open website in a new tab">
                  <Icon name="external" size={16} />
                </a>
              ) : null}
            </ValueRow>
          ) : null}
          {data.notes ? (
            <ValueRow label="Notes">
              <span className="value-text wrap">{data.notes}</span>
            </ValueRow>
          ) : null}
        </dl>
      ) : null}
    </section>
  );
}

function RecordView({ object }: { object: VaultObject }) {
  const { data, error, loading } = useLoad(object.id, () => getRecord(object.id));
  const [revealed, setRevealed] = useState<Record<number, boolean>>({});
  return (
    <section className="detail-body">
      <Loading error={error} loading={loading} />
      {data ? (
        <dl className="values">
          {data.fields.map((field, index) => {
            const open = !field.sensitive || revealed[index] === true;
            return (
              <ValueRow key={`${field.key}-${index}`} label={field.key}>
                <span className={field.sensitive ? "value-text mono" : "value-text"}>
                  {open ? field.value || "—" : "•".repeat(Math.min(Math.max(field.value.length, 6), 20))}
                </span>
                {field.sensitive ? (
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label={open ? `Hide ${field.key}` : `Show ${field.key}`}
                    aria-pressed={open}
                    onClick={() => setRevealed((current) => ({ ...current, [index]: !open }))}
                  >
                    <Icon name={open ? "eyeOff" : "eye"} size={16} />
                  </button>
                ) : null}
                <CopyButton text={field.value} label={field.key} secret={field.sensitive} />
              </ValueRow>
            );
          })}
        </dl>
      ) : null}
    </section>
  );
}

const IMAGE_TYPES = new Set(["image/png", "image/jpeg", "image/gif", "image/webp"]);
const TEXT_PREVIEW_LIMIT = 256 * 1024;

function FileView({ object }: { object: VaultObject }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const [imageUrl, setImageUrl] = useState<string | null>(null);
  const [text, setText] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState("");

  const isImage = IMAGE_TYPES.has(object.mime);
  const isText = object.mime === "text/plain" && object.size <= TEXT_PREVIEW_LIMIT;

  useEffect(() => {
    if (!isImage && !isText) return;
    let live = true;
    let url: string | null = null;
    previewBlob(object.id)
      .then(async (blob) => {
        if (!live) return;
        if (isImage) {
          url = URL.createObjectURL(blob);
          setImageUrl(url);
        } else {
          setText(await blob.text());
        }
      })
      .catch((err: unknown) => live && setPreviewError(messageOf(err)));
    return () => {
      live = false;
      if (url) URL.revokeObjectURL(url);
    };
  }, [object.id, isImage, isText]);

  async function download() {
    setBusy(true);
    try {
      saveBlob(await fileBlob(object.id), object.name);
    } catch (err) {
      toast.error(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="detail-body">
      <dl className="values">
        <ValueRow label="Type">
          <span className="value-text">{object.mime}</span>
        </ValueRow>
        <ValueRow label="Size">
          <span className="value-text">
            {formatBytes(object.size)} <span className="muted">({object.size.toLocaleString()} bytes)</span>
          </span>
        </ValueRow>
        <ValueRow label="SHA-256">
          <span className="value-text mono small wrap">{object.sha256}</span>
          <CopyButton text={object.sha256} label="hash" />
        </ValueRow>
      </dl>
      <div className="file-actions">
        <button type="button" className="btn btn-primary" onClick={download} disabled={busy}>
          <Icon name="download" size={16} /> {busy ? "Decrypting…" : "Download"}
        </button>
      </div>
      {previewError ? <Banner kind="error">{previewError}</Banner> : null}
      {imageUrl ? <img className="preview-image" src={imageUrl} alt={`Preview of ${object.name}`} /> : null}
      {text !== null ? <pre className="note-text">{text}</pre> : null}
      {!isImage && !isText ? (
        <p className="muted small">No inline preview for this type. HTML and SVG are never rendered in the browser.</p>
      ) : null}
    </section>
  );
}
