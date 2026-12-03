import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { deleteObject, listObjects, messageOf, patchObject } from "../api";
import type { ObjectKind, StatusReport, VaultObject } from "../api";
import { formatBytes, formatCountdown, plural, timeAgo } from "../lib/format";
import { Authenticator } from "./Authenticator";
import { Detail } from "./Details";
import { Dialog } from "./Dialog";
import { FileMetaEditor, NoteEditor, PasswordEditor, RecordEditor, UploadPanel } from "./Editors";
import { Health } from "./Health";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { KINDS, KIND_ORDER } from "./kinds";
import { Logo } from "./Logo";
import { Security } from "./Security";
import { useSettings } from "./settings-context";
import { SettingsPanel } from "./SettingsPanel";
import { ThemeToggle } from "./ThemeToggle";
import { useToast } from "./Toasts";
import { Generator, Packages } from "./Tools";
import { useIdleLock } from "./useIdleLock";

type Basic =
  | "all"
  | "favorites"
  | "recent"
  | ObjectKind
  | "authenticator"
  | "health"
  | "generator"
  | "packages"
  | "security"
  | "settings";
type Section = Basic | `folder:${string}` | `tag:${string}`;
type SortKey = "updated" | "name" | "size";

type DialogState =
  | null
  | { type: "edit"; kind: ObjectKind; object: VaultObject | null; prefill?: string }
  | { type: "upload" }
  | { type: "delete"; object: VaultObject };

interface WorkspaceProps {
  status: StatusReport;
  ttlSeconds: number;
  onLock: (reason?: string) => void;
  onStatusChanged: () => void;
}

const FAVORITE = "favorite";
const RECENT_LIMIT = 15;
const COLLAPSED_GROUP = 5;

const isFavorite = (object: VaultObject) => object.tags.includes(FAVORITE);
const shownTags = (object: VaultObject) => object.tags.filter((tag) => tag !== FAVORITE);

function isKind(section: Section): section is ObjectKind {
  return (KIND_ORDER as string[]).includes(section);
}

function isListSection(section: Section): boolean {
  return (
    section === "all" ||
    section === "favorites" ||
    section === "recent" ||
    isKind(section) ||
    section.startsWith("folder:") ||
    section.startsWith("tag:")
  );
}

/** Only a category can create things, so every new item lands where the person expects it. */
function creatableKind(section: Section): ObjectKind | null {
  if (isKind(section)) return section;
  if (section === "authenticator") return "password";
  return null;
}

function inSection(object: VaultObject, section: Section): boolean {
  if (section === "all" || section === "recent") return true;
  if (section === "favorites") return isFavorite(object);
  if (section.startsWith("folder:")) return object.folder === section.slice(7);
  if (section.startsWith("tag:")) return object.tags.includes(section.slice(4));
  return object.kind === section;
}

function matches(object: VaultObject, needle: string): boolean {
  if (!needle) return true;
  const haystack = [object.name, object.folder, ...object.tags, ...Object.values(object.fields)];
  return haystack.some((part) => part.toLowerCase().includes(needle));
}

function sorter(key: SortKey): (a: VaultObject, b: VaultObject) => number {
  if (key === "name") return (a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  if (key === "size") return (a, b) => b.size - a.size;
  return (a, b) => b.updated_unix - a.updated_unix;
}

function describe(object: VaultObject): string {
  const parts: string[] = [];
  if (object.folder) parts.push(object.folder);
  if (object.kind === "file") parts.push(formatBytes(object.size));
  if (object.kind === "password" && object.fields.username) parts.push(object.fields.username);
  parts.push(timeAgo(object.updated_unix));
  return parts.join(" · ");
}

function titleFor(section: Section): string {
  if (section.startsWith("folder:")) return section.slice(7);
  if (section.startsWith("tag:")) return `#${section.slice(4)}`;
  if (isKind(section)) return KINDS[section].plural;
  const names: Record<string, string> = {
    all: "Everything",
    favorites: "Favorites",
    recent: "Recent",
    authenticator: "Authenticator",
    health: "Password health",
    generator: "Generator",
    packages: "Packages",
    security: "Security",
    settings: "Settings",
  };
  return names[section] ?? "Vault";
}

function countBy(values: string[]): [string, number][] {
  const counts = new Map<string, number>();
  for (const value of values) counts.set(value, (counts.get(value) ?? 0) + 1);
  return [...counts.entries()].sort((a, b) => a[0].localeCompare(b[0], undefined, { sensitivity: "base" }));
}

export function Workspace({ status, ttlSeconds, onLock, onStatusChanged }: WorkspaceProps) {
  const toast = useToast();
  const { settings } = useSettings();
  const [objects, setObjects] = useState<VaultObject[]>([]);
  const [loading, setLoading] = useState(true);
  const [section, setSection] = useState<Section>("all");
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<SortKey>("updated");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [dialog, setDialog] = useState<DialogState>(null);
  const [showAllFolders, setShowAllFolders] = useState(false);
  const [showAllTags, setShowAllTags] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);

  const refresh = useCallback(async () => {
    try {
      setObjects(await listObjects());
    } catch (err) {
      toast.error(messageOf(err));
    } finally {
      setLoading(false);
    }
  }, [toast]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const effectiveTtl = Math.max(30, Math.min(ttlSeconds, settings.autoLockMinutes * 60));
  const { remaining } = useIdleLock(effectiveTtl, () => onLock("Locked after a period of inactivity."));

  useEffect(() => {
    if (settings.lockWhenHiddenMinutes <= 0) return;
    let timer: number | undefined;
    const onVisibility = () => {
      window.clearTimeout(timer);
      if (document.hidden) {
        timer = window.setTimeout(
          () => onLock("Locked because the tab was hidden."),
          settings.lockWhenHiddenMinutes * 60_000,
        );
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [settings.lockWhenHiddenMinutes, onLock]);

  const counts = useMemo(() => {
    const result: Record<ObjectKind, number> = { note: 0, password: 0, record: 0, file: 0 };
    for (const object of objects) result[object.kind] += 1;
    return result;
  }, [objects]);

  const folders = useMemo(() => countBy(objects.map((o) => o.folder).filter((f) => f !== "")), [objects]);
  const tags = useMemo(() => countBy(objects.flatMap((o) => shownTags(o))), [objects]);
  const favoriteCount = useMemo(() => objects.filter(isFavorite).length, [objects]);
  const authenticatorCount = useMemo(() => objects.filter((o) => o.fields.totp === "1").length, [objects]);

  const isList = isListSection(section);
  const needle = query.trim().toLowerCase();
  const visible = useMemo(() => {
    let pool = objects.filter((object) => inSection(object, section));
    if (section === "recent") pool = [...pool].sort(sorter("updated")).slice(0, RECENT_LIMIT);
    return pool.filter((object) => matches(object, needle)).sort(sorter(sort));
  }, [objects, section, needle, sort]);
  const selected = objects.find((object) => object.id === selectedId) ?? null;
  const creating = creatableKind(section);

  function go(next: Section) {
    setSection(next);
    setSelectedId(null);
    setQuery("");
  }

  function openObject(object: VaultObject) {
    setSection(object.kind);
    setQuery("");
    setSelectedId(object.id);
  }

  function startNew(kind: ObjectKind) {
    if (kind === "file") setDialog({ type: "upload" });
    else setDialog({ type: "edit", kind, object: null });
  }

  function newInSection() {
    if (creating) startNew(creating);
  }

  async function saved(view: VaultObject) {
    setDialog(null);
    await refresh();
    onStatusChanged();
    if (isListSection(section)) setSelectedId(view.id);
    toast.ok("Saved and sealed.");
  }

  async function toggleFavorite(object: VaultObject) {
    const next = isFavorite(object) ? object.tags.filter((tag) => tag !== FAVORITE) : [...object.tags, FAVORITE];
    try {
      await patchObject(object.id, { name: object.name, folder: object.folder, tags: next });
      await refresh();
    } catch (err) {
      toast.error(messageOf(err));
    }
  }

  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      const target = event.target as HTMLElement | null;
      const typing =
        target !== null &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.tagName === "SELECT" || target.isContentEditable);
      if (event.key === "Escape" && !dialog) {
        if (query) setQuery("");
        else setSelectedId(null);
        return;
      }
      if (typing || dialog || event.metaKey || event.ctrlKey || event.altKey) return;
      if (event.key === "/" && isList) {
        event.preventDefault();
        searchRef.current?.focus();
      } else if (event.key === "n" && creating) {
        event.preventDefault();
        newInSection();
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [dialog, query, isList, section]);

  const navItem = (id: Section, label: string, icon: IconName, count?: number) => (
    <button
      key={id}
      type="button"
      className="nav-item"
      aria-current={section === id ? "page" : undefined}
      onClick={() => go(id)}
    >
      <Icon name={icon} size={18} />
      <span className="nav-label">{label}</span>
      {count !== undefined && count > 0 ? <span className="nav-count">{count}</span> : null}
    </button>
  );

  const group = (
    label: string,
    items: [string, number][],
    prefix: "folder" | "tag",
    icon: IconName,
    expanded: boolean,
    toggle: () => void,
  ) =>
    items.length === 0 ? null : (
      <div className="nav-group">
        <span className="nav-heading">{label}</span>
        {(expanded ? items : items.slice(0, COLLAPSED_GROUP)).map(([name, count]) =>
          navItem(`${prefix}:${name}` as Section, name, icon, count),
        )}
        {items.length > COLLAPSED_GROUP ? (
          <button type="button" className="nav-more" onClick={toggle}>
            {expanded ? "Show less" : `Show ${items.length - COLLAPSED_GROUP} more`}
          </button>
        ) : null}
      </div>
    );

  const title = titleFor(section);

  return (
    <div className="shell" data-pane={selected && isList ? "detail" : "list"}>
      <aside className="sidebar">
        <div className="side-brand">
          <Logo size={28} />
          <div className="side-id">
            <span className="side-name">HexVault</span>
            <span className="muted small">
              {status.label || status.vault} · {plural(objects.length, "item")}
            </span>
          </div>
        </div>

        <nav className="nav" aria-label="Vault sections">
          <div className="nav-group">
            {navItem("all", "Everything", "all", objects.length)}
            {navItem("favorites", "Favorites", "star", favoriteCount)}
            {navItem("recent", "Recent", "clock")}
          </div>
          <div className="nav-group">
            <span className="nav-heading">Categories</span>
            {navItem("password", KINDS.password.plural, KINDS.password.icon, counts.password)}
            {navItem("authenticator", "Authenticator", "otp", authenticatorCount)}
            {navItem("note", KINDS.note.plural, KINDS.note.icon, counts.note)}
            {navItem("record", KINDS.record.plural, KINDS.record.icon, counts.record)}
            {navItem("file", KINDS.file.plural, KINDS.file.icon, counts.file)}
          </div>
          {group("Folders", folders, "folder", "folder", showAllFolders, () => setShowAllFolders((v) => !v))}
          {group("Tags", tags, "tag", "tag", showAllTags, () => setShowAllTags((v) => !v))}
          <div className="nav-group">
            <span className="nav-heading">Tools</span>
            {navItem("health", "Password health", "pulse")}
            {navItem("generator", "Generator", "spark")}
            {navItem("packages", "Packages", "package")}
          </div>
          <div className="nav-group">
            <span className="nav-heading">Account</span>
            {navItem("security", "Security", "shield")}
            {navItem("settings", "Settings", "settings")}
          </div>
        </nav>

        <div className="side-foot">
          <div className={remaining <= 60 ? "timer timer-low" : "timer"} title="Any click or key press keeps the vault open">
            <Icon name="clock" size={15} />
            <span>Locks in {formatCountdown(remaining)}</span>
          </div>
          <div className="side-actions">
            <ThemeToggle />
            <button type="button" className="btn btn-soft btn-lock" onClick={() => onLock()}>
              <Icon name="lock" size={16} /> Lock
            </button>
          </div>
        </div>
      </aside>

      <div className="main">
        {isList ? (
          <>
            <header className="topbar">
              <h1>{title}</h1>
              <div className="search">
                <Icon name="search" size={17} />
                <input
                  ref={searchRef}
                  type="search"
                  value={query}
                  placeholder="Search"
                  aria-label="Search the vault"
                  onChange={(event) => setQuery(event.target.value)}
                />
                <kbd aria-hidden="true">/</kbd>
              </div>
              <label className="sort">
                <span className="visually-hidden">Sort by</span>
                <select value={sort} onChange={(event) => setSort(event.target.value as SortKey)}>
                  <option value="updated">Recent</option>
                  <option value="name">Name</option>
                  <option value="size">Size</option>
                </select>
              </label>
              {creating ? (
                <button type="button" className="btn btn-primary" onClick={newInSection}>
                  <Icon name="plus" size={17} /> New {KINDS[creating].label.toLowerCase()}
                </button>
              ) : null}
            </header>

            <div className="panes">
              <section className="list-pane" aria-label={`${title} list`}>
                {!creating ? (
                  <p className="hint muted small">To add something, open a category on the left first.</p>
                ) : null}
                {loading ? (
                  <p className="muted pad">Decrypting the catalog…</p>
                ) : visible.length === 0 ? (
                  <EmptyState
                    filtered={objects.length > 0 && needle !== ""}
                    section={section}
                    onGo={go}
                    onNew={newInSection}
                    onClear={() => setQuery("")}
                  />
                ) : (
                  <ul className="items">
                    {visible.map((object) => (
                      <li key={object.id}>
                        <button
                          type="button"
                          className="item"
                          aria-current={object.id === selectedId ? "true" : undefined}
                          onClick={() => setSelectedId(object.id)}
                        >
                          <span className={`kind-badge kind-${object.kind}`}>
                            <Icon name={KINDS[object.kind].icon} size={18} />
                          </span>
                          <span className="item-text">
                            <strong>{object.name}</strong>
                            <span className="muted small">{describe(object)}</span>
                          </span>
                          {isFavorite(object) ? <Icon name="starFill" size={14} /> : null}
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="detail-pane" aria-label="Selected item">
                {selected ? (
                  <Detail
                    object={selected}
                    favorite={isFavorite(selected)}
                    onToggleFavorite={() => void toggleFavorite(selected)}
                    onBack={() => setSelectedId(null)}
                    onTag={(tag) => go(`tag:${tag}`)}
                    onEdit={() => setDialog({ type: "edit", kind: selected.kind, object: selected })}
                    onDelete={() => setDialog({ type: "delete", object: selected })}
                  />
                ) : (
                  <div className="placeholder">
                    <Icon name="lock" size={30} />
                    <p className="muted">Select an item to open it.</p>
                  </div>
                )}
              </section>
            </div>
          </>
        ) : (
          <div className="tool-wrap">
            {section === "authenticator" && (
              <Authenticator objects={objects} onOpen={openObject} onAdd={() => startNew("password")} />
            )}
            {section === "health" && <Health objects={objects} onOpen={(id) => {
              const found = objects.find((o) => o.id === id);
              if (found) openObject(found);
            }} />}
            {section === "generator" && (
              <Generator onSave={(password) => setDialog({ type: "edit", kind: "password", object: null, prefill: password })} />
            )}
            {section === "packages" && (
              <Packages
                vault={status.vault}
                onImported={() => {
                  void refresh();
                  onStatusChanged();
                }}
              />
            )}
            {section === "security" && <Security status={status} onChanged={onStatusChanged} />}
            {section === "settings" && <SettingsPanel serverMinutes={Math.floor(ttlSeconds / 60)} />}
          </div>
        )}
      </div>

      <Dialog
        open={dialog?.type === "edit"}
        wide
        title={
          dialog?.type === "edit"
            ? `${dialog.object ? (dialog.kind === "file" ? "Rename" : "Edit") : "New"} ${KINDS[dialog.kind].label.toLowerCase()}`
            : ""
        }
        onClose={() => setDialog(null)}
      >
        {dialog?.type === "edit" && dialog.kind === "note" && (
          <NoteEditor existing={dialog.object} onSaved={saved} onCancel={() => setDialog(null)} />
        )}
        {dialog?.type === "edit" && dialog.kind === "password" && (
          <PasswordEditor existing={dialog.object} prefill={dialog.prefill} onSaved={saved} onCancel={() => setDialog(null)} />
        )}
        {dialog?.type === "edit" && dialog.kind === "record" && (
          <RecordEditor existing={dialog.object} onSaved={saved} onCancel={() => setDialog(null)} />
        )}
        {dialog?.type === "edit" && dialog.kind === "file" && dialog.object && (
          <FileMetaEditor existing={dialog.object} onSaved={saved} onCancel={() => setDialog(null)} />
        )}
      </Dialog>

      <Dialog open={dialog?.type === "upload"} wide title="Add files" onClose={() => setDialog(null)}>
        <UploadPanel
          onCancel={() => setDialog(null)}
          onPartial={() => {
            void refresh();
          }}
          onDone={async (stored) => {
            setDialog(null);
            await refresh();
            onStatusChanged();
            if (stored[0]) setSelectedId(stored[0].id);
            toast.ok(`${plural(stored.length, "file")} sealed into the vault.`);
          }}
        />
      </Dialog>

      <Dialog open={dialog?.type === "delete"} title="Delete from the vault?" onClose={() => setDialog(null)}>
        {dialog?.type === "delete" && (
          <DeleteBody
            object={dialog.object}
            onCancel={() => setDialog(null)}
            onDeleted={async () => {
              setDialog(null);
              setSelectedId(null);
              await refresh();
              onStatusChanged();
            }}
          />
        )}
      </Dialog>
    </div>
  );
}

function EmptyState({
  filtered,
  section,
  onGo,
  onNew,
  onClear,
}: {
  filtered: boolean;
  section: Section;
  onGo: (section: Section) => void;
  onNew: () => void;
  onClear: () => void;
}) {
  if (filtered) {
    return (
      <div className="empty">
        <Icon name="search" size={28} />
        <h3>No matches</h3>
        <p className="muted">Hidden record values are never searched.</p>
        <button type="button" className="btn btn-soft" onClick={onClear}>
          Clear search
        </button>
      </div>
    );
  }
  if (isKind(section)) {
    const kind = KINDS[section];
    return (
      <div className="empty">
        <Icon name={kind.icon} size={28} />
        <h3>No {kind.plural.toLowerCase()} yet</h3>
        <p className="muted">{kind.blurb}</p>
        <button type="button" className="btn btn-primary" onClick={onNew}>
          <Icon name="plus" size={16} /> New {kind.label.toLowerCase()}
        </button>
      </div>
    );
  }
  return (
    <div className="empty">
      <Icon name="lock" size={28} />
      <h3>{section === "favorites" ? "No favorites yet" : "Nothing here yet"}</h3>
      <p className="muted">
        {section === "favorites"
          ? "Open an item and press the star to keep it here."
          : "Items are added from a category. Pick one to start."}
      </p>
      <div className="row center">
        {KIND_ORDER.map((kind) => (
          <button key={kind} type="button" className="btn btn-soft" onClick={() => onGo(kind)}>
            <Icon name={KINDS[kind].icon} size={16} /> {KINDS[kind].plural}
          </button>
        ))}
      </div>
    </div>
  );
}

function DeleteBody({
  object,
  onCancel,
  onDeleted,
}: {
  object: VaultObject;
  onCancel: () => void;
  onDeleted: () => void | Promise<void>;
}) {
  const toast = useToast();
  const [erase, setErase] = useState(false);
  const [busy, setBusy] = useState(false);

  async function confirm() {
    setBusy(true);
    try {
      await deleteObject(object.id, erase);
      toast.ok(erase ? "Deleted. Ciphertext files were overwritten." : "Deleted. Its key was dropped.");
      await onDeleted();
    } catch (err) {
      toast.error(messageOf(err));
      setBusy(false);
    }
  }

  return (
    <div className="stack">
      <p>
        <strong>{object.name}</strong> will be removed. Its wrapped key is dropped together with its catalog entry.
      </p>
      <label className="check check-block">
        <input type="checkbox" checked={erase} onChange={(event) => setErase(event.target.checked)} />
        <span>
          Also overwrite the encrypted files
          <span className="muted small block">Best effort. It does not reach SSD remnants, snapshots, or backups.</span>
        </span>
      </label>
      <div className="form-actions">
        <button type="button" className="btn btn-quiet" onClick={onCancel} disabled={busy}>
          Keep it
        </button>
        <button type="button" className="btn btn-danger" onClick={confirm} disabled={busy}>
          {busy ? "Deleting…" : "Delete"}
        </button>
      </div>
    </div>
  );
}
