import type { VaultObject } from "../api";
import { Icon } from "./Icon";
import { TotpDisplay } from "./TotpDisplay";

/** Every password entry that has an authenticator key, with its live code. */
export function Authenticator({
  objects,
  onOpen,
  onAdd,
}: {
  objects: VaultObject[];
  onOpen: (object: VaultObject) => void;
  onAdd: () => void;
}) {
  const entries = objects
    .filter((object) => object.kind === "password" && object.fields.totp === "1")
    .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));

  return (
    <section className="tool">
      <header className="tool-head row-between">
        <div>
          <h2>Authenticator</h2>
          <p className="muted">Live one-time codes for the passwords where you added an authenticator key.</p>
        </div>
        <button type="button" className="btn btn-primary" onClick={onAdd}>
          <Icon name="plus" size={16} /> Add entry
        </button>
      </header>
      {entries.length === 0 ? (
        <div className="empty">
          <Icon name="otp" size={28} />
          <h3>No codes yet</h3>
          <p className="muted">Add a password entry and paste the site's setup key to see its code here.</p>
        </div>
      ) : (
        <ul className="otp-grid">
          {entries.map((entry) => (
            <li key={entry.id} className="otp-card">
              <button type="button" className="otp-title" onClick={() => onOpen(entry)}>
                <strong>{entry.name}</strong>
                <span className="muted small">{entry.fields.username || "No username"}</span>
              </button>
              <TotpDisplay id={entry.id} compact />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
