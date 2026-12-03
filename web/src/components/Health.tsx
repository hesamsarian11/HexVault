import { useState } from "react";
import { getPassword, messageOf } from "../api";
import type { VaultObject } from "../api";
import { auditEntries } from "../lib/audit";
import type { AuditEntry, AuditFinding, AuditReport } from "../lib/audit";
import { plural } from "../lib/format";
import { Banner } from "./fields";
import { Icon } from "./Icon";

async function loadEntries(passwords: VaultObject[], onProgress: (done: number) => void): Promise<AuditEntry[]> {
  const entries: AuditEntry[] = [];
  let done = 0;
  for (const object of passwords) {
    const detail = await getPassword(object.id);
    entries.push({
      id: object.id,
      name: object.name,
      password: detail.password,
      url: detail.url,
      hasTotp: detail.totp !== "",
      updatedUnix: object.updated_unix,
    });
    done += 1;
    onProgress(done);
  }
  return entries;
}

function Group({
  title,
  detail,
  items,
  onOpen,
}: {
  title: string;
  detail: string;
  items: AuditFinding[];
  onOpen: (id: string) => void;
}) {
  return (
    <section className="panel">
      <header className="panel-head">
        <div>
          <h3>{title}</h3>
          <p className="muted">{detail}</p>
        </div>
        <span className={items.length === 0 ? "chip chip-ok" : "chip chip-bad"}>{items.length}</span>
      </header>
      {items.length > 0 ? (
        <ul className="finding-list">
          {items.map((item) => (
            <li key={item.id}>
              <button type="button" className="finding" onClick={() => onOpen(item.id)}>
                <span>{item.name}</span>
                <Icon name="chevron" size={16} />
              </button>
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}

/** Checks password quality in memory. Nothing is sent anywhere. */
export function Health({ objects, onOpen }: { objects: VaultObject[]; onOpen: (id: string) => void }) {
  const passwords = objects.filter((object) => object.kind === "password");
  const [report, setReport] = useState<AuditReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(0);
  const [error, setError] = useState("");

  async function run() {
    setBusy(true);
    setError("");
    setDone(0);
    try {
      setReport(auditEntries(await loadEntries(passwords, setDone)));
    } catch (err) {
      setError(messageOf(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="tool">
      <header className="tool-head">
        <h2>Password health</h2>
        <p className="muted">
          Finds weak, reused, and old passwords, and logins without a one-time code. The check decrypts your passwords in
          memory on this machine. It does not look them up online, so it cannot tell whether one appeared in a breach.
        </p>
      </header>
      {error ? <Banner kind="error">{error}</Banner> : null}
      <div className="row">
        <button type="button" className="btn btn-primary" disabled={busy || passwords.length === 0} onClick={() => void run()}>
          {busy ? `Checking ${done} of ${passwords.length}…` : report ? "Run again" : "Run the check"}
        </button>
        {passwords.length === 0 ? <span className="muted small">Add a password entry first.</span> : null}
      </div>
      {report ? (
        <>
          <div className="score">
            <strong>{report.score}</strong>
            <span className="muted">out of 100 across {plural(report.total, "password")}</span>
          </div>
          <Group title="Weak" detail="Easy to guess for a program." items={report.weak} onOpen={onOpen} />
          <Group
            title="Reused"
            detail="The same password protects more than one entry."
            items={report.reused.flatMap((group) => group.names)}
            onOpen={onOpen}
          />
          <Group title="Old" detail="Not changed for over a year." items={report.old} onOpen={onOpen} />
          <Group
            title="No one-time code"
            detail="Has a website, but no authenticator key."
            items={report.noSecondStep}
            onOpen={onOpen}
          />
        </>
      ) : null}
    </section>
  );
}
