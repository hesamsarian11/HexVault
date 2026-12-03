import { useCallback, useEffect, useState } from "react";
import {
  health,
  listVaults,
  lock,
  messageOf,
  rememberToken,
  savedTtl,
  sessionToken,
  setUnauthorizedHandler,
  status,
} from "./api";
import type { StatusReport } from "./api";
import { Gate } from "./components/Gate";
import { Logo } from "./components/Logo";
import { useToast } from "./components/Toasts";
import { Workspace } from "./components/Workspace";

type Phase =
  | { name: "loading" }
  | { name: "offline" }
  | { name: "gate" }
  | { name: "open"; status: StatusReport; ttl: number };

export function App() {
  const toast = useToast();
  const [phase, setPhase] = useState<Phase>({ name: "loading" });
  const [vaults, setVaults] = useState<string[]>([]);
  const [notice, setNotice] = useState("");

  const boot = useCallback(async () => {
    setPhase({ name: "loading" });
    try {
      await health();
    } catch {
      setPhase({ name: "offline" });
      return;
    }
    try {
      setVaults(await listVaults());
    } catch (err) {
      toast.error(messageOf(err));
    }
    if (sessionToken()) {
      // A reload keeps the session token for the tab, so resume where the person left off.
      try {
        setPhase({ name: "open", status: await status(), ttl: savedTtl() });
        return;
      } catch {
        // A token that is expired, or still waiting for its second step, is not resumed.
        await lock();
        rememberToken(null);
      }
    }
    setPhase({ name: "gate" });
  }, [toast]);

  useEffect(() => {
    void boot();
  }, [boot]);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      rememberToken(null);
      setNotice("The session ended. Unlock the vault again to continue.");
      setPhase((current) => (current.name === "open" ? { name: "gate" } : current));
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  const handleLock = useCallback(async (reason?: string) => {
    await lock();
    setNotice(reason ?? "");
    try {
      setVaults(await listVaults());
    } catch {
      /* keep the previous list */
    }
    setPhase({ name: "gate" });
  }, []);

  const lockNow = useCallback(
    (reason?: string) => {
      void handleLock(reason);
    },
    [handleLock],
  );

  const refreshStatus = useCallback(async () => {
    try {
      const report = await status();
      setPhase((current) => (current.name === "open" ? { ...current, status: report } : current));
    } catch {
      /* the unauthorized handler deals with an ended session */
    }
  }, []);

  if (phase.name === "loading") {
    return (
      <div className="splash" role="status" aria-label="Loading">
        <Logo size={64} />
      </div>
    );
  }

  if (phase.name === "offline") {
    return (
      <div className="gate">
        <main className="gate-card">
          <div className="gate-brand">
            <Logo size={40} />
            <div>
              <h1>HexVault is not running</h1>
              <p className="muted">This page does not encrypt anything by itself.</p>
            </div>
          </div>
          <p>
            Your keys live in the HexVault process on this machine. Start it, then try again:
          </p>
          <pre className="command">hexvault web --data-dir ~/HexVault --ui-dir web/dist</pre>
          <button type="button" className="btn btn-primary btn-block" onClick={() => void boot()}>
            Try again
          </button>
        </main>
      </div>
    );
  }

  if (phase.name === "gate") {
    return (
      <Gate
        vaults={vaults}
        notice={notice}
        onVaultsChanged={setVaults}
        onOpened={(report, ttl) => {
          setNotice("");
          setPhase({ name: "open", status: report, ttl });
        }}
      />
    );
  }

  return (
    <Workspace
      status={phase.status}
      ttlSeconds={phase.ttl}
      onLock={lockNow}
      onStatusChanged={() => void refreshStatus()}
    />
  );
}
