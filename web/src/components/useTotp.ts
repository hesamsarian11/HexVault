import { useEffect, useState } from "react";
import { messageOf, passwordTotp } from "../api";

/** Fetches the current code for a password entry and renews it when the step ends. */
export function useTotp(id: string, active: boolean = true) {
  const [state, setState] = useState<{ code: string; period: number; expiresAt: number } | null>(null);
  const [error, setError] = useState("");
  const [now, setNow] = useState(Date.now());

  useEffect(() => {
    if (!active) return;
    let live = true;
    let timer: number | undefined;
    const load = async () => {
      try {
        const reply = await passwordTotp(id);
        if (!live) return;
        setState({ code: reply.code, period: reply.period, expiresAt: Date.now() + reply.valid_for * 1000 });
        setError("");
        timer = window.setTimeout(() => void load(), reply.valid_for * 1000 + 300);
      } catch (err) {
        if (live) setError(messageOf(err));
      }
    };
    void load();
    const tick = window.setInterval(() => setNow(Date.now()), 500);
    return () => {
      live = false;
      window.clearTimeout(timer);
      window.clearInterval(tick);
    };
  }, [id, active]);

  const remaining = state ? Math.max(0, Math.ceil((state.expiresAt - now) / 1000)) : 0;
  return { code: state?.code ?? "", period: state?.period ?? 30, remaining, error };
}
