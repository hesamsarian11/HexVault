import { useCallback, useEffect, useRef, useState } from "react";
import { status } from "../api";

const KEEPALIVE_GAP_MS = 10_000;

/**
 * Counts down from the server session lifetime. User activity resets the
 * countdown and refreshes the server session, so a long editing pause does not
 * silently expire the session underneath an unsaved form.
 */
export function useIdleLock(ttlSeconds: number, onExpire: () => void) {
  const lastActivity = useRef(Date.now());
  const lastTouch = useRef(Date.now());
  const fired = useRef(false);
  const expire = useRef(onExpire);
  const [remaining, setRemaining] = useState(ttlSeconds);

  useEffect(() => {
    expire.current = onExpire;
  }, [onExpire]);

  const bump = useCallback(() => {
    lastActivity.current = Date.now();
  }, []);

  useEffect(() => {
    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
    for (const name of events) window.addEventListener(name, bump, { passive: true });
    const timer = window.setInterval(() => {
      const now = Date.now();
      const left = ttlSeconds - (now - lastActivity.current) / 1000;
      setRemaining(Math.max(0, Math.ceil(left)));
      if (left <= 0) {
        if (!fired.current) {
          fired.current = true;
          expire.current();
        }
        return;
      }
      if (lastActivity.current > lastTouch.current && now - lastTouch.current > KEEPALIVE_GAP_MS) {
        lastTouch.current = now;
        status().catch(() => undefined);
      }
    }, 1000);
    return () => {
      for (const name of events) window.removeEventListener(name, bump);
      window.clearInterval(timer);
    };
  }, [ttlSeconds, bump]);

  return { remaining, bump };
}
