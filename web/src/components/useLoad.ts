import { useEffect, useState } from "react";
import { messageOf } from "../api";

export interface LoadState<T> {
  data: T | null;
  error: string;
  loading: boolean;
}

/** Runs `load` whenever `key` changes and ignores results that arrive late. */
export function useLoad<T>(key: string, load: () => Promise<T>): LoadState<T> {
  const [state, setState] = useState<LoadState<T>>({ data: null, error: "", loading: true });
  useEffect(() => {
    let live = true;
    setState({ data: null, error: "", loading: true });
    load()
      .then((data) => {
        if (live) setState({ data, error: "", loading: false });
      })
      .catch((err: unknown) => {
        if (live) setState({ data: null, error: messageOf(err), loading: false });
      });
    return () => {
      live = false;
    };
    // `load` is recreated on every render; `key` identifies the thing to load.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return state;
}
