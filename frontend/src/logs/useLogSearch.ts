import { useCallback, useEffect, useRef, useState } from "react";
import { asServerQuery } from "./query";
import type { SearchMode } from "./query";

export interface FileMatches {
  lines: number[]; // file line numbers, ascending
  total: number; // may exceed lines.length, which the server bounds
  partial: string; // why the scan stopped early; "" when it covered the file
}

export type LogSearch =
  | { state: "idle" }
  | { state: "searching" }
  | { state: "failed"; error: string; retry: () => void }
  | ({ state: "done" } & FileMatches);

const DEBOUNCE_MS = 400;

/* Where the matches are in the whole file, within the active time range.

   The viewer holds one page of a log, so only the server can say how many
   matches there really are and where. An answer is kept with the request it
   belongs to and is only ever given back for that request: once the query,
   file or range changes, the old count is gone in the same render. */
export function useLogSearch(
  fileId: string, path: string, q: string, mode: SearchMode, from: string, to: string,
  structured: boolean
): LogSearch {
  const trimmed = q.trim();
  const params = new URLSearchParams({ path, q: asServerQuery(trimmed, mode) });
  if (from) params.set("from", from);
  if (to) params.set("to", to);
  // The table and the raw text have different rows, so the server is told
  // which is on screen: what it counts has to be what the filter shows.
  if (structured) {
    params.set("format", "structured");
    if (mode === "regex") params.set("regex", "1");
  }
  const url = trimmed.length < 2 ? null : `/api/v1/files/${fileId}/matches?${params.toString()}`;

  const [answer, setAnswer] = useState<{ url: string; matches?: FileMatches; error?: string } | null>(null);
  const [attempt, setAttempt] = useState(0);
  const retry = useCallback(() => {
    setAnswer(null);
    setAttempt((n) => n + 1);
  }, []);

  // a search already there when the file is shown is not being typed
  const opening = useRef(true);
  useEffect(() => {
    const delay = opening.current ? 0 : DEBOUNCE_MS;
    opening.current = false;
    setAnswer(null);
    if (!url) return;
    const ac = new AbortController();
    const timer = setTimeout(async () => {
      try {
        const r = await fetch(url, { signal: ac.signal });
        const d = await r.json().catch(() => null);
        if (!r.ok || !d) throw new Error(d?.error ?? `HTTP ${r.status}`);
        if (ac.signal.aborted) return;
        setAnswer({ url, matches: { lines: d.lines ?? [], total: Number(d.total) || 0, partial: d.partial ?? "" } });
      } catch (e) {
        if (!ac.signal.aborted) setAnswer({ url, error: (e as Error).message || "search failed" });
      }
    }, delay);
    return () => {
      clearTimeout(timer);
      ac.abort();
    };
  }, [url, attempt]);

  if (!url) return { state: "idle" };
  if (answer?.url !== url) return { state: "searching" };
  if (answer.matches) return { state: "done", ...answer.matches };
  return { state: "failed", error: answer.error ?? "search failed", retry };
}

/* The match after (or before) a line, going round at either end. */
export function nextMatch(lines: number[], from: number, dir: 1 | -1): number | undefined {
  if (dir === 1) return lines.find((l) => l > from) ?? lines[0];
  for (let i = lines.length - 1; i >= 0; i--) if (lines[i] < from) return lines[i];
  return lines[lines.length - 1];
}

/* A value once it has stopped changing. Clearing it takes effect at once. */
export function useSettled(value: string, ms: number): string {
  const [settled, setSettled] = useState(value);
  useEffect(() => {
    if (value === "") {
      setSettled("");
      return;
    }
    const timer = setTimeout(() => setSettled(value), ms);
    return () => clearTimeout(timer);
  }, [value, ms]);
  return value === "" ? "" : settled;
}
