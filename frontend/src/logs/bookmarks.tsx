import { useEffect, useRef, useState } from "react";
import { normalizeTs } from "./layout";

export interface Bookmark {
  path: string;
  line: number;
  ts?: string;
  text?: string;
  note?: string;
}

export interface Bookmarks {
  list: Bookmark[];
  error: string | null;
  has: (path: string, line: number) => boolean;
  toggle: (b: Bookmark) => void;
  save: (b: Bookmark) => void;
}

/* Bookmarks live on the server beside the archive, so they last until the
   file is deleted. Every response carries the whole list. */
export function useBookmarks(fileId: string): Bookmarks {
  const [list, setList] = useState<Bookmark[]>([]);
  const [error, setError] = useState<string | null>(null);
  // one request at a time, so replies cannot arrive out of order
  const queue = useRef<Promise<void>>(Promise.resolve());
  const url = `/api/v1/files/${fileId}/bookmarks`;

  const send = (target: string, init?: RequestInit) => {
    queue.current = queue.current.then(async () => {
      try {
        const r = await fetch(target, init);
        const d = await r.json().catch(() => null);
        if (!r.ok || !d) throw new Error(d?.error ?? `HTTP ${r.status}`);
        setList(d.bookmarks ?? []);
        setError(null);
      } catch (e) {
        setError(`${init ? "Bookmark not saved" : "Could not load bookmarks"}: ${(e as Error).message}`);
      }
    });
  };

  useEffect(() => {
    send(url);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url]);

  const has = (path: string, line: number) => list.some((b) => b.path === path && b.line === line);
  const save = (b: Bookmark) => send(url, {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(b),
  });
  const toggle = (b: Bookmark) => {
    if (!has(b.path, b.line)) return save(b);
    const existing = list.find((x) => x.path === b.path && x.line === b.line);
    if (existing?.note && !window.confirm("Remove this bookmark and its note?")) return;
    send(`${url}?${new URLSearchParams({ path: b.path, line: String(b.line) })}`, { method: "DELETE" });
  };
  return { list, error, has, toggle, save };
}

/* All bookmarks in time order across files, which is the order an incident
   is told in. Lines without a timestamp come last. */
export function BookmarksPanel({
  bookmarks,
  onOpen,
}: {
  bookmarks: Bookmarks;
  onOpen: (path: string, line: number) => void;
}) {
  const key = (b: Bookmark) => (b.ts ? normalizeTs(b.ts) : "~");
  const sorted = [...bookmarks.list].sort(
    (a, b) => key(a).localeCompare(key(b)) || a.path.localeCompare(b.path) || a.line - b.line
  );
  return (
    <div className="bm-panel">
      {bookmarks.error && <p className="error">{bookmarks.error}</p>}
      {sorted.length === 0 && (
        <p className="muted">No bookmarks yet. Click the ☆ beside a log line to add one.</p>
      )}
      {sorted.map((b) => (
        <div key={`${b.path}:${b.line}`} className="bm-row">
          <button className="bm-open" title={`Open ${b.path} at line ${b.line}`} onClick={() => onOpen(b.path, b.line)}>
            <span className="bm-where">
              {b.ts ? `${b.ts} · ` : ""}{b.path.split("/").pop()}:{b.line}
            </span>
            <span className="bm-text">{b.text}</span>
          </button>
          <NoteEditor bookmark={b} onSave={bookmarks.save} />
          <button className="link-btn" title="Remove this bookmark" onClick={() => bookmarks.toggle(b)}>✕</button>
        </div>
      ))}
    </div>
  );
}

function NoteEditor({ bookmark, onSave }: { bookmark: Bookmark; onSave: (b: Bookmark) => void }) {
  const saved = bookmark.note ?? "";
  const [note, setNote] = useState(saved);
  useEffect(() => setNote(saved), [saved]);
  return (
    <textarea
      className="bm-note"
      rows={1}
      maxLength={10000}
      placeholder="Add a note…"
      value={note}
      onChange={(e) => setNote(e.target.value)}
      onBlur={() => { if (note !== saved) onSave({ ...bookmark, note }); }}
    />
  );
}
