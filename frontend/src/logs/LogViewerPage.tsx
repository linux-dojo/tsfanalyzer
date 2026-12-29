import { useState } from "react";
import { useBookmarks } from "./bookmarks";
import { LogContent } from "./LogContent";
import { MaxViewer, showFile, useViewerLayout } from "./MaxViewer";
import { logStateFor, nextJumpSeq } from "./state";
import type { ViewItem } from "./types";

export function LogViewerPage({ fileId }: { fileId: string }) {
  const q = new URLSearchParams(window.location.search);
  const paths = (q.get("paths") ?? "").split("|").filter(Boolean);
  const from = q.get("from") ?? "";
  const to = q.get("to") ?? "";
  const [maximized, setMaximized] = useState(true);
  const [items, setItems] = useState<ViewItem[]>(() => paths.map((p) => ({ path: p })));
  const [layout, setLayout] = useViewerLayout(fileId);
  const bookmarks = useBookmarks(fileId);

  // a bookmark may point into a file this page was not opened with
  const openAt = (path: string, line: number) => {
    const item: ViewItem = { path, line, seq: nextJumpSeq() };
    setItems((v) =>
      v.some((it) => it.path === path) ? v.map((it) => (it.path === path ? item : it)) : [...v, item]
    );
    setLayout(showFile(layout, path));
  };

  // the address lists the open files, so a reload must not bring this one back
  const close = (path: string) => {
    setItems((v) => v.filter((it) => it.path !== path));
    logStateFor(fileId).views.delete(path); // closing a file starts it afresh
    q.set("paths", paths.filter((p) => p !== path).join("|"));
    window.history.replaceState(null, "", `${window.location.pathname}?${q.toString()}`);
  };

  if (items.length === 0) {
    return (
      <div className="page">
        <main className="content">
          <h2>No files open.</h2>
          <p>
            <a className="file-link" href={`/files/${fileId}`}>← Back to file</a>
          </p>
        </main>
      </div>
    );
  }

  if (maximized) {
    return (
      <MaxViewer
        fileId={fileId}
        items={items}
        from={from}
        to={to}
        layout={layout}
        setLayout={setLayout}
        bookmarks={bookmarks}
        onOpen={openAt}
        onMinimize={() => setMaximized(false)}
        onClose={close}
      />
    );
  }

  return (
    <div className="page">
      <main className="content">
        <h1 className="brand">Log Viewer</h1>
        <p>
          <a className="file-link" href={`/files/${fileId}`}>← Back to file</a>
          <button className="link-btn" onClick={() => setMaximized(true)}>
            Maximize
          </button>
          {(from || to) && (
            <span className="muted"> — filtered {from && `from ${from.replace("T", " ")}`} {to && `to ${to.replace("T", " ")}`}</span>
          )}
        </p>
        {items.map((it) => (
          <LogContent
            key={it.path}
            fileId={fileId}
            path={it.path}
            from={from}
            to={to}
            jump={it}
            bookmarks={bookmarks}
            onClose={() => close(it.path)}
          />
        ))}
      </main>
    </div>
  );
}
