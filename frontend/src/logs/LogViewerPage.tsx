import { useState } from "react";
import { useBookmarks } from "./bookmarks";
import { LogContent } from "./LogContent";
import { MaxViewer, showFile, useViewerLayout } from "./MaxViewer";
import { nextJumpSeq } from "./state";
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

  if (paths.length === 0) {
    return (
      <div className="page">
        <main className="content">
          <h2>No files selected.</h2>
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
          <LogContent key={it.path} fileId={fileId} path={it.path} from={from} to={to} jump={it} bookmarks={bookmarks} />
        ))}
      </main>
    </div>
  );
}
