import { useEffect, useRef, useState } from "react";
import { BookmarksPanel } from "./bookmarks";
import type { Bookmarks } from "./bookmarks";
import { trackDrag } from "./columns";
import { LogContent } from "./LogContent";
import { logStateFor } from "./state";
import type { ViewItem } from "./types";

/* Which file is in front, which one is beside it, and how the width is shared.
   Kept with the rest of the tab's state, so minimizing and maximizing again
   comes back to the same arrangement. */
export interface ViewerLayout {
  active: string;
  split: string | null;
  ratio: number;
}

export function useViewerLayout(fileId: string): [ViewerLayout, (l: Partial<ViewerLayout>) => void] {
  const [layout, setLayout] = useState(logStateFor(fileId).layout);
  useEffect(() => { logStateFor(fileId).layout = layout; }, [fileId, layout]);
  return [layout, (l) => setLayout((cur) => ({ ...cur, ...l }))];
}

/* Bring a file to the front, unless it is already visible on the right. */
export const showFile = (l: ViewerLayout, path: string): Partial<ViewerLayout> =>
  l.split === path && l.active !== path ? {} : { active: path };

/* Full-page viewer: open files on the left, one or two logs on the right. */
export function MaxViewer({
  fileId,
  items,
  from,
  to,
  layout,
  setLayout,
  bookmarks,
  onOpen,
  onMinimize,
  onClose,
}: {
  fileId: string;
  items: ViewItem[];
  from: string;
  to: string;
  layout: ViewerLayout;
  setLayout: (l: Partial<ViewerLayout>) => void;
  bookmarks: Bookmarks;
  onOpen: (path: string, line: number) => void;
  onMinimize: () => void;
  onClose?: (path: string) => void;
}) {
  const [showBookmarks, setShowBookmarks] = useState(false);
  const paneRef = useRef<HTMLDivElement | null>(null);

  // either file may have been closed since the layout was chosen
  const active =
    items.find((it) => it.path === layout.active) ??
    items.find((it) => it.path !== layout.split) ??
    items[0];
  const split = items.find((it) => it.path === layout.split && it.path !== active?.path);

  const select = (path: string) =>
    setLayout(path === split?.path ? { active: path, split: active.path } : { active: path });

  return (
    <div className="viewer-max">
      <div className="viewer-max-bar">
        <span>
          {items.length} file{items.length === 1 ? "" : "s"}
          {from || to ? " (time-filtered)" : ""}
        </span>
        <span className="viewer-max-actions">
          {bookmarks.error && <span className="viewer-max-error">{bookmarks.error}</span>}
          <button onClick={() => setShowBookmarks(!showBookmarks)}>
            {showBookmarks ? "Hide bookmarks" : `Bookmarks (${bookmarks.list.length})`}
          </button>
          <button onClick={onMinimize}>Minimize</button>
        </span>
      </div>
      {showBookmarks && <BookmarksPanel bookmarks={bookmarks} onOpen={onOpen} />}
      <div className="viewer-split">
        <aside className="viewer-files">
          {items.map((it) => (
            <div key={it.path} className="viewer-file-row">
              <button
                className={it === active ? "active" : it === split ? "active-split" : ""}
                onClick={() => select(it.path)}
                title={it.path}
              >
                {it.path.split("/").pop()}
              </button>
              {it !== active && (
                <button
                  className="viewer-file-split"
                  title={it === split ? "Close the side-by-side view" : "Show beside the current file"}
                  onClick={() => setLayout({ active: active.path, split: it === split ? null : it.path })}
                >
                  {it === split ? "◧" : "◫"}
                </button>
              )}
              {onClose && (
                <button
                  className="viewer-file-close"
                  title="Close this file"
                  onClick={() => onClose(it.path)}
                >
                  ✕
                </button>
              )}
            </div>
          ))}
        </aside>
        <div className="viewer-pane" ref={paneRef}>
          {/* Only the files on screen are mounted: each one holds every row of
              its page. The rest keep their place and search in FileViewState. */}
          {items.filter((it) => it === active || it === split).map((it) => (
            <div
              key={it.path}
              className="viewer-slot"
              style={{
                order: it === split ? 3 : 1,
                flexGrow: !split ? 1 : it === split ? 1 - layout.ratio : layout.ratio,
              }}
            >
              <LogContent
                fileId={fileId}
                path={it.path}
                from={from}
                to={to}
                jump={it}
                bookmarks={bookmarks}
                onClose={onClose ? () => onClose(it.path) : undefined}
              />
            </div>
          ))}
          {split && (
            <div
              className="viewer-divider"
              style={{ order: 2 }}
              title="Drag to resize; double-click for equal halves"
              onDoubleClick={() => setLayout({ ratio: 0.5 })}
              onPointerDown={(e) => {
                e.preventDefault();
                const width = paneRef.current?.clientWidth || 1;
                const start = layout.ratio;
                trackDrag(e.clientX, (dx) =>
                  setLayout({ ratio: Math.min(0.85, Math.max(0.15, start + dx / width)) })
                );
              }}
            />
          )}
        </div>
      </div>
    </div>
  );
}
