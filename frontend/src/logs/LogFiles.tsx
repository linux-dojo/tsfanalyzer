import { useEffect, useState } from "react";
import { ArchiveSearch } from "./ArchiveSearch";
import { BookmarksPanel, useBookmarks } from "./bookmarks";
import { fmtSize } from "./format";
import { LogContent } from "./LogContent";
import { MaxViewer, showFile, useViewerLayout } from "./MaxViewer";
import { logStateFor, nextJumpSeq } from "./state";
import type { Entry, ViewItem } from "./types";

/* ---------- Log Files tab ---------- */

export function LogFiles({ fileId }: { fileId: string }) {
  const saved = logStateFor(fileId);
  const [entries, setEntries] = useState<Entry[]>([]);
  const [open, setOpen] = useState(saved.open);
  const [minimized, setMinimized] = useState(saved.minimized);
  const [cwd, setCwd] = useState(saved.cwd); // "" = archive root
  const [selected, setSelected] = useState<string[]>(saved.selected);
  const [from, setFrom] = useState(saved.from);
  const [to, setTo] = useState(saved.to);
  const [viewItems, setViewItems] = useState<ViewItem[]>(saved.viewItems);
  const [maximized, setMaximized] = useState(saved.maximized);
  const [fileFilter, setFileFilter] = useState(saved.fileFilter);
  const [layout, setLayout] = useViewerLayout(fileId);
  const bookmarks = useBookmarks(fileId);
  const [showBookmarks, setShowBookmarks] = useState(false);

  // Everything above outlives leaving this tab: the picker, the time filter,
  // which files are open and whether the viewer was maximized.
  useEffect(() => {
    const st = logStateFor(fileId);
    st.open = open;
    st.minimized = minimized;
    st.cwd = cwd;
    st.selected = selected;
    st.from = from;
    st.to = to;
    st.viewItems = viewItems;
    st.maximized = maximized;
    st.fileFilter = fileFilter;
  }, [fileId, open, minimized, cwd, selected, from, to, viewItems, maximized, fileFilter]);

  useEffect(() => {
    fetch(`/api/v1/files/${fileId}/archive`)
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((d) => setEntries(d.entries ?? []))
      .catch(() => setEntries([]));
  }, [fileId]);

  // files at/below cwd (root shows everything)
  const visible = entries
    .filter((e) => cwd === "" || e.path === cwd || e.path.startsWith(cwd + "/"))
    .sort((a, b) => a.path.localeCompare(b.path));

  // immediate subfolders of cwd
  const folders = Array.from(
    new Set(
      visible
        .map((e) => (cwd === "" ? e.path : e.path.slice(cwd.length + 1)))
        .filter((rel) => rel.includes("/"))
        .map((rel) => rel.split("/")[0])
    )
  ).sort();

  const relPath = (p: string) => (cwd === "" ? p : p.slice(cwd.length + 1));

  const MAX_OPEN_FILES = 10;

  const toggle = (path: string) =>
    setSelected((s) =>
      s.includes(path)
        ? s.filter((p) => p !== path)
        : s.length >= MAX_OPEN_FILES
          ? s
          : [...s, path]
    );

  const timeQuery = () => {
    const q = new URLSearchParams();
    if (from) q.set("from", from);
    if (to) q.set("to", to);
    return q;
  };

  const openSameTab = () => {
    setViewItems((v) => selected.map((p) => v.find((it) => it.path === p) ?? { path: p }));
    if (!selected.includes(layout.active)) setLayout({ active: selected[0] });
    setMinimized(true);
    setMaximized(true);
  };

  const openNewTab = () => {
    const q = timeQuery();
    q.set("paths", selected.join("|"));
    window.open(`/files/${fileId}/logs?${q.toString()}`, "_blank");
  };

  // Alt/Option+click on a hit opens it straight into the maximized viewer
  const openFromSearch = (path: string, line?: number, maximize?: boolean) => {
    const item: ViewItem = { path, line, seq: nextJumpSeq() };
    setViewItems((v) =>
      v.some((it) => it.path === path) ? v.map((it) => (it.path === path ? item : it)) : [...v, item]
    );
    setLayout(showFile(layout, path));
    if (maximize) setMaximized(true);
  };

  /* A jump requested from another tab — a signature finding in Anomalies. It
     is consumed once and cleared, so returning to this tab later does not
     re-open the same file. */
  useEffect(() => {
    const st = logStateFor(fileId);
    const req = st.pendingOpen;
    if (!req) return;
    st.pendingOpen = undefined;
    setOpen(true);
    setMinimized(false);
    setMaximized(true);
    openFromSearch(req.path, req.line, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  });

  const closeViewItem = (path: string) => {
    setViewItems((v) => v.filter((it) => it.path !== path));
    logStateFor(fileId).views.delete(path); // closing a file starts it afresh
  };

  return (
    <section>
      <h2>Log Files</h2>
      <ArchiveSearch
        fileId={fileId}
        onOpen={openFromSearch}
        title="Global search — the whole tech-support file"
        cacheKey="global"
      />
      <button className="dropdown-btn bm-toggle" onClick={() => setShowBookmarks(!showBookmarks)}>
        Bookmarks ({bookmarks.list.length}) {showBookmarks ? "▴" : "▾"}
      </button>
      {showBookmarks && (
        <BookmarksPanel bookmarks={bookmarks} onOpen={(p, line) => openFromSearch(p, line, true)} />
      )}
      {!showBookmarks && bookmarks.error && <p className="error">{bookmarks.error}</p>}
      <button className="dropdown-btn" onClick={() => { setOpen(!open); setMinimized(false); }}>
        Select log files {open ? "▴" : "▾"}
      </button>

      {open && minimized && (
        <div className="minimized-bar">
          <span>
            {viewItems.length} file{viewItems.length === 1 ? "" : "s"} open
            {from || to ? " (time-filtered)" : ""}
          </span>
          <button onClick={() => setMinimized(false)}>Expand</button>
        </div>
      )}

      {open && !minimized && (
        <div className="picker">
          <div className="picker-time">
            <label>
              From
              <input type="datetime-local" value={from} onChange={(e) => setFrom(e.target.value)} />
            </label>
            <label>
              To
              <input type="datetime-local" value={to} onChange={(e) => setTo(e.target.value)} />
            </label>
            {(from || to) && (
              <button className="link-btn" onClick={() => { setFrom(""); setTo(""); }}>
                clear
              </button>
            )}
          </div>

          <ArchiveSearch
            fileId={fileId}
            onOpen={openFromSearch}
            title="Search within selected files"
            cacheKey="scoped"
            scopePaths={selected}
            placeholder={
              selected.length
                ? `Search the ${selected.length} selected file${selected.length === 1 ? "" : "s"}…`
                : "Check files below to restrict the search, or leave empty to search everything…"
            }
          />

          <div className="picker-cols">
            <div className="picker-col">
              <h3>Folder Location</h3>
              <button className="nav-btn" onClick={() => setCwd(cwd.split("/").slice(0, -1).join("/"))} disabled={cwd === ""}>
                ..
              </button>
              <button className="nav-btn" onClick={() => setCwd("")} disabled={cwd === ""}>
                /
              </button>
              <div className="picker-path">/{cwd}</div>
              <div className="picker-list">
                {folders.map((f) => (
                  <button key={f} className="folder-btn" onClick={() => setCwd(cwd ? `${cwd}/${f}` : f)}>
                    📁 {f}
                  </button>
                ))}
                {folders.length === 0 && <p className="muted">No subfolders</p>}
              </div>
            </div>

            <div className="picker-col">
              <h3>File Name</h3>
              <input
                className="file-filter"
                type="search"
                placeholder="Filter files…"
                value={fileFilter}
                onChange={(e) => setFileFilter(e.target.value)}
              />
              <div className="picker-list">
                <div className="file-row file-row-head">
                  <span />
                  <span>File Size</span>
                  <span>File Name</span>
                </div>
                {visible
                  .filter(
                    (e) =>
                      !fileFilter ||
                      e.path.toLowerCase().includes(fileFilter.toLowerCase())
                  )
                  .map((e) => (
                  <label key={e.path} className="file-row">
                    <input
                      type="checkbox"
                      checked={selected.includes(e.path)}
                      disabled={
                        !selected.includes(e.path) &&
                        selected.length >= MAX_OPEN_FILES
                      }
                      onChange={() => toggle(e.path)}
                    />
                    <span className="muted">{fmtSize(e.size)}</span>
                    <span title={e.path}>{relPath(e.path)}</span>
                  </label>
                ))}
                {visible.length === 0 && <p className="muted">No files</p>}
              </div>
            </div>

            <div className="picker-col">
              <h3>
                Selected Files ({selected.length}/{MAX_OPEN_FILES})
              </h3>
              <div className="picker-list">
                {selected.map((p) => (
                  <div key={p} className="selected-row">
                    <span title={p}>{p}</span>
                    <button className="link-btn" onClick={() => toggle(p)}>✕</button>
                  </div>
                ))}
                {selected.length === 0 && <p className="muted">Check files to add them</p>}
              </div>
              <div className="picker-actions">
                <button disabled={selected.length === 0} onClick={openSameTab}>
                  Open
                </button>
                <button disabled={selected.length === 0} onClick={openNewTab}>
                  Open files in new tab
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {viewItems.length > 0 && !maximized && (
        <div className="viewer-bar">
          <span>
            {viewItems.length} file{viewItems.length === 1 ? "" : "s"} open
          </span>
          <button onClick={() => setMaximized(true)}>Maximize</button>
          <button onClick={() => viewItems.forEach((it) => closeViewItem(it.path))}>Close all</button>
        </div>
      )}

      {!maximized &&
        viewItems.map((it) => (
          <LogContent
            key={it.path}
            fileId={fileId}
            path={it.path}
            from={from}
            to={to}
            jump={it}
            bookmarks={bookmarks}
            onClose={() => closeViewItem(it.path)}
          />
        ))}

      {maximized && viewItems.length > 0 && (
        <MaxViewer
          fileId={fileId}
          items={viewItems}
          from={from}
          to={to}
          layout={layout}
          setLayout={setLayout}
          bookmarks={bookmarks}
          onOpen={openFromSearch}
          onMinimize={() => setMaximized(false)}
          onClose={closeViewItem}
        />
      )}
    </section>
  );
}
