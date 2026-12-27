import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Bookmarks } from "./bookmarks";
import { setColumnWidth, trackDrag, useColumnWidths } from "./columns";
import { normalizeTs, segments, wrapStarts } from "./layout";
import type { Range } from "./layout";
import { asServerQuery, parseLineQuery } from "./query";
import type { SearchMode } from "./query";
import { fileViewFor } from "./state";
import type { LogEntryRow, SearchResult, ViewItem } from "./types";

const ROW_H = 22; // px, fixed row height for virtualization
const PAGE_LIMIT = 50000; // lines per server page (matches backend)
const ROW_PAD = 12; // px either side of a row; with COL_GAP, matches app.css
const COL_GAP = 14;
const MIN_MSG_COLS = 20; // narrower than this, the table scrolls sideways
const MAX_AUTO_LABEL = 34; // characters; longer labels need a drag

interface FlatRow {
  entryIdx: number;
  /* the slice of the entry's message shown on this row */
  start: number;
  end: number;
  /* a break between blocks that are not adjacent in the file, like grep's -- */
  sep: boolean;
}

/* Fetched log content cache: keeps the last N opened files in memory so
   minimize/maximize and pane switching don't refetch. */
const CACHE_MAX_FILES = 15;
interface FileSpan {
  fileTotal: number;
  timestamped: number;
  first: string;
  last: string;
  structured: boolean;
}
interface Page {
  key: string;
  entries: LogEntryRow[];
  total: number;
  // File-wide figures that travel with the page, so an empty result can say
  // whether the filter excluded everything or the timestamps were never parsed.
  span: FileSpan | null;
}
const contentCache = new Map<string, Page>();

function cachePut(page: Page) {
  contentCache.delete(page.key);
  contentCache.set(page.key, page);
  while (contentCache.size > CACHE_MAX_FILES) {
    const oldest = contentCache.keys().next().value;
    if (oldest === undefined) break;
    contentCache.delete(oldest);
  }
}

/* The structured reply, as fetched for a page or for a jump target. */
function pageFrom(key: string, d: any): Page {
  const entries: LogEntryRow[] = d.entries ?? [];
  return {
    key,
    entries,
    total: d.total ?? entries.length,
    span: {
      fileTotal: Number(d.file_total) || entries.length,
      timestamped: Number(d.timestamped) || 0,
      first: String(d.first ?? ""),
      last: String(d.last ?? ""),
      structured: !!d.structured,
    },
  };
}

/* Raw text as rows. A time-filtered reply carries each line's own number,
   since its position in what is left no longer says where it came from. */
function rawEntries(text: string, numbered: boolean): LogEntryRow[] {
  const lines = text.split("\n");
  // a trailing newline yields one empty final line that is not a row
  if (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines.map((l, i) => {
    let msg = l.endsWith("\r") ? l.slice(0, -1) : l;
    let line = i + 1;
    if (numbered) {
      const tab = msg.indexOf("\t");
      line = Number(msg.slice(0, tab));
      msg = msg.slice(tab + 1);
    }
    return { ts: "", label: "", msg, line };
  });
}

/* A place the reader asked to go: a line, or a time to find the line for. */
type Target = { line: number } | { at: string };

/* Width of one character of the log font, measured rather than assumed. */
function measureChar(host: HTMLElement): number {
  const probe = document.createElement("span");
  probe.className = "vt-probe";
  probe.textContent = "0".repeat(100);
  host.appendChild(probe);
  const w = probe.getBoundingClientRect().width / 100;
  probe.remove();
  return w || 7.5;
}

export function LogContent({
  fileId,
  path,
  from,
  to,
  jump,
  bookmarks,
  onClose,
}: {
  fileId: string;
  path: string;
  from: string;
  to: string;
  jump: ViewItem;
  bookmarks: Bookmarks;
  onClose?: () => void;
}) {
  // Position and search outlive this component: it is unmounted whenever the
  // viewer is maximized or minimized, or another tab is opened.
  const [view] = useState(() => fileViewFor(fileId, path));
  const isNewJump = jump.line !== undefined && jump.seq !== view.jumpSeq;

  const [page, setPage] = useState<Page | null>(null);
  const [offset, setOffset] = useState(view.offset);
  const [err, setErr] = useState<string | null>(null);
  const [structured, setStructured] = useState(view.structured);
  const [scrollTop, setScrollTop] = useState(0);
  // in-file search, same query language as the archive search (including
  // -A/-B/-C), so a loaded file can be narrowed without another round trip
  const [q, setQ] = useState(view.q);
  const [mode, setMode] = useState<SearchMode>(view.mode);
  // "filter" shows only what matched; "highlight" shows the whole log with the
  // matches marked, for reading a hit among the lines around it
  const [show, setShow] = useState(view.show);
  const query = useMemo(() => parseLineQuery(q, mode), [q, mode]);

  // the line being pointed at; a new object each time, so asking for the same
  // line twice scrolls to it twice
  const [seek, setSeek] = useState<{ line: number } | null>(
    view.seekLine === undefined ? null : { line: view.seekLine }
  );
  // where to go next, until the page holding it is known
  const [target, setTarget] = useState<Target | null>(isNewJump ? { line: jump.line! } : null);
  const scrollToSeek = useRef(false);
  const [timeInput, setTimeInput] = useState<string | null>(null); // null = closed
  const [timeNote, setTimeNote] = useState<string | null>(null);

  useEffect(() => {
    Object.assign(view, { offset, structured, q, mode, show, seekLine: seek?.line });
  }, [view, offset, structured, q, mode, show, seek]);

  // A hit, finding or bookmark opened from elsewhere. If a filter is on it
  // could hide the very line asked for, so the view switches to highlighting.
  useEffect(() => {
    if (jump.line === undefined || jump.seq === view.jumpSeq) return;
    view.jumpSeq = jump.seq;
    const line = jump.line;
    setTarget((t) => (t && "line" in t && t.line === line ? t : { line }));
    if (q.trim()) setShow("highlight");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jump, view]);

  // Where the matches actually are in the whole file.
  //
  // The structured view holds one page of entries, so filtering it in the
  // browser only ever searched that page: a term whose hits lie past the page
  // boundary looked almost absent, while the archive-wide search reported the
  // real number. The server's search is indexed and can be scoped to a single
  // path, so it is asked for the true positions and the page count is shown as
  // what it is — a subset.
  const [fileMatches, setFileMatches] = useState<
    { lines: number[]; total: number; truncated: boolean } | null
  >(null);

  useEffect(() => {
    const trimmed = q.trim();
    if (trimmed.length < 2) {
      setFileMatches(null);
      return;
    }
    const ac = new AbortController();
    const timer = setTimeout(() => {
      const params = new URLSearchParams({ q: asServerQuery(trimmed, mode), paths: path, limit: "2000" });
      fetch(`/api/v1/files/${fileId}/search?${params.toString()}`, { signal: ac.signal })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
        .then((d) => {
          const lines: number[] = (d.results ?? [])
            .filter((r: SearchResult) => r.type === "line" && r.line_no)
            .map((r: SearchResult) => r.line_no as number)
            .sort((a: number, b: number) => a - b);
          setFileMatches({ lines, total: lines.length, truncated: Boolean(d.truncated) });
        })
        .catch(() => {
          // leave the page-local count as the only figure rather than a wrong one
        });
    }, 400);
    return () => {
      clearTimeout(timer);
      ac.abort();
    };
  }, [q, mode, fileId, path]);

  const gotoMatch = (dir: 1 | -1) => {
    const lines = fileMatches?.lines ?? [];
    if (lines.length === 0) return;
    const cur = seek?.line ?? 0;
    const next =
      dir === 1
        ? lines.find((l) => l > cur) ?? lines[0]
        : [...lines].reverse().find((l) => l < cur) ?? lines[lines.length - 1];
    setTarget({ line: next });
  };

  const contentKey = (off: number) =>
    [fileId, path, from, to, structured ? "t" + off : "r"].join("|");
  const cacheKey = contentKey(offset);
  // a page is only ever shown under the key it was loaded for, so rows from
  // the previous page can never be mistaken for the one being scrolled to
  const current = page?.key === cacheKey ? page : null;

  useEffect(() => {
    if (structured && target) return; // the target decides which page
    const hit = contentCache.get(cacheKey);
    setErr(null);
    if (hit) {
      setPage(hit);
      return;
    }
    const ac = new AbortController();
    const params = new URLSearchParams({ path });
    if (from) params.set("from", from);
    if (to) params.set("to", to);
    const filtered = Boolean(from || to);
    if (structured) {
      params.set("format", "structured");
      params.set("offset", String(offset));
    } else if (filtered) {
      params.set("numbered", "1");
    }
    fetch(`/api/v1/files/${fileId}/content?${params.toString()}`, { signal: ac.signal })
      .then(async (r): Promise<Page> => {
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        if (structured) return pageFrom(cacheKey, await r.json());
        const entries = rawEntries(await r.text(), filtered);
        return { key: cacheKey, entries, total: entries.length, span: null };
      })
      .then((p) => {
        // a time filter can leave fewer pages than the one being read
        if (structured && p.entries.length === 0 && p.total > 0 && offset > 0) {
          setOffset(0);
          return;
        }
        cachePut(p);
        setPage(p);
      })
      .catch(() => { if (!ac.signal.aborted) setErr("Could not load file."); });
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [cacheKey, target]);

  // Go to the target: straight there if the line is on the loaded page,
  // otherwise by asking the server which page holds it.
  useEffect(() => {
    if (!target) return;
    const arrive = (line: number) => {
      scrollToSeek.current = true;
      setSeek({ line });
      setTarget(null);
    };
    if ("line" in target) {
      const es = current?.entries;
      const onPage =
        !structured ||
        (current !== null && current.total <= PAGE_LIMIT) ||
        (es && es.length > 0 &&
          target.line >= (es[0].line ?? 0) && target.line <= (es[es.length - 1].line ?? 0));
      if (onPage) {
        arrive(target.line);
        return;
      }
    }
    const ac = new AbortController();
    const params = new URLSearchParams({ path, format: "structured" });
    if (from) params.set("from", from);
    if (to) params.set("to", to);
    if ("line" in target) params.set("line", String(target.line));
    else params.set("at", target.at);
    fetch(`/api/v1/files/${fileId}/content?${params.toString()}`, { signal: ac.signal })
      .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
      .then((d) => {
        const line = Number(d.target_line) || 0;
        if ("at" in target) {
          setTimeNote(line ? `nearest: ${d.target_ts}` : "no timestamps to search in this file");
        }
        if (structured) {
          const off = Number(d.offset) || 0;
          const p = pageFrom(contentKey(off), d);
          cachePut(p);
          setPage(p);
          setOffset(off);
        }
        if (line) arrive(line);
        else setTarget(null);
      })
      .catch(() => {
        if (ac.signal.aborted) return;
        if ("at" in target) setTimeNote("could not look up that time");
        setTarget(null); // fall back to loading the page as usual
      });
    return () => ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target]);

  // Raw view is the same list with one column.
  //
  // It used to be a bare <pre> of the whole file, which meant the search bar
  // and its context flags disappeared the moment you switched to it — exactly
  // when they are most wanted, since Raw view is where you go when the
  // structured columns are not showing what you need. Feeding raw lines through
  // the same pipeline as structured entries gets search, -A/-B context, block
  // separators, virtualisation and the maximized height for free, instead of
  // scrolling an unbounded blob.
  const viewEntries = current?.entries ?? null;
  const span = current?.span ?? null;
  const total = current?.total ?? 0;

  // Entries kept by the in-file search, plus their -A/-B context. Each kept
  // entry records whether it was a match (rather than context) and whether a
  // gap precedes it, so non-adjacent blocks can be separated the way grep
  // separates them with "--" instead of running together.
  const shownEntries = useMemo(() => {
    const entries = viewEntries;
    if (!entries) return null;
    if (query.empty) {
      return entries.map((e) => ({ e, match: false, gap: false }));
    }
    if (show === "highlight") {
      return entries.map((e) => {
        const line = `${e.ts} ${e.label} ${e.msg}`;
        return { e, match: query.match(line, e.msg) && query.keep(line), gap: false };
      });
    }
    const matched = new Set<number>();
    const keep = new Set<number>();
    entries.forEach((e, i) => {
      if (query.match(`${e.ts} ${e.label} ${e.msg}`, e.msg)) {
        matched.add(i);
        keep.add(i);
        for (let k = 1; k <= query.before; k++) if (i - k >= 0) keep.add(i - k);
        for (let k = 1; k <= query.after; k++) if (i + k < entries.length) keep.add(i + k);
      }
    });
    const out: { e: LogEntryRow; match: boolean; gap: boolean }[] = [];
    let prev = -1;
    for (let i = 0; i < entries.length; i++) {
      if (!keep.has(i)) continue;
      // the field filter runs over matches and context alike, as piping to
      // awk would
      if (!query.keep(`${entries[i].ts} ${entries[i].label} ${entries[i].msg}`)) continue;
      out.push({ e: entries[i], match: matched.has(i), gap: prev >= 0 && i > prev + 1 });
      prev = i;
    }
    return out;
  }, [viewEntries, query, show]);

  const matchCount = useMemo(() => {
    if (!viewEntries || query.empty) return 0;
    let n = 0;
    for (const e of viewEntries) {
      const line = `${e.ts} ${e.label} ${e.msg}`;
      if (query.match(line, e.msg) && query.keep(line)) n++;
    }
    return n;
  }, [viewEntries, query]);

  /* ---------- column and wrap widths ---------- */

  const [body, setBody] = useState<HTMLDivElement | null>(null);
  const headRef = useRef<HTMLDivElement | null>(null);
  const [pane, setPane] = useState({ w: 0, h: 0 });
  const [charW, setCharW] = useState(0);
  useLayoutEffect(() => {
    if (!body) return;
    const measure = () => {
      // a hidden pane measures zero; keep the last real size for its return
      if (body.clientWidth === 0) return;
      setPane((p) =>
        p.w === body.clientWidth && p.h === body.clientHeight
          ? p
          : { w: body.clientWidth, h: body.clientHeight }
      );
      setCharW(measureChar(body));
    };
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(body);
    return () => ro.disconnect();
  }, [body]);

  const dragged = useColumnWidths();
  const fit = useMemo(() => {
    let ts = 9, label = 5, line = 1;
    for (const e of viewEntries ?? []) {
      if (e.ts.length > ts) ts = e.ts.length;
      if (e.label.length > label) label = e.label.length;
      if (e.line !== undefined && e.line > line) line = e.line;
    }
    return { ts, label: Math.min(label, MAX_AUTO_LABEL), line: String(line).length };
  }, [viewEntries]);
  const lineW = Math.ceil(fit.line * charW) + 22; // number plus the star
  const tsW = structured ? dragged.ts ?? Math.ceil(fit.ts * charW) + 2 : 0;
  const labelW = structured ? dragged.label ?? Math.ceil(fit.label * charW) + 2 : 0;
  const fixedW = 2 * ROW_PAD + lineW + COL_GAP + (structured ? tsW + labelW + 2 * COL_GAP : 0);
  const minMsgW = Math.ceil(MIN_MSG_COLS * charW);
  const wrapCols = charW ? Math.max(MIN_MSG_COLS, Math.floor((pane.w - fixedW) / charW)) : 0;
  const rowStyle = {
    gridTemplateColumns:
      `${lineW}px ` + (structured ? `${tsW}px ${labelW}px ` : "") + `minmax(${minMsgW}px, 1fr)`,
    minWidth: fixedW + minMsgW,
  };

  const startResize = (col: "ts" | "label", e: { clientX: number; preventDefault(): void }) => {
    e.preventDefault();
    const from = col === "ts" ? tsW : labelW;
    trackDrag(e.clientX, (dx) => setColumnWidth(col, from + dx));
  };

  // Flatten entries into uniform-height display rows, cutting long messages to
  // the width available. entryRow maps an entry to its first row.
  const { rows, entryRow } = useMemo(() => {
    const rows: FlatRow[] = [];
    const entryRow: number[] = [];
    if (shownEntries && wrapCols > 0) {
      shownEntries.forEach((s, i) => {
        // a break between blocks that are not adjacent in the file
        if (s.gap) rows.push({ entryIdx: i, start: 0, end: 0, sep: true });
        entryRow.push(rows.length);
        const starts = wrapStarts(s.e.msg, wrapCols);
        starts.forEach((start, j) =>
          rows.push({ entryIdx: i, start, end: starts[j + 1] ?? s.e.msg.length, sep: false })
        );
      });
    }
    return { rows, entryRow };
  }, [shownEntries, wrapCols]);

  // Find the highlighted row by its source line number.
  //
  // Using the entry's index here was wrong: blank lines are dropped,
  // continuation lines are kept, and a GlobalProtect log can put two entries on
  // one physical line, so index and file line drift apart — by thousands of
  // rows in a large log. A search hit reports a *file* line, so the entry
  // carrying that line is what has to be found. The nearest entry at or before
  // the target is used, since the hit may land on a line the structured view
  // folded into the entry above it.
  const nearestEntry = (line: number): number => {
    let best = -1;
    for (let i = 0; shownEntries && i < shownEntries.length; i++) {
      const ln = shownEntries[i].e.line;
      if (ln === undefined) continue;
      if (ln === line) return i;
      if (ln < line) best = i;
      else break; // line numbers only increase
    }
    return best;
  };
  const hlEntryIdx = useMemo(
    () => (seek ? nearestEntry(seek.line) : -1),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [seek, shownEntries]
  );

  // remember the row at the top as a position in the file
  const saveAnchor = (top: number) => {
    const r = rows[Math.min(rows.length - 1, Math.max(0, Math.round(top / ROW_H)))];
    const line = r && shownEntries?.[r.entryIdx]?.e.line;
    if (line !== undefined) view.anchor = { line, char: r.start };
  };

  // Whenever the rows change — another page, filter, width or view — put the
  // reader back on the line they were on, or on the one they asked for.
  const paneVisible = pane.h > 0;
  useLayoutEffect(() => {
    if (!body || !paneVisible || rows.length === 0) return;
    let top = 0;
    if (scrollToSeek.current && seek) {
      scrollToSeek.current = false;
      const row = entryRow[Math.max(0, hlEntryIdx)] ?? 0;
      top = Math.max(0, row * ROW_H - body.clientHeight / 2);
    } else if (view.anchor) {
      const i = Math.max(0, nearestEntry(view.anchor.line));
      let row = entryRow[i] ?? 0;
      while (rows[row + 1]?.entryIdx === i && !rows[row + 1].sep && rows[row + 1].start <= view.anchor.char) row++;
      top = row * ROW_H;
    }
    body.scrollTop = top;
    setScrollTop(body.scrollTop);
    saveAnchor(body.scrollTop);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [body, paneVisible, rows, seek]);

  const turnPage = (to: number) => {
    view.anchor = undefined; // a new page starts at its top
    setOffset(to);
  };

  const openTimeInput = () => {
    const top = rows[Math.floor(scrollTop / ROW_H)];
    const ts = (top && shownEntries?.[top.entryIdx]?.e.ts) || span?.first || "";
    setTimeInput(normalizeTs(ts).replace(" ", "T").slice(0, 19));
    setTimeNote(null);
  };
  const goToTime = () => {
    if (!timeInput) return;
    setTimeNote(null);
    if (q.trim()) setShow("highlight"); // the entry nearest that time may not match a filter
    setTarget({ at: timeInput });
  };

  // One entry can fill many rows, so its highlights are worked out once per
  // render rather than once per row.
  const rangeCache = new Map<number, Range[]>();
  const rangesOf = (idx: number, msg: string): Range[] => {
    let r = rangeCache.get(idx);
    if (!r) {
      r = query.ranges(msg);
      rangeCache.set(idx, r);
    }
    return r;
  };
  const marked = (text: string, start: number, end: number, ranges: Range[]) =>
    ranges.length === 0
      ? text.slice(start, end)
      : segments(text, start, end, ranges).map((s, i) =>
          s.hit ? <mark key={i} className="lt-hit">{s.text}</mark> : s.text
        );

  // virtual window: render only rows in (and around) the viewport
  const viewH = pane.h || 520;
  const winStart = Math.max(0, Math.floor(scrollTop / ROW_H) - 20);
  const winEnd = Math.min(rows.length, Math.ceil((scrollTop + viewH) / ROW_H) + 20);
  const padTop = winStart * ROW_H;
  const padBottom = (rows.length - winEnd) * ROW_H;

  return (
    <div className="log-block">
      <h3 className="log-title">
        <span className="log-title-path">{path}</span>
        <span className="log-title-actions">
          <select
            className="log-mode"
            value={mode}
            onChange={(e) => setMode(e.target.value as SearchMode)}
            title={
              "Search: words with AND / OR / NOT, parentheses and \"quoted phrases\".\n" +
              "Regex: the whole box is one regular expression, so ( ) | ! ^ $ keep\n" +
              "their regex meaning. The same characters mean different things in\n" +
              "each, so the mode is chosen rather than guessed."
            }
          >
            <option value="search">Search</option>
            <option value="regex">Regex</option>
          </select>
          {(
            <input
              className="log-search"
              type="search"
              placeholder={
                mode === "regex"
                  ? "regular expression…  ^enforcer exception IPv4 \\d{1,3}(?:\\.\\d{1,3}){3}"
                  : "search this file…  ospf AND down · -A 3 · | $2 > 10000"
              }
              title={
                "Same syntax as the archive search:\n" +
                "  AND / OR / NOT (also && || !), parentheses\n" +
                '  bare terms are regexes, "quoted" terms are literal\n  /regex/ for a pattern using ( ) | or ! — e.g. /(?:up|down)\\d+/\n' +
                "  -A n / -B n / -C n for lines after / before / around a match\n" +
                "  | $2 > 10000   filter by field value, like piping to awk\n" +
                "     $1, $2, … count from the message (timestamp and label skipped)\n" +
                "     $0 is the whole line; operators > >= < <= == != ~ !~\n" +
                "     combine with AND / OR, e.g. | $2 > 1000 AND $1 ~ userid\n" +
                "     -F sets the separator: | -F',' $3 > 500  (longer than one\n" +
                "     character is treated as a regex, e.g. -F'\\s*:\\s*')"
              }
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
          )}
          <select
            className="log-mode"
            value={show}
            onChange={(e) => setShow(e.target.value as typeof show)}
            title={
              "Filter: show only the lines that match, with any -A/-B context.\n" +
              "Highlight: show every line, with the matches marked."
            }
          >
            <option value="filter">Filter</option>
            <option value="highlight">Highlight</option>
          </select>
          {!query.empty && (
            <>
              <span className="log-search-count">
                {fileMatches
                  ? `${fileMatches.truncated ? "first " : ""}${fileMatches.total} in file`
                  : `${matchCount} match${matchCount === 1 ? "" : "es"}`}
              </span>
              {/* The page count is shown separately when it differs, so a small
                  number on screen is never mistaken for the file's total. */}
              {fileMatches && fileMatches.total !== matchCount && (
                <span className="log-search-count log-search-page" title={
                  `This page holds ${matchCount} of the ${fileMatches.total} matches in the file. ` +
                  `Use \u2039 \u203a to step through all of them.`
                }>
                  {matchCount} on this page
                </span>
              )}
              {fileMatches && fileMatches.total > 0 && (
                <>
                  <button className="view-toggle" title="Previous match in this file"
                    onClick={() => gotoMatch(-1)}>&#8249;</button>
                  <button className="view-toggle" title="Next match in this file"
                    onClick={() => gotoMatch(1)}>&#8250;</button>
                </>
              )}
            </>
          )}
          {query.filterText && (
            <span className="log-filter-tag" title="Field filter applied to matches and context alike">
              | {query.filterText}
            </span>
          )}
          {query.anchorHint && matchCount === 0 && (
            <span className="log-filter-bad" title={query.anchorHint}>
              anchored — see why
            </span>
          )}
          {query.filterError && (
            <span className="log-filter-bad" title={query.filterError}>
              filter ignored
            </span>
          )}
          {timeInput === null ? (
            <button className="view-toggle" onClick={openTimeInput}>Go to time</button>
          ) : (
            <form className="log-goto" onSubmit={(e) => { e.preventDefault(); goToTime(); }}>
              <input
                type="datetime-local"
                step="1"
                autoFocus
                value={timeInput}
                onChange={(e) => setTimeInput(e.target.value)}
              />
              <button className="view-toggle" type="submit" disabled={!timeInput}>Go</button>
              <button className="view-toggle" type="button" title="Close"
                onClick={() => { setTimeInput(null); setTimeNote(null); }}>✕</button>
              {timeNote && <span className="log-search-count">{timeNote}</span>}
            </form>
          )}
          <button className="view-toggle" onClick={() => setStructured(!structured)}>
            {structured ? "Raw view" : "Table view"}
          </button>
          {onClose && (
            <button className="view-toggle log-close" onClick={onClose} title="Close this file">
              ✕
            </button>
          )}
        </span>
      </h3>
      {err && <p className="error">{err}</p>}
      {viewEntries === null && !err && <p className="muted">Loading…</p>}
      {viewEntries !== null && (
        <div className={"vt-wrap" + (structured ? "" : " vt-raw")}>
          {structured && total > PAGE_LIMIT && (
            <div className="pager">
              <button disabled={offset === 0} onClick={() => turnPage(offset - PAGE_LIMIT)}>
                ‹ Prev
              </button>
              <span>
                lines {(offset + 1).toLocaleString()}–{Math.min(offset + PAGE_LIMIT, total).toLocaleString()} of {total.toLocaleString()}
              </span>
              <button
                disabled={offset + PAGE_LIMIT >= total}
                onClick={() => turnPage(offset + PAGE_LIMIT)}
              >
                Next ›
              </button>
            </div>
          )}
          <div className="vt-head-clip">
            <div className="vt-head" ref={headRef} style={rowStyle}>
              <span className="vt-head-ln" title="Line number in the file">Line</span>
              {structured ? (
                <>
                  <span className="vt-head-col">
                    Timestamp
                    <span className="col-grip" title="Drag to resize; double-click to fit"
                      onPointerDown={(e) => startResize("ts", e)}
                      onDoubleClick={() => setColumnWidth("ts", undefined)} />
                  </span>
                  <span className="vt-head-col">
                    Label
                    <span className="col-grip" title="Drag to resize; double-click to fit"
                      onPointerDown={(e) => startResize("label", e)}
                      onDoubleClick={() => setColumnWidth("label", undefined)} />
                  </span>
                  <span>Message</span>
                </>
              ) : (
                <span className="vt-head-raw">{path} &mdash; raw</span>
              )}
            </div>
          </div>
          <div
            className="vt-body"
            ref={setBody}
            onScroll={(e) => {
              const el = e.currentTarget;
              if (el.clientHeight === 0) return; // hidden, not scrolled
              setScrollTop(el.scrollTop);
              saveAnchor(el.scrollTop);
              if (headRef.current) headRef.current.style.transform = `translateX(${-el.scrollLeft}px)`;
            }}
          >
            <div style={{ height: padTop }} />
            {rows.slice(winStart, winEnd).map((r, k) => {
              if (r.sep) {
                return (
                  <div key={winStart + k} className="vt-row vt-sep">
                    <span className="vt-sep-mark">⋯</span>
                  </div>
                );
              }
              const { e, match } = shownEntries![r.entryIdx];
              const first = r.start === 0;
              const saved = first && e.line !== undefined && bookmarks.has(path, e.line);
              // context lines are not marked in the filtered view: they are
              // there for being near a match, not for being one
              const mark = !query.empty && match;
              return (
                <div
                  key={winStart + k}
                  style={rowStyle}
                  className={
                    "vt-row" +
                    (r.entryIdx === hlEntryIdx && first ? " hl-vt" : "") +
                    (!query.empty && show === "filter" && !match ? " vt-ctx" : "") +
                    /* One structured record wraps over several display rows,
                       so the banding follows the record rather than the row —
                       otherwise the stripes cut through the middle of a
                       message and make it harder to read, not easier. */
                    (span?.structured ? (r.entryIdx % 2 ? " vt-rec-b" : " vt-rec-a") : "")
                  }
                >
                  {first && e.line !== undefined ? (
                    <button
                      className={"lt-ln" + (saved ? " lt-ln-saved" : "")}
                      title={saved ? "Remove bookmark" : "Bookmark this line"}
                      onClick={() => bookmarks.toggle({ path, line: e.line!, ts: e.ts, text: e.msg.slice(0, 500) })}
                    >
                      <span className="lt-star">{saved ? "★" : "☆"}</span>
                      {e.line}
                    </button>
                  ) : (
                    <span />
                  )}
                  {structured && (
                    <>
                      <span className="lt-ts" title={first ? e.ts : undefined}>
                        {first && marked(e.ts, 0, e.ts.length, mark ? query.ranges(e.ts) : [])}
                      </span>
                      <span className="lt-label" title={first ? e.label : undefined}>
                        {first && marked(e.label, 0, e.label.length, mark ? query.ranges(e.label) : [])}
                      </span>
                    </>
                  )}
                  <span className="lt-msg">
                    {marked(e.msg, r.start, r.end, mark ? rangesOf(r.entryIdx, e.msg) : [])}
                  </span>
                </div>
              );
            })}
            <div style={{ height: padBottom }} />
            {shownEntries?.length === 0 && (
              <p className="muted">
                {!structured ? (
                  <>(nothing matches &mdash; clear the search)</>
                ) : span && span.timestamped === 0 && span.fileTotal > 0 ? (
                  <>
                    None of this file&rsquo;s {span.fileTotal.toLocaleString()} lines carry a
                    timestamp the parser recognises, so a time filter cannot match any of them.
                    Clear the filter, or use Raw view.
                  </>
                ) : span && (from || to) && span.first ? (
                  <>
                    No entries between {from || "the start"} and {to || "the end"}. This file holds{" "}
                    {span.fileTotal.toLocaleString()} entries spanning {span.first} to {span.last}.
                  </>
                ) : (
                  <>(no entries — try Raw view or clear the time filter)</>
                )}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
