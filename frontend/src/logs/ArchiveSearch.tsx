import { useEffect, useRef, useState } from "react";
import { asServerQuery, continuesPrevious } from "./query";
import type { SearchMode } from "./query";
import { logStateFor } from "./state";
import type { SearchResult } from "./types";

/* Archive-wide search. Used twice: once unrestricted (global) and once
   scoped to the files chosen in the picker. Supports the shared query
   language including grep-style -A/-B/-C, which is sent to the backend. */
export function ArchiveSearch({
  fileId,
  onOpen,
  title,
  cacheKey,
  scopePaths,
  placeholder,
}: {
  fileId: string;
  onOpen: (path: string, line?: number, maximize?: boolean) => void;
  title: string;
  cacheKey: "global" | "scoped";
  scopePaths?: string[];
  placeholder?: string;
}) {
  const saved = logStateFor(fileId);
  const [query, setQuery] = useState(cacheKey === "global" ? saved.query : "");
  const [mode, setMode] = useState<SearchMode>("search");
  const [results, setResults] = useState<SearchResult[] | null>(
    cacheKey === "global" ? saved.results : null
  );
  const [searching, setSearching] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  // a failed request must never look like "no matches"
  const [error, setError] = useState<string | null>(null);
  const [truncated, setTruncated] = useState(false);
  const [cappedFiles, setCappedFiles] = useState<string[]>([]);
  // partial results because the deadline hit, rather than a dead request
  const [timedOut, setTimedOut] = useState(false);
  const [scanned, setScanned] = useState<{ scanned: number; candidates: number } | null>(null);
  // the "| $2 > 10" clause the server applied, and why it ignored a bad one
  const [filterText, setFilterText] = useState("");
  const [filterError, setFilterError] = useState("");

  // Guards against a slow earlier response overwriting a newer one. Without
  // this, changing the query or the file scope mid-flight could show stale
  // results, or clobber good results with an older empty set.
  const seqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  // the global search box and its results survive leaving the tab
  useEffect(() => {
    if (cacheKey !== "global") return;
    const st = logStateFor(fileId);
    st.query = query;
    st.results = results;
  }, [cacheKey, fileId, query, results]);

  const scopeKey = (scopePaths ?? []).join("|");

  useEffect(() => {
    const trimmed = query.trim();
    if (trimmed.length < 2) {
      abortRef.current?.abort();
      seqRef.current++; // invalidate anything in flight
      setResults(null);
      setError(null);
      setSearching(false); // otherwise "Searching…" could stick forever
      return;
    }
    setSearching(true);
    setError(null);

    const t = setTimeout(() => {
      // supersede any request still running: they scan the whole archive, so
      // leaving them to finish is both slow and a source of stale results
      abortRef.current?.abort();
      const ac = new AbortController();
      abortRef.current = ac;
      const seq = ++seqRef.current;

      const p = new URLSearchParams({ q: asServerQuery(trimmed, mode) });
      if (scopeKey) p.set("paths", scopeKey);

      fetch(`/api/v1/files/${fileId}/search?${p.toString()}`, { signal: ac.signal })
        .then(async (r) => {
          if (!r.ok) {
            let detail = `HTTP ${r.status}`;
            try {
              const body = await r.json();
              if (body?.error) detail += ` — ${body.error}`;
            } catch {
              /* not JSON; the status alone is the message */
            }
            throw new Error(detail);
          }
          return r.json();
        })
        .then((d) => {
          if (seq !== seqRef.current) return; // a newer search has taken over
          setResults(d.results ?? []);
          setTruncated(Boolean(d.truncated));
          setCappedFiles(d.capped_files ?? []);
          setTimedOut(Boolean(d.timed_out));
          setFilterText(typeof d.filter === "string" ? d.filter : "");
          setFilterError(typeof d.filter_error === "string" ? d.filter_error : "");
          setScanned(
            d.indexed
              ? { scanned: Number(d.scanned) || 0, candidates: Number(d.candidates) || 0 }
              : null
          );
          setSearching(false);
        })
        .catch((err: unknown) => {
          if (seq !== seqRef.current) return;
          const name = (err as { name?: string })?.name;
          if (name === "AbortError") return; // superseded on purpose
          setError((err as Error)?.message || "search failed");
          setResults(null); // NOT [] — an error is not "no matches"
          setSearching(false);
        });
    }, 450);

    return () => clearTimeout(t);
  }, [query, mode, fileId, scopeKey]);

  const lineHits = (results ?? []).filter((r) => r.type === "line").length;

  return (
    <div className="search-wrap">
      <div className="search-head">
        <span className="search-title">{title}</span>
        {scopeKey && (
          <span className="search-scope">
            {(scopePaths ?? []).length} file{(scopePaths ?? []).length === 1 ? "" : "s"}
          </span>
        )}
        {results !== null && (
          <>
            <span className="muted">
              {truncated ? "first " : ""}
              {results.length} result{results.length === 1 ? "" : "s"}
              {lineHits !== results.length ? ` (${lineHits} line)` : ""}
            </span>
            {truncated && (
              <span
                className="search-capped"
                title="The result cap stopped the scan early — narrow the query or restrict it to specific files to see the rest."
              >
                more exist
              </span>
            )}
            {cappedFiles.length > 0 && (
              <span
                className="search-capped"
                title={"Per-file cap reached in:\n" + cappedFiles.join("\n")}
              >
                {cappedFiles.length} file{cappedFiles.length === 1 ? "" : "s"} capped
              </span>
            )}
            {timedOut && (
              <span
                className="search-capped"
                title="The search ran out of time and stopped early, so these results are partial. Narrow the query or restrict it to specific files."
              >
                partial — timed out
              </span>
            )}
            {filterText && (
              <span
                className="log-filter-tag"
                title="Field filter, applied to matched lines and their context alike"
              >
                | {filterText}
              </span>
            )}
            {filterError && (
              <span className="search-capped" title={filterError}>
                filter ignored
              </span>
            )}
            {scanned && (
              <span
                className="muted search-scanned"
                title={
                  "The search index narrowed the archive to " +
                  scanned.candidates +
                  " candidate file(s); " +
                  scanned.scanned +
                  " were read."
                }
              >
                {scanned.scanned} file{scanned.scanned === 1 ? "" : "s"} read
              </span>
            )}
            <button className="link-btn" onClick={() => setCollapsed(!collapsed)}>
              {collapsed ? "show" : "hide"}
            </button>
            <button className="link-btn" onClick={() => { setQuery(""); setResults(null); }}>
              clear
            </button>
          </>
        )}
      </div>
      <div className="search-row">
      <select
        className="search-mode"
        value={mode}
        onChange={(e) => setMode(e.target.value as SearchMode)}
        title={
          "Search: words with AND / OR / NOT, parentheses and \"quoted phrases\".\n" +
          "Regex: the whole box is one regular expression, so ( ) | ! ^ $ keep\n" +
          "their regex meaning rather than being read as operators."
        }
      >
        <option value="search">Search</option>
        <option value="regex">Regex</option>
      </select>
      <input
        className="search-input"
        type="search"
        placeholder={
          placeholder ??
          (mode === "regex"
            ? "regular expression…  ^enforcer exception IPv4 \\d{1,3}(?:\\.\\d{1,3}){3}"
            : 'Search…  ospf AND down · "phrase" · -A 3 -B 2 · | $2 > 10000')
        }
        title={
          "AND / OR / NOT (also && || !), parentheses\n" +
          'bare terms are regexes, "quoted" terms match literally\n/regex/ for a pattern using ( ) | or ! — e.g. /(?:up|down)\\d+/\n' +
          "-A n / -B n / -C n show lines after / before / around each match\n\n" +
          "| $2 > 10000   filter by field value, like piping to awk\n" +
          "   $1, $2, … count from the message (timestamp and label skipped)\n" +
          "   $0 is the whole line; operators > >= < <= == != ~ !~\n" +
          "   combine with AND / OR:  pkt_recv -A 10 | $2 > 1000 AND $1 ~ rx\n" +
          "   -F sets the separator:  sessions | -F',' $3 > 500\n" +
          "      one character is literal, longer is a regex: -F'\\s*:\\s*'\n" +
          "   the filter applies to matched lines and their context alike\n\n" +
          "Click a hit to open it below; Alt/Option+click opens it maximized."
        }
        value={query}
        onChange={(e) => setQuery(e.target.value)}
      />
      </div>
      {searching && <p className="muted">Searching the archive…</p>}
      {error && !searching && (
        <p className="error">
          Search failed: {error}. The archive is scanned per query, so a very
          large file can time out — try restricting the search to specific files.
        </p>
      )}
      {results !== null && !searching && !collapsed && (
        <div className="search-results">
          {results.map((r, i) => (
            <div
              key={i}
              className={
                "result-item" +
                // a rule above each block that does not continue the previous
                // one, so consecutive hits never run together
                (i > 0 && !continuesPrevious(results[i - 1], r) ? " result-break" : "")
              }
            >
              <button
                className={"result-row" + (r.filtered ? " result-row-filtered" : "")}
                onClick={(e) => onOpen(r.path, r.type === "line" ? r.line_no : undefined, e.altKey)}
                title={
                  (r.type === "line" ? `${r.path} (line ${r.line_no})` : r.path) +
                  "\nAlt/Option+click to open maximized" +
                  (r.filtered
                    ? "\n\nThis line matched the search but not the field filter;" +
                      " it is shown because context lines below did pass."
                    : "")
                }
              >
                <span className="result-main">
                  <span className="result-path">{r.path}</span>
                  {r.type === "line" && (
                    <span className="result-text">
                      {r.line_no}: {r.text}
                    </span>
                  )}
                </span>
                <span className={r.type === "file" ? "tag tag-file" : "tag tag-line"}>
                  {r.type === "file" ? "log file" : "log line"}
                </span>
              </button>
              {(r.context ?? []).length > 0 && (
                <div className="result-context">
                  {(r.context ?? []).map((c, k) => (
                    <div key={k} className={"ctx-line" + (c.before ? " ctx-before" : " ctx-after")}>
                      <span className="ctx-no">{c.line_no}</span>
                      <span className="ctx-text">{c.text}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ))}
          {results.length === 0 && <p className="muted">No matches.</p>}
        </div>
      )}
    </div>
  );
}
