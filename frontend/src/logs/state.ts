import type { ViewerLayout } from "./MaxViewer";
import type { SearchMode } from "./query";
import type { SearchResult, ViewItem } from "./types";

/* Everything the Log Files tab holds, cached per tech-support file so that
   navigating to another left-hand tab and back does not discard opened files,
   search results or the picker state. Mirrors graphStateCache in App.tsx. */
export interface LogFilesState {
  open: boolean;
  minimized: boolean;
  cwd: string;
  selected: string[];
  from: string;
  to: string;
  viewItems: ViewItem[];
  maximized: boolean;
  fileFilter: string;
  query: string;
  results: SearchResult[] | null;
  scoped: string[]; // restrict the search to these paths
  /* A line the user asked to see from somewhere else — a signature finding in
     the Anomalies tab, say. The log viewer consumes it on mount and clears it,
     so it fires once rather than every time the tab is revisited. */
  pendingOpen?: { path: string; line: number };
  layout: ViewerLayout;
  /* reading position and search, per open file */
  views: Map<string, FileViewState>;
}

/* Where the reader is in one log file. The position is kept as a file line
   rather than a scroll offset, because the same line sits at a different
   height whenever the width, the filter or the view changes. */
export interface FileViewState {
  structured: boolean;
  offset: number;
  q: string;
  mode: SearchMode;
  show: "filter" | "highlight";
  seekLine?: number;
  jumpSeq?: number; // the last ViewItem.seq acted on
  anchor?: { line: number; char: number }; // the row at the top of the view
}

export function fileViewFor(fileId: string, path: string): FileViewState {
  const { views } = logStateFor(fileId);
  let v = views.get(path);
  if (!v) {
    v = { structured: true, offset: 0, q: "", mode: "search", show: "filter" };
    views.set(path, v);
  }
  return v;
}

let jumpSeq = 0;
export const nextJumpSeq = () => ++jumpSeq;

const MAX_CACHED_FILES = 3;
const logStateCache = new Map<string, LogFilesState>();

export function logStateFor(fileId: string): LogFilesState {
  let st = logStateCache.get(fileId);
  if (!st) {
    st = {
      open: false, minimized: false, cwd: "", selected: [], from: "", to: "",
      viewItems: [], maximized: false, fileFilter: "", query: "",
      results: null, scoped: [], pendingOpen: undefined,
      layout: { active: "", split: null, ratio: 0.5 }, views: new Map(),
    };
    logStateCache.set(fileId, st);
    while (logStateCache.size > MAX_CACHED_FILES) {
      const oldest = logStateCache.keys().next().value;
      if (oldest === undefined || oldest === fileId) break;
      logStateCache.delete(oldest);
    }
  }
  return st;
}
