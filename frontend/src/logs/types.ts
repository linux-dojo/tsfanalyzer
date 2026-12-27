export interface Entry {
  path: string;
  size: number;
}

export interface ContextLine {
  line_no: number;
  text: string;
  before: boolean;
}

export interface SearchResult {
  type: "file" | "line";
  path: string;
  line_no?: number;
  text?: string;
  context?: ContextLine[]; // grep-style -A / -B lines
  // matched the search but not the field filter; kept as the anchor for
  // context lines that did pass
  filtered?: boolean;
}

export interface LogEntryRow {
  ts: string;
  label: string;
  msg: string;
  /* the 1-based line number in the source file this entry came from; a search
     hit reports a file line, which is not the same as an index into this list */
  line?: number;
}

export interface ViewItem {
  path: string;
  line?: number; // jump target from a search hit or bookmark
  /* identifies one request to jump, so it is acted on once: coming back to a
     file must return to where the reader was, not to the hit that opened it */
  seq?: number;
}
