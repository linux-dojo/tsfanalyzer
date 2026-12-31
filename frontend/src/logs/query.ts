import { findRanges } from "./layout";
import type { Range } from "./layout";
import type { SearchResult } from "./types";

/* ---------- shared search query language ----------
   Same grammar as the backend (parser/search.go) so the archive-wide search
   and the in-file search behave identically:
     ospf AND down · tunnel OR ipsec · NOT · "exact phrase" · regex terms
     · parentheses · grep-style -A / -B / -C context
   Bare terms are regular expressions; quoted terms match literally. */

/* Two results continue one another when they are consecutive lines of the
   same file — anything else starts a new block and gets a rule above it, the
   way grep separates groups with "--". */
export function continuesPrevious(prev: SearchResult, cur: SearchResult): boolean {
  if (prev.path !== cur.path) return false;
  if (prev.type !== "line" || cur.type !== "line") return false;
  const prevEnd = (prev.context ?? []).reduce(
    (m, c) => Math.max(m, c.line_no),
    prev.line_no ?? 0
  );
  const curStart = (cur.context ?? []).reduce(
    (m, c) => Math.min(m, c.line_no),
    cur.line_no ?? 0
  );
  return curStart <= prevEnd + 1;
}

/* Two ways to search one box, chosen explicitly rather than guessed.

   "Search" is the grep-style boolean language: words, AND/OR/NOT, parentheses,
   quoted phrases. "Regex" treats the whole box as one regular expression.
   They cannot be inferred from the text, because the same characters mean
   different things in each — "(" opens a group in one and a precedence group
   in the other, "|" is alternation in one and OR in the other. */
export type SearchMode = "search" | "regex";

/* The agent's process/thread tag, kept at the front of a message so a thread's
   story stays followable. It has to come off before an anchored pattern is
   tried, or "^" can never reach the text the reader is looking at. */
export const PT_TAG_RE = /^\s*P\s*\d+\s*-\s*T\s*\d+\s+/;
export function stripPTTag(s: string): string {
  return s.replace(PT_TAG_RE, "");
}


export interface LineQuery {
  empty: boolean;
  before: number;
  after: number;
  /* msg is the message column alone. Regex mode matches against it, so "^"
     anchors where the reader sees the line starting. Against the raw file a
     GlobalProtect line begins "(P3872-T15540)Debug(3603): 08/31/26 …", so an
     anchored pattern like ^enforcer can never match — which is silent and
     baffling, and is exactly what a mode switch is for. */
  match: (line: string, msg?: string) => boolean;
  /* where the searched-for text occurs, for highlighting. Terms under NOT
     are left out: they are what the reader asked not to see. */
  ranges: (text: string) => Range[];
  /* set when the pattern is anchored but could not match the full line, so
     the UI can explain the miss instead of showing an empty result */
  anchorHint?: string;
  /* the trailing "| $2 > 10" clause: keeps lines whose fields pass a test */
  keep: (line: string) => boolean;
  filterText: string;
  filterError: string;
}

export const CONTEXT_FLAG_RE = /(^|\s)-([ABC])\s*(\d+)/gi;
export const MAX_CONTEXT = 30;

/* ---------- awk-style field filter (mirrors parser/fieldfilter.go) ----------
   Fields are counted from the message: a leading timestamp and severity /
   subsystem label are skipped, so on
     2026/08/04 21:00:20 medium general pkt_recv 4523
   $1 is "pkt_recv" and $2 is "4523". $0 is the whole line. */

export const TS_DATE_RE = /^\d{4}[-/]\d{2}[-/]\d{2}([T ]|$)/;
export const TS_TIME_RE = /^\d{1,2}:\d{2}(:\d{2})?([.,]\d+)?$/;
export const TS_MON_RE = /^(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)$/i;
export const TS_DAY_RE = /^\d{1,2}$/;
export const LOG_LABEL_RE =
  /^(critical|high|medium|low|informational|info|debug|warn|warning|error|err|notice|alert|emerg)$/i;
export const BARE_WORD_RE = /^[A-Za-z_-][A-Za-z0-9_-]*$/;

/* offset at which the message begins, past any timestamp and severity label */
export function messageStart(line: string): number {
  const toks: { s: string; off: number }[] = [];
  const re = /[^\s]+/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line)) !== null) toks.push({ s: m[0], off: m.index });

  let i = 0;
  if (i < toks.length && TS_DATE_RE.test(toks[i].s)) i++;
  else if (i + 1 < toks.length && TS_MON_RE.test(toks[i].s) && TS_DAY_RE.test(toks[i + 1].s)) i += 2;
  if (i < toks.length && TS_TIME_RE.test(toks[i].s)) i++;
  if (i > 0 && i < toks.length && LOG_LABEL_RE.test(toks[i].s)) {
    i++;
    if (i < toks.length && BARE_WORD_RE.test(toks[i].s)) i++;
  }
  return i >= toks.length ? line.length : toks[i].off;
}

export function messageFields(line: string): string[] {
  const msg = line.slice(messageStart(line));
  return msg.trim() === "" ? [] : msg.split(/\s+/).filter(Boolean);
}

/* -F splitting: empty fields are kept (with an explicit separator an empty
   field is data), and each field is trimmed. */
export function messageFieldsSep(line: string, sep: RegExp): string[] {
  const msg = line.slice(messageStart(line));
  if (msg === "") return [];
  return msg.split(sep).map((s) => s.trim());
}

/* Follows awk's rule: a single character is literal, anything longer is a
   regex, and a space means runs of whitespace. */
export function parseSeparator(arg: string): { re: RegExp | null; shown: string; error: string } {
  const shown = arg;
  let a = arg;
  if (a.length >= 2 && (a[0] === "'" || a[0] === '"') && a[a.length - 1] === a[0]) {
    a = a.slice(1, -1);
  }
  a = a.replace(/\\t/g, "\t").replace(/\\n/g, "\n").replace(/\\\\/g, "\\");
  if (a === "") return { re: null, shown, error: "empty -F separator" };
  if (a === " " || a === "\t") return { re: /\s+/, shown, error: "" };
  const quote = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  if ([...a].length === 1) return { re: new RegExp(quote(a)), shown, error: "" };
  try {
    return { re: new RegExp(a), shown, error: "" };
  } catch {
    // a multi-character separator that is not a valid regex is still a
    // perfectly reasonable literal, e.g. -F'::'
    return { re: new RegExp(quote(a)), shown, error: "" };
  }
}

export const SEP_FLAG_RE = /^-F\s*('[^']*'|"[^"]*"|\S+)\s*/;

/* accepts the shapes counters appear in: "4523", "4523,", "1400000kB", "85%".
   An IP address, date or range is not a number, as in parseFieldNumber. */
export function fieldNumber(s: string): number | null {
  const run = /^[\d.+-]*/.exec(s.trim())![0].replace(/[.+-]+$/, "");
  return /^[+-]?(\d+(\.\d*)?|\.\d+)$/.test(run) ? parseFloat(run) : null;
}

export interface FieldCond {
  field: number;
  op: string;
  num: number | null;
  str: string;
  re: RegExp | null;
}

export function splitKeyword(s: string, kw: string): string[] {
  const out: string[] = [];
  let cur: string[] = [];
  for (const w of s.split(/\s+/).filter(Boolean)) {
    if (w.toUpperCase() === kw) { out.push(cur.join(" ")); cur = []; continue; }
    cur.push(w);
  }
  out.push(cur.join(" "));
  return out;
}

export const FIELD_COND_RE = /^\$(\d+)\s*(!~|~|>=|<=|==|!=|=|>|<)\s*(.+)$/;

export function parseFieldCond(s: string): FieldCond | string {
  const m = FIELD_COND_RE.exec(s.trim());
  if (!m) return s.trim() ? `expected $N followed by > >= < <= == != ~ : ${s}` : "empty condition";
  const field = parseInt(m[1], 10);
  const op = m[2] === "=" ? "==" : m[2];
  const rhs = m[3].trim().replace(/^["']|["']$/g, "");
  if (!rhs) return `missing value after ${m[2]}`;
  if (op === "~" || op === "!~") {
    try { return { field, op, num: null, str: "", re: new RegExp(rhs, "i") }; }
    catch { return `bad regex: ${rhs}`; }
  }
  const num = fieldNumber(rhs);
  return { field, op, num, str: rhs.toLowerCase(), re: null };
}

/* Returns a predicate plus the reason a clause was ignored. A clause that
   cannot be parsed is not applied at all, so a half-typed filter shows
   everything rather than an arbitrary subset. */
export function parseFieldFilter(clause: string): {
  keep: (line: string) => boolean;
  error: string;
  active: boolean;
  sep: string;
} {
  const pass = { keep: () => true, error: "", active: false, sep: "" };
  let text = clause.trim();
  if (!text) return pass;

  let sepRe: RegExp | null = null;
  let sepShown = "";
  const sm = SEP_FLAG_RE.exec(text);
  if (sm) {
    const parsed = parseSeparator(sm[1]);
    if (parsed.error) return { ...pass, error: parsed.error };
    sepRe = parsed.re;
    sepShown = parsed.shown;
    text = text.slice(sm[0].length).trim();
    if (!text) return { ...pass, error: "-F given with no condition after it" };
  }

  const groups: FieldCond[][] = [];
  for (const orPart of splitKeyword(text, "OR")) {
    const group: FieldCond[] = [];
    for (const andPart of splitKeyword(orPart, "AND")) {
      const c = parseFieldCond(andPart);
      if (typeof c === "string") return { ...pass, error: c };
      group.push(c);
    }
    if (group.length === 0) return { ...pass, error: "empty condition" };
    groups.push(group);
  }
  if (groups.length === 0) return pass;

  const evalCond = (c: FieldCond, line: string, fields: string[]): boolean => {
    let val: string;
    if (c.field === 0) val = line;
    else if (c.field <= fields.length) val = fields[c.field - 1];
    else return false;

    if (c.op === "~") return c.re !== null && c.re.test(val);
    if (c.op === "!~") return c.re !== null && !c.re.test(val);

    if (c.num !== null) {
      const n = fieldNumber(val);
      if (n === null) return false;
      switch (c.op) {
        case ">": return n > c.num;
        case ">=": return n >= c.num;
        case "<": return n < c.num;
        case "<=": return n <= c.num;
        case "==": return n === c.num;
        case "!=": return n !== c.num;
      }
      return false;
    }
    const lv = val.toLowerCase();
    switch (c.op) {
      case "==": return lv === c.str;
      case "!=": return lv !== c.str;
      case ">": return lv > c.str;
      case ">=": return lv >= c.str;
      case "<": return lv < c.str;
      case "<=": return lv <= c.str;
    }
    return false;
  };

  return {
    active: true,
    error: "",
    sep: sepShown,
    keep: (line: string) => {
      const fields = sepRe ? messageFieldsSep(line, sepRe) : messageFields(line);
      return groups.some((g) => g.every((c) => evalCond(c, line, fields)));
    },
  };
}

/* Separates a query from its trailing pipe filter. The pipe must be followed
   by a "$", so the "|" the search grammar accepts as OR is not mistaken for
   a pipe. */
export function splitFieldClause(raw: string): [string, string] {
  for (let i = raw.length - 1; i >= 0; i--) {
    if (raw[i] !== "|") continue;
    if (i > 0 && raw[i - 1] === "|") continue;
    const rest = raw.slice(i + 1).trim();
    if (rest.startsWith("$") || rest.startsWith("-F")) return [raw.slice(0, i).trim(), rest];
  }
  return [raw, ""];
}


export function parseLineQuery(rawInput: string, mode: SearchMode = "search"): LineQuery {
  const [raw, clause] = splitFieldClause(rawInput);
  const filter = parseFieldFilter(clause);
  let before = 0, after = 0;
  const body = raw
    .replace(CONTEXT_FLAG_RE, (_m, _p, flag: string, n: string) => {
      const v = Math.min(parseInt(n, 10) || 0, MAX_CONTEXT);
      const f = flag.toUpperCase();
      if (f === "A") after = v;
      else if (f === "B") before = v;
      else { before = v; after = v; }
      return " ";
    })
    .trim();

  const extras = {
    keep: filter.keep,
    filterText: filter.active ? clause.trim() : "",
    filterError: filter.error,
  };
  const noMatch = { empty: true, before, after, match: () => false, ranges: () => [], ...extras };
  if (!body) return noMatch;

  if (mode === "regex") {
    // The whole box is one pattern: no tokenizing, so ( ) | ! ^ $ all keep
    // their regular-expression meaning.
    let re: RegExp;
    try {
      re = new RegExp(body, "i");
    } catch (e) {
      return {
        empty: true, before, after, match: () => false, ranges: () => [], ...extras,
        filterError: `Invalid regular expression: ${(e as Error).message}`,
      };
    }
    const marker = new RegExp(re.source, "gi");
    const anchored = /^\^|\$$/.test(body.trim());
    return {
      empty: false,
      before,
      after,
      ...extras,
      anchorHint: anchored
        ? "Anchored patterns are matched against the message with the agent's " +
          "P<pid>-T<tid> tag removed, so ^ binds to the start of the text. The " +
          "whole line and the tagged message are tried too."
        : undefined,
      // Three targets, tried in turn, because "the start of the line" means
      // three different strings here.
      //
      // The raw file line is "P 823-T4099  08/24/2026 11:47:16:126 Info ( 224):
      // enforcer exception IPv4 8.8.8.8 - 8.8.8.8". The parser lifts the
      // timestamp and severity into their own columns but deliberately keeps
      // the process/thread tag at the front of the message, so the message is
      // "P823-T4099 enforcer exception IPv4 8.8.8.8 - 8.8.8.8". Neither starts
      // where the reader thinks the line starts, so ^enforcer matches neither
      // — which is silent, and was the whole complaint.
      match: (line, msg) => {
        const target = msg ?? line;
        return re.test(target) || re.test(stripPTTag(target)) || re.test(line);
      },
      ranges: (text) => {
        const direct = findRanges(text, [marker]);
        const bare = stripPTTag(text);
        if (direct.length || bare.length === text.length) return direct;
        const cut = text.length - bare.length;
        return findRanges(bare, [marker]).map(([a, b]): Range => [a + cut, b + cut]);
      },
    };
  }

  type Tok = { k: string; v?: string; quot?: boolean; rx?: boolean };
  const toks: Tok[] = [];
  let i = 0;
  while (i < body.length) {
    const c = body[i];
    if (c === " " || c === "\t") { i++; continue; }
    if (c === "(" || c === ")") { toks.push({ k: c }); i++; continue; }
    if (c === "!") { toks.push({ k: "not" }); i++; continue; }
    if (c === "&") { i += body[i + 1] === "&" ? 2 : 1; toks.push({ k: "and" }); continue; }
    if (c === "|") { i += body[i + 1] === "|" ? 2 : 1; toks.push({ k: "or" }); continue; }
    // A /slash-delimited/ term is a regex taken whole. Bare terms are regexes
    // too, but "(", ")", "|" and "!" are boolean operators, so an undelimited
    // (?:a|b)\d+ was torn into a group containing an OR of two words and the
    // pattern was never compiled. Mirrors tokenizeQuery in the Go parser.
    if (c === "/") {
      let end = -1;
      for (let j = i + 1; j < body.length; j++) {
        if (body[j] === "\\") { j++; continue; }
        if (body[j] === "/") { end = j; break; }
      }
      if (end < 0) {
        // no closing slash: read it as a word, so a path still searches
        let j = i;
        while (j < body.length && !" \t()!&|".includes(body[j])) j++;
        toks.push({ k: "term", v: body.slice(i, j) });
        i = j;
        continue;
      }
      const v = body.slice(i + 1, end);
      if (v) toks.push({ k: "term", v, rx: true });
      i = end + 1;
      continue;
    }
    if (c === '"' || c === "'") {
      const end = body.indexOf(c, i + 1);
      const v = end < 0 ? body.slice(i + 1) : body.slice(i + 1, end);
      i = end < 0 ? body.length : end + 1;
      if (v) toks.push({ k: "term", v, quot: true });
      continue;
    }
    let j = i;
    while (j < body.length && !" \t()!&|".includes(body[j])) j++;
    const w = body.slice(i, j);
    const up = w.toUpperCase();
    toks.push(up === "AND" ? { k: "and" } : up === "OR" ? { k: "or" } : up === "NOT" ? { k: "not" } : { k: "term", v: w });
    i = j;
  }

  type Pred = (s: string) => boolean;
  const marks: RegExp[] = [];
  let negated = false;
  const mark = (source: string) => { if (!negated) marks.push(new RegExp(source, "gi")); };
  const quoteRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const term = (t: Tok): Pred => {
    const v = t.v ?? "";
    if (t.quot) { mark(quoteRe(v)); const lit = v.toLowerCase(); return (s) => s.includes(lit); }
    try { const re = new RegExp(v, "i"); mark(v); return (s) => re.test(s); }
    catch { mark(quoteRe(v)); const lit = v.toLowerCase(); return (s) => s.includes(lit); }
  };

  let p = 0;
  const peek = () => toks[p];
  const parseNot = (): Pred | null => {
    const t = peek();
    if (!t) return null;
    if (t.k === "not") { p++; negated = !negated; const a = parseNot(); negated = !negated; return a ? (s) => !a(s) : null; }
    if (t.k === "(") { p++; const inner = parseOr(); if (peek()?.k === ")") p++; return inner; }
    if (t.k === "term") { p++; return term(t); }
    p++; return parseNot();
  };
  const parseAnd = (): Pred | null => {
    let left: Pred | null = parseNot();
    if (!left) return null;
    for (;;) {
      const t = peek();
      if (!t || t.k === "or" || t.k === ")") break;
      if (t.k === "and") p++;
      const right = parseNot();
      if (!right) break;
      const a: Pred = left, b: Pred = right;
      left = (v: string) => a(v) && b(v);
    }
    return left;
  };
  const parseOr = (): Pred | null => {
    let left: Pred | null = parseAnd();
    if (!left) return null;
    while (peek()?.k === "or") {
      p++;
      const right = parseAnd();
      if (!right) return left;
      const a: Pred = left, b: Pred = right;
      left = (v: string) => a(v) || b(v);
    }
    return left;
  };

  let root = parseOr();
  if (!root) { mark(quoteRe(body)); const lit = body.toLowerCase(); root = (s) => s.includes(lit); }
  const fn = root;
  return { empty: false, before, after, match: (line) => fn(line.toLowerCase()), ranges: (text) => findRanges(text, marks), ...extras };
}

/* What to send the backend for a given mode.

   The Go query language already has a /regex/ term that is taken whole rather
   than tokenized, so regex mode is expressed by wrapping the box contents in
   slashes. Any unescaped slash inside the pattern has to be escaped first, or
   it would close the term early. The trailing "| $2 > 10" field clause and the
   -A/-B/-C flags stay outside the wrapper, since they are not part of the
   pattern. */
export function asServerQuery(raw: string, mode: SearchMode): string {
  if (mode !== "regex") return raw;
  const [body, clause] = splitFieldClause(raw);
  let pattern = body;
  let flags = "";
  // lift the context flags out so they keep working in regex mode
  pattern = pattern.replace(CONTEXT_FLAG_RE, (m) => { flags += " " + m.trim(); return " "; }).trim();
  if (!pattern) return raw;
  const escaped = pattern.replace(/\\.|\//g, (m) => (m === "/" ? "\\/" : m));
  return `/${escaped}/${flags}${clause ? " |" + clause : ""}`;
}
