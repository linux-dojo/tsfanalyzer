/* How a message is cut into display rows.

   Rows have a fixed height, which is what lets a 50,000-line page scroll
   smoothly, so a long message becomes several rows rather than one tall one.
   Where it is cut has to follow the width actually available: cutting at a
   fixed column hid the end of every row on any pane narrower than that. */

const PLAIN_RE = /^[\x20-\x7e]*$/;

/* Terminal-style display width: tabs run to the next multiple of eight, and
   CJK, emoji and the like take two columns. */
function advance(cp: number, col: number): number {
  if (cp === 9) return 8 - (col % 8);
  return cp >= 0x1100 ? 2 : 1;
}

/* Columns a string needs on one row. */
export function displayWidth(s: string): number {
  if (PLAIN_RE.test(s)) return s.length;
  let col = 0;
  for (const ch of s) col += advance(ch.codePointAt(0) ?? 0, col);
  return col;
}

/* Offsets at which each row of the message begins; the first is always 0. */
export function wrapStarts(msg: string, cols: number): number[] {
  const starts = [0];
  if (PLAIN_RE.test(msg)) {
    for (let i = cols; i < msg.length; i += cols) starts.push(i);
    return starts;
  }
  let col = 0;
  let i = 0;
  for (const ch of msg) {
    let w = advance(ch.codePointAt(0) ?? 0, col);
    if (col > 0 && col + w > cols) {
      starts.push(i);
      col = 0;
      w = advance(ch.codePointAt(0) ?? 0, 0);
    }
    col += w;
    i += ch.length;
  }
  return starts;
}

export type Range = [number, number];

const MAX_RANGES = 500; // per message; a one-letter term in a huge line

/* Every place the terms occur, sorted and merged so ranges never overlap. */
export function findRanges(text: string, terms: RegExp[]): Range[] {
  const found: Range[] = [];
  for (const re of terms) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    let n = 0;
    while (n < MAX_RANGES && (m = re.exec(text)) !== null) {
      if (m[0] === "") { re.lastIndex++; continue; } // matches nothing visible
      found.push([m.index, m.index + m[0].length]);
      n++;
    }
  }
  found.sort((a, b) => a[0] - b[0]);
  const out: Range[] = [];
  for (const r of found) {
    const last = out[out.length - 1];
    if (last && r[0] <= last[1]) last[1] = Math.max(last[1], r[1]);
    else out.push([r[0], r[1]]);
  }
  return out;
}

/* One display row's text, split where highlighting starts and stops. */
export function segments(
  text: string, start: number, end: number, ranges: Range[]
): { text: string; hit: boolean }[] {
  const out: { text: string; hit: boolean }[] = [];
  let pos = start;
  for (const [a, b] of ranges) {
    if (b <= pos) continue;
    if (a >= end) break;
    const from = Math.max(a, pos);
    const to = Math.min(b, end);
    if (from > pos) out.push({ text: text.slice(pos, from), hit: false });
    out.push({ text: text.slice(from, to), hit: true });
    pos = to;
  }
  if (pos < end) out.push({ text: text.slice(pos, end), hit: false });
  return out;
}

/* "2026/08/24 10:00:00.123" and "2026-08-24 ..." to one sortable form. */
export function normalizeTs(ts: string): string {
  return ts.replace(/^(\d{4})\/(\d{2})\/(\d{2})/, "$1-$2-$3");
}
