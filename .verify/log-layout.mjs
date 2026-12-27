// Checks how the log viewer cuts messages into rows and marks matches. A
// mistake here hides log text or highlights the wrong thing, and neither is
// visible as an error.

import { loadModule } from "./tsmodule.mjs";

const { displayWidth, findRanges, segments, wrapStarts, normalizeTs } = await loadModule("layout.ts");
const { parseLineQuery } = await loadModule("query.ts");

let failures = 0;
const check = (ok, msg) => { console.log(`${ok ? "PASS" : "FAIL"}  ${msg}`); if (!ok) failures++; };
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

const cut = (msg, cols) => {
  const s = wrapStarts(msg, cols);
  return s.map((a, i) => msg.slice(a, s[i + 1] ?? msg.length));
};

const samples = {
  empty: "", short: "abc", exact: "x".repeat(40), long: "word ".repeat(200),
  tabs: "a\tbb\tccc\t".repeat(30), wide: "日本語ログ".repeat(20), emoji: "ok 🔥 fail ".repeat(20),
  accents: "déjà vu ".repeat(30),
};
for (const [name, msg] of Object.entries(samples)) {
  for (const cols of [20, 41, 160]) {
    const rows = cut(msg, cols);
    check(rows.join("") === msg && rows.every((r) => displayWidth(r) <= cols),
      `${name} at ${cols} columns: nothing lost, every row fits`);
  }
}
check(cut("🔥".repeat(30), 21).every((r) => !/^[\udc00-\udfff]|[\ud800-\udbff]$/.test(r)),
  "a surrogate pair is never split");

const marks = (q, text, mode) => parseLineQuery(q, mode).ranges(text).map(([a, b]) => text.slice(a, b));
check(same(marks("error", "Error then ERROR"), ["Error", "ERROR"]), "matches ignore case");
check(same(marks("up AND NOT down", "up down up"), ["up", "up"]), "a term under NOT is not marked");
check(same(marks("NOT (a OR NOT b)", "a b"), ["b"]), "a double negative is marked again");
check(same(marks('"1.2"', "1.2 1x2"), ["1.2"]), "quoted text is literal");
check(same(marks("/(?:up|down)\\d+/", "up1 down22"), ["up1", "down22"]), "a /regex/ term is marked");
check(same(marks("^enforcer", "P1-T2 enforcer on", "regex"), ["enforcer"]),
  "an anchored regex is marked after the thread tag");
check(same(marks("x*", "aaxx"), ["xx"]), "empty matches are skipped and do not loop");
check(same(marks("fail -A 3 | $2 > 1", "fail 5"), ["fail"]), "flags and field filters are not marked");
check(same(findRanges("abcd", [/abc/gi, /bcd/gi]), [[0, 4]]), "overlapping matches merge");

const seg = segments("0123456789", 2, 8, [[0, 3], [5, 6], [7, 10]]);
check(seg.map((s) => s.text).join("") === "234567" && same(seg.map((s) => s.hit), [true, false, true, false, true]),
  "a match crossing a row boundary is marked on both rows");
check(normalizeTs("2026/08/24 10:00:00") === "2026-08-24 10:00:00", "both timestamp styles normalise alike");

console.log(failures ? `\n${failures} FAILED` : "\nALL CHECKS PASSED");
process.exit(failures ? 1 : 0);
