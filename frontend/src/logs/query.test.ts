import { expect, it } from "vitest";
import { fieldNumber } from "./query";

// The same answers as parseFieldNumber in the Go parser, or the page and the
// file would disagree about what "| $2 > 10" keeps.
it.each([
  ["4523", 4523], ["4523,", 4523], ["1400000kB", 1400000], ["85%", 85], ["-3.5", -3.5], [".5", 0.5], ["7.", 7],
  ["192.168.1.5", null], ["10-20", null], ["2026-08-24", null], ["abc", null], ["", null], ["-", null],
])("reads %j as %j", (text, want) => {
  expect(fieldNumber(text)).toBe(want);
});
