// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LogContent } from "./LogContent";
import { nextMatch } from "./useLogSearch";

/* The viewer against a fake server. Each /matches request is left hanging
   until the test answers it, so the moments in between can be looked at. */

interface Pending { url: URL; answer: (body: unknown, status?: number) => Promise<void> }
let matches: Pending[];
let contentUrls: URL[];

const reply = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  matches = [];
  contentUrls = [];
  vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} });
  vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
    const url = new URL(input, "http://test");
    if (url.pathname.endsWith("/content")) {
      contentUrls.push(url);
      const entries = [1, 2, 3].map((line) => ({ ts: "", label: "", msg: `error ${line}`, line }));
      // a file of several pages, so stepping to a far match asks for its page
      return Promise.resolve(reply({ entries, total: 120000, file_total: 120000, offset: 0 }));
    }
    return new Promise<Response>((resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
      matches.push({ url, answer: (body, status) => act(async () => { resolve(reply(body, status)); }) });
    });
  });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

let files = 0; // the viewer remembers searches per file, so each test has its own
function open(range = { from: "", to: "" }) {
  const id = `f${++files}`;
  const ui = (r: typeof range) => (
    <LogContent fileId={id} path="a.log" from={r.from} to={r.to} jump={{ path: "a.log" }}
      bookmarks={{ list: [], error: null, has: () => false, toggle: () => {}, save: () => {} }} />
  );
  const view = render(ui(range));
  return { setRange: (r: typeof range) => view.rerender(ui(r)) };
}
const type = (value: string) => fireEvent.change(screen.getByRole("searchbox"), { target: { value } });
const debounce = () => act(async () => { await vi.advanceTimersByTimeAsync(450); });
const next = () => screen.getByTitle<HTMLButtonElement>("Next match in this file");
async function search(value: string): Promise<Pending> {
  type(value);
  await debounce();
  return matches[matches.length - 1];
}

describe("in-file search", () => {
  it("drops the previous count as soon as the search changes", async () => {
    open();
    await (await search("authentication")).answer({ lines: [5, 9], total: 2 });
    expect(screen.getByText("2 in file")).toBeTruthy();
    expect(next().disabled).toBe(false);

    type("tunnel"); // not even sent yet
    expect(screen.queryByText("2 in file")).toBeNull();
    expect(screen.getByText("searching…")).toBeTruthy();
    expect(next().disabled).toBe(true);
  });

  it("says a search failed, shows no stale count, and can retry", async () => {
    open();
    await (await search("authentication")).answer({ lines: [5, 9], total: 2 });
    await (await search("tunnel")).answer({ error: "search failed: disk" }, 500);
    expect(screen.queryByText(/in file/)).toBeNull();
    expect(next().disabled).toBe(true);

    const retry = screen.getByText(/search failed/);
    expect(retry.title).toContain("disk");
    fireEvent.click(retry);
    expect(screen.getByText("searching…")).toBeTruthy();
    await debounce();
    expect(matches).toHaveLength(3);
    await matches[2].answer({ lines: [7], total: 1 });
    expect(screen.getByText("1 in file")).toBeTruthy();
  });

  it("ignores an earlier search that answers late", async () => {
    open();
    const slow = await search("authentication");
    const quick = await search("tunnel");
    await quick.answer({ lines: [7], total: 1 });
    await slow.answer({ lines: [5, 9], total: 2 });
    expect(screen.getByText("1 in file")).toBeTruthy();
  });

  it("searches within the time range, and again when it changes", async () => {
    const { setRange } = open({ from: "2026-01-01T10:00", to: "2026-01-01T10:05" });
    const first = await search("error");
    expect(first.url.searchParams.get("from")).toBe("2026-01-01T10:00");
    expect(first.url.searchParams.get("to")).toBe("2026-01-01T10:05");
    await first.answer({ lines: [1, 2, 3, 4], total: 4 });
    expect(screen.getByText("4 in time range")).toBeTruthy();

    setRange({ from: "", to: "" });
    expect(screen.queryByText(/4 in/)).toBeNull();
    await debounce();
    expect(matches[1].url.searchParams.has("from")).toBe(false);
    await matches[1].answer({ lines: [1, 2, 3, 4, 5], total: 5 });
    expect(screen.getByText("5 in file")).toBeTruthy();
  });

  it("marks a scan that stopped early, and a list shorter than the count", async () => {
    open();
    await (await search("error")).answer({ lines: [1, 2], total: 8000, partial: "the search ran out of time" });
    expect(screen.getByText("at least 8,000 in file")).toBeTruthy();
    expect(screen.getByText("partial").title).toContain("ran out of time");
    expect(screen.getByText("first 2 reachable")).toBeTruthy();
  });

  it("asks about the rows on screen, table or raw", async () => {
    open();
    const table = await search("error");
    expect(table.url.searchParams.get("format")).toBe("structured");
    expect(table.url.searchParams.has("regex")).toBe(false);
    await table.answer({ lines: [1, 2, 3], total: 3 });

    fireEvent.click(screen.getByText("Raw view"));
    expect(screen.queryByText("3 in file")).toBeNull();
    await debounce();
    expect(matches[1].url.searchParams.has("format")).toBe(false);

    fireEvent.click(screen.getByText("Table view"));
    fireEvent.change(screen.getByDisplayValue("Search"), { target: { value: "regex" } });
    await debounce();
    expect(matches[matches.length - 1].url.searchParams.get("regex")).toBe("1");
  });

  it("steps to matches on other pages, inside the time range", async () => {
    open({ from: "2026-01-01T10:00", to: "" });
    await (await search("error")).answer({ lines: [70000, 90000], total: 2 });
    fireEvent.click(next());
    await waitFor(() => expect(contentUrls.some((u) => u.searchParams.get("line") === "70000")).toBe(true));
    const jump = contentUrls.find((u) => u.searchParams.get("line") === "70000")!;
    expect(jump.searchParams.get("from")).toBe("2026-01-01T10:00");
  });
});

describe("nextMatch", () => {
  it("moves either way and goes round at the ends", () => {
    const lines = [3, 8, 20];
    expect(nextMatch(lines, 0, 1)).toBe(3);
    expect(nextMatch(lines, 8, 1)).toBe(20);
    expect(nextMatch(lines, 20, 1)).toBe(3);
    expect(nextMatch(lines, 20, -1)).toBe(8);
    expect(nextMatch(lines, 3, -1)).toBe(20);
    expect(nextMatch([], 3, -1)).toBeUndefined();
  });
});
