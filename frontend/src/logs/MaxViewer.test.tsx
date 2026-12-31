// @vitest-environment jsdom
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { useState } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { MaxViewer } from "./MaxViewer";
import type { ViewerLayout } from "./MaxViewer";

let requests: URL[];
const contentOf = (path: string) =>
  requests.filter((u) => u.pathname.endsWith("/content") && u.searchParams.get("path") === path).length;

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  requests = [];
  vi.stubGlobal("ResizeObserver", class { observe() {} disconnect() {} });
  // jsdom has no layout, and rows are only built for a pane with a size
  vi.spyOn(HTMLElement.prototype, "clientWidth", "get").mockReturnValue(1000);
  vi.spyOn(HTMLElement.prototype, "clientHeight", "get").mockReturnValue(440);
  vi.stubGlobal("fetch", async (input: string) => {
    const url = new URL(input, "http://test");
    requests.push(url);
    const path = url.searchParams.get("path");
    const entries = Array.from({ length: 1000 }, (_, i) => ({
      ts: "", label: "", msg: `${path} ${i % 10 ? "fine" : "error"} ${i + 1}`, line: i + 1,
    }));
    return new Response(JSON.stringify(
      url.pathname.endsWith("/matches") ? { lines: [1, 11], total: 100 } : { entries, total: 1000 }
    ));
  });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const noop = () => {};
const wait = (ms: number) => act(async () => { await vi.advanceTimersByTimeAsync(ms); });
let files = 0; // reading positions are remembered per file

async function open(split: string | null = null) {
  const id = `m${++files}`;
  const items = ["a.log", "b.log", "c.log"].map((path) => ({ path }));
  function Host() {
    const [layout, setLayout] = useState<ViewerLayout>({ active: "a.log", split, ratio: 0.5 });
    return (
      <MaxViewer fileId={id} items={items} from="" to="" layout={layout}
        setLayout={(l) => setLayout((cur) => ({ ...cur, ...l }))}
        bookmarks={{ list: [], error: null, has: () => false, toggle: noop, save: noop }}
        onOpen={noop} onMinimize={noop} />
    );
  }
  const { container } = render(<Host />);
  await wait(0);
  return container;
}
const show = async (name: string) => { fireEvent.click(screen.getByRole("button", { name })); await wait(0); };
const bodies = (c: HTMLElement) => [...c.querySelectorAll<HTMLElement>(".vt-body")];
const box = () => screen.getByRole<HTMLInputElement>("searchbox");

it("loads only the files on screen", async () => {
  const c = await open("b.log");
  expect(bodies(c)).toHaveLength(2);
  expect([contentOf("a.log"), contentOf("b.log"), contentOf("c.log")]).toEqual([1, 1, 0]);
  await show("c.log");
  expect(bodies(c)).toHaveLength(2);
  expect(contentOf("c.log")).toBe(1);
});

it("comes back to the same place without fetching the file again", async () => {
  const c = await open();
  const body = bodies(c)[0];
  body.scrollTop = 200 * 22;
  fireEvent.scroll(body);
  await show("b.log");
  expect(bodies(c)[0].scrollTop).toBe(0);
  await show("a.log");
  expect(bodies(c)[0].scrollTop).toBe(200 * 22);
  expect(screen.getByText("a.log fine 202")).toBeTruthy();
  expect(contentOf("a.log")).toBe(1);
});

it("comes back to the same search, with its count straight away", async () => {
  await open();
  fireEvent.change(box(), { target: { value: "error" } });
  await wait(450);
  expect(screen.getByText("100 in file")).toBeTruthy();
  await show("b.log");
  expect(box().value).toBe("");
  await show("a.log");
  await wait(10); // well inside the typing delay
  expect(box().value).toBe("error");
  expect(screen.getByText("100 in file")).toBeTruthy();
  expect(screen.queryByText("a.log fine 2")).toBeNull();
});

it("filters once typing stops, and shows everything at once when cleared", async () => {
  await open();
  for (const value of ["e", "er", "error"]) {
    fireEvent.change(box(), { target: { value } });
    await wait(100);
    expect(screen.getByText("a.log fine 2")).toBeTruthy();
  }
  await wait(150);
  expect(screen.queryByText("a.log fine 2")).toBeNull();
  // while the box is ahead of the rows, their count is not shown as its own
  fireEvent.change(box(), { target: { value: "errors" } });
  expect(screen.queryByText(/on this page/)).toBeNull();
  fireEvent.change(box(), { target: { value: "" } });
  expect(screen.getByText("a.log fine 2")).toBeTruthy();
});
