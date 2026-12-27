import { useEffect, useState } from "react";

/* Column widths the user has dragged, shared by every open file and kept
   between sessions. A column with no entry sizes itself to its contents. */
export interface ColumnWidths { ts?: number; label?: number }

const KEY = "pants.logColumns";
export const MIN_COL = 40;

function load(): ColumnWidths {
  try {
    const d = JSON.parse(localStorage.getItem(KEY) ?? "{}");
    const ok = (v: unknown) => (typeof v === "number" && v >= MIN_COL && v < 4000 ? v : undefined);
    return { ts: ok(d?.ts), label: ok(d?.label) };
  } catch {
    return {};
  }
}

let current: ColumnWidths | null = null;
const listeners = new Set<(w: ColumnWidths) => void>();

export function setColumnWidth(col: keyof ColumnWidths, px: number | undefined) {
  current = { ...(current ?? load()), [col]: px === undefined ? undefined : Math.max(MIN_COL, Math.round(px)) };
  try {
    localStorage.setItem(KEY, JSON.stringify(current));
  } catch {
    /* storage disabled: the width still applies until the page is closed */
  }
  for (const l of listeners) l(current);
}

export function useColumnWidths(): ColumnWidths {
  const [w, setW] = useState<ColumnWidths>(() => (current ??= load()));
  useEffect(() => {
    listeners.add(setW);
    return () => { listeners.delete(setW); };
  }, []);
  return w;
}

/* Follows a drag from pointerdown to release, wherever the pointer goes. */
export function trackDrag(startX: number, onMove: (dx: number) => void) {
  const move = (e: PointerEvent) => onMove(e.clientX - startX);
  const stop = () => {
    window.removeEventListener("pointermove", move);
    window.removeEventListener("pointerup", stop);
    window.removeEventListener("pointercancel", stop);
    document.body.classList.remove("col-dragging");
  };
  window.addEventListener("pointermove", move);
  window.addEventListener("pointerup", stop);
  window.addEventListener("pointercancel", stop);
  document.body.classList.add("col-dragging");
}
