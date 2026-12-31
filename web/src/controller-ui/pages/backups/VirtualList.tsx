// SPDX-License-Identifier: AGPL-3.0-only
// A grouped list that draws only the rows in view. The whole list is one tab stop: the arrow keys,
// Home and End move between rows, and focus and scroll position survive rows being added or removed.
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

export type VirtualGroup<T> = { key: string; label: string; items: T[] };

const HEADING = 32;
const ROW = 36;
const OVERSCAN = 6;

type Entry<T> = { key: string; top: number; height: number; group: number; item?: T; position: number };

// The main control of each row and heading carries data-main and the tabIndex it is given.
export function VirtualList<T extends { key: string }>({ groups, label, isOpen, headingControls = false, renderHeading, renderRow, empty, resetKey }: {
  groups: VirtualGroup<T>[];
  label: string;
  // An open row is taller than the others and is measured.
  isOpen?: (item: T) => boolean;
  // Headings hold a control, so the arrow keys stop at them too.
  headingControls?: boolean;
  renderHeading: (group: VirtualGroup<T>, tabIndex: number) => ReactNode;
  renderRow: (item: T, tabIndex: number) => ReactNode;
  empty: ReactNode;
  // The list returns to its top when this changes, such as for a new search.
  resetKey: string;
}) {
  const scroller = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(480);
  const [measured, setMeasured] = useState<Record<string, number>>({});
  const [activeKey, setActiveKey] = useState("");
  const focused = useRef(false);
  const focusActive = useRef(false);

  const { entries, bounds, total } = useMemo(() => {
    const entries: Entry<T>[] = [];
    const bounds: { top: number; height: number }[] = [];
    let top = 0;
    groups.forEach((group, g) => {
      const start = top;
      entries.push({ key: `group:${group.key}`, top, height: HEADING, group: g, position: 0 });
      top += HEADING;
      group.items.forEach((item, i) => {
        const height = isOpen?.(item) ? measured[item.key] ?? ROW * 6 : ROW;
        entries.push({ key: item.key, top, height, group: g, item, position: i + 1 });
        top += height;
      });
      bounds.push({ top: start, height: top - start });
    });
    return { entries, bounds, total: top };
  }, [groups, isOpen, measured]);

  const firstRow = entries.length > 1 ? 1 : 0;
  const foundActive = entries.findIndex((e) => e.key === activeKey);
  const active = foundActive < 0 ? firstRow : foundActive;
  const lastActive = useRef(0);
  const wasHeading = useRef(false);

  const top = Math.max(0, Math.min(scrollTop, total - viewport));
  const visible = entries.filter((e, i) => i === active ||
    (e.top + e.height > top - OVERSCAN * ROW && e.top < top + viewport + OVERSCAN * ROW));

  const reveal = useCallback((entry: Entry<T>) => {
    const el = scroller.current;
    if (!el) return;
    const above = entry.item ? HEADING : 0; // the sticky heading covers this much
    if (entry.top - above < el.scrollTop) el.scrollTop = entry.top - above;
    else if (entry.top + ROW > el.scrollTop + el.clientHeight) el.scrollTop = entry.top + ROW - el.clientHeight;
  }, []);

  // The entries focus can land on: every row, and headings where asked.
  const stops = (headings: boolean) => entries.flatMap((e, i) => (e.item || headings ? [i] : []));

  const moveTo = (index: number) => {
    const entry = entries[index];
    if (!entry) return;
    focusActive.current = true;
    setActiveKey(entry.key);
    reveal(entry);
    // Already the active row: nothing re-renders, so focus it here.
    if (entry.key === activeKey) focusMain(entry.key);
  };

  function focusMain(key: string) {
    focusActive.current = false;
    scroller.current?.querySelector<HTMLElement>(`[data-key="${CSS.escape(key)}"] [data-main]`)?.focus({ preventScroll: true });
  }

  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const observer = new ResizeObserver(() => setViewport(el.clientHeight));
    observer.observe(el);
    setViewport(el.clientHeight);
    return () => observer.disconnect();
  }, []);

  useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [resetKey]);

  // Rows added or removed above the view must not move what the operator is looking at.
  const anchor = useRef<{ key: string; into: number } | null>(null);
  const anchoredReset = useRef(resetKey);
  useLayoutEffect(() => {
    const el = scroller.current;
    if (!el) return;
    const same = anchoredReset.current === resetKey;
    anchoredReset.current = resetKey;
    const entry = same && anchor.current ? entries.find((e) => e.key === anchor.current!.key) : undefined;
    if (entry) el.scrollTop = entry.top + anchor.current!.into;
    setScrollTop(el.scrollTop);
  }, [entries]);
  useLayoutEffect(() => {
    const at = scroller.current?.scrollTop ?? 0;
    const entry = at > 0 ? entries.find((e) => e.item && e.top + e.height > at) : undefined;
    anchor.current = entry ? { key: entry.key, into: at - entry.top } : null;
  }, [entries, scrollTop]);

  // When the focused row leaves the list, focus the row that took its place, never a heading's "Add all".
  // A row that moved to another group, or lost the control that had focus, takes focus back itself.
  useLayoutEffect(() => {
    const lost = focused.current && (!document.activeElement || document.activeElement === document.body);
    if (foundActive >= 0) {
      lastActive.current = foundActive;
      wasHeading.current = !entries[foundActive].item;
      if (focusActive.current || lost) focusMain(activeKey);
      return;
    }
    if (!activeKey || !lost) return;
    if (!entries.length) {
      scroller.current?.focus();
      return;
    }
    const suits = stops(wasHeading.current);
    moveTo(suits.find((i) => i >= lastActive.current) ?? suits.at(-1)!);
  });

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (!(e.target as HTMLElement).closest("[data-nav]")) return;
    const all = stops(headingControls);
    const move: Record<string, number | undefined> = {
      ArrowDown: all.find((i) => i > active) ?? active,
      ArrowUp: all.filter((i) => i < active).at(-1) ?? active,
      Home: all[0],
      End: all.at(-1),
    };
    const to = move[e.key];
    if (to === undefined) return;
    e.preventDefault();
    moveTo(to);
  };

  return (
    <div
      ref={scroller}
      className="bp-list"
      role="group"
      aria-label={label}
      tabIndex={-1}
      onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      onKeyDown={onKeyDown}
      onFocus={(e) => {
        focused.current = true;
        const key = (e.target as HTMLElement).closest<HTMLElement>("[data-key]")?.dataset.key;
        if (key) setActiveKey(key);
      }}
      onBlur={(e) => { focused.current = e.currentTarget.contains(e.relatedTarget); }}
    >
      {!entries.length ? <div className="bp-empty">{empty}</div> : (
        <div className="bp-list-body" style={{ height: total }}>
          {groups.map((group, g) => {
            const rows = visible.filter((e) => e.group === g);
            const inView = bounds[g].top < top + viewport + OVERSCAN * ROW && bounds[g].top + bounds[g].height > top - OVERSCAN * ROW;
            if (!rows.length && !inView) return null;
            const heading = `group:${group.key}`;
            return (
              <div key={group.key} className="bp-group" role="group" aria-label={group.label} style={{ top: bounds[g].top, height: bounds[g].height }}>
                <div className="bp-group-head" data-key={heading} data-nav>
                  {renderHeading(group, entries[active].key === heading ? 0 : -1)}
                </div>
                <div role="list" aria-label={group.label}>
                  {rows.filter((e) => e.item).map((e) => (
                    <Row key={e.key} entry={e} count={group.items.length} offset={e.top - bounds[g].top}
                      measure={isOpen?.(e.item!) ?? false}
                      onMeasure={(height) => setMeasured((m) => (m[e.key] === height ? m : { ...m, [e.key]: height }))}>
                      {renderRow(e.item!, entries[active].key === e.key ? 0 : -1)}
                    </Row>
                  ))}
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function Row<T>({ entry, count, offset, measure, onMeasure, children }: {
  entry: Entry<T>; count: number; offset: number; measure: boolean; onMeasure: (height: number) => void; children: ReactNode;
}) {
  const el = useRef<HTMLDivElement>(null);
  const report = useRef(onMeasure);
  report.current = onMeasure;
  useEffect(() => {
    if (!measure || !el.current) return;
    const row = el.current;
    const observer = new ResizeObserver(() => report.current(row.offsetHeight));
    observer.observe(row);
    return () => observer.disconnect();
  }, [measure]);
  return (
    <div ref={el} role="listitem" aria-setsize={count} aria-posinset={entry.position} data-key={entry.key}
      className="bp-row" style={{ top: offset, height: measure ? undefined : ROW }}>
      {children}
    </div>
  );
}
