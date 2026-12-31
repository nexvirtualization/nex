// SPDX-License-Identifier: AGPL-3.0-only
// Drag-resizable Drawer wrapper for right-hand inspector and explorer sidepanes.
// Stores preferred desktop width as a browser-local UI convenience (never Controller state).
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { Drawer, type DrawerProps } from "@mantine/core";
import { readPreference, writePreference } from "../dock";

const DEFAULT_WIDTH_KEY = "nex.controller.drawer.width";
const MOBILE_BREAKPOINT = 768;
const DEFAULT_MIN_WIDTH = 420;
const MAX_VIEWPORT_FRACTION = 0.92;

const SIZE_TO_PX: Record<string, number> = {
  xs: 320,
  sm: 380,
  md: 440,
  lg: 620,
  xl: 780,
};

function resolveDefaultWidth(size: DrawerProps["size"], explicit?: number): number {
  if (typeof explicit === "number" && Number.isFinite(explicit) && explicit > 0) {
    return explicit;
  }
  if (typeof size === "number" && Number.isFinite(size) && size > 0) {
    return size;
  }
  if (typeof size === "string") {
    if (size in SIZE_TO_PX) return SIZE_TO_PX[size];
    const px = Number.parseFloat(size);
    if (Number.isFinite(px) && size.trim().endsWith("px") && px > 0) return px;
  }
  return SIZE_TO_PX.xl;
}

function clampWidth(width: number, minWidth: number, viewportWidth: number): number {
  const maxWidth = Math.max(minWidth, Math.floor(viewportWidth * MAX_VIEWPORT_FRACTION));
  return Math.round(Math.max(minWidth, Math.min(maxWidth, width)));
}

function readStoredWidth(storageKey: string): number | null {
  const raw = readPreference(storageKey);
  if (!raw) return null;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : null;
}

export type ResizableDrawerProps = DrawerProps & {
  /** Override default starting width in pixels (otherwise inferred from `size`). */
  defaultWidth?: number;
  /** Minimum draggable width in pixels (default 420). */
  minWidth?: number;
  /** Browser-local preference key for remembering drawer width across sessions. */
  storageKey?: string;
};

export function ResizableDrawer({
  opened,
  onClose,
  position = "right",
  size = "xl",
  padding = "md",
  title,
  withCloseButton = true,
  withOverlay = true,
  closeOnEscape = true,
  overlayProps,
  closeButtonProps,
  styles,
  className,
  children,
  defaultWidth,
  minWidth = DEFAULT_MIN_WIDTH,
  storageKey = DEFAULT_WIDTH_KEY,
  ...rest
}: ResizableDrawerProps) {
  const baseWidth = useMemo(() => resolveDefaultWidth(size, defaultWidth), [size, defaultWidth]);
  const [viewportWidth, setViewportWidth] = useState(() =>
    typeof window !== "undefined" ? window.innerWidth : 1440,
  );
  const [customWidth, setCustomWidth] = useState<number | null>(() => readStoredWidth(storageKey));
  const [resizing, setResizing] = useState(false);
  const contentRef = useRef<HTMLDivElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const dragRef = useRef<{
    pointerId: number;
    startX: number;
    startWidth: number;
    moved: boolean;
  } | null>(null);

  // Sync saved width when another drawer in the session updates it or drawer reopens.
  useEffect(() => {
    if (!opened) return;
    setCustomWidth(readStoredWidth(storageKey));
  }, [opened, storageKey]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onResize = () => setViewportWidth(window.innerWidth);
    window.addEventListener("resize", onResize);
    return () => window.removeEventListener("resize", onResize);
  }, []);

  const isMobile = viewportWidth <= MOBILE_BREAKPOINT;
  const isHorizontal = position === "right" || position === "left";
  const maxWidth = Math.max(minWidth, Math.floor(viewportWidth * MAX_VIEWPORT_FRACTION));
  const effectivePx = clampWidth(customWidth ?? baseWidth, minWidth, viewportWidth);
  const effectiveSize: DrawerProps["size"] = !isHorizontal
    ? size
    : isMobile
      ? "100%"
      : `${effectivePx}px`;

  const applyWidth = useCallback(
    (next: number) => {
      const clamped = clampWidth(next, minWidth, window.innerWidth || viewportWidth);
      setCustomWidth(clamped);
      writePreference(storageKey, String(clamped));
    },
    [minWidth, storageKey, viewportWidth],
  );

  const resetWidth = useCallback(() => {
    setCustomWidth(null);
    writePreference(storageKey, "");
  }, [storageKey]);

  const endDrag = useCallback(() => {
    dragRef.current = null;
    setResizing(false);
    document.documentElement.classList.remove("nex-drawer-resizing");
  }, []);

  useEffect(() => {
    if (!opened || isMobile) {
      endDrag();
    }
  }, [opened, isMobile, endDrag]);

  useEffect(() => {
    return () => {
      document.documentElement.classList.remove("nex-drawer-resizing");
    };
  }, []);

  // Guard close-on-Escape so an open combobox/Select/popover/menu dropdown (or a modal opened above
  // the drawer) handles Escape first without dismissing the whole drawer and discarding edits.
  useEffect(() => {
    if (!opened || !closeOnEscape || typeof window === "undefined") return;
    const hasVisibleElement = (selector: string) =>
      Array.from(document.querySelectorAll(selector)).some(
        (el) => el instanceof HTMLElement && window.getComputedStyle(el).display !== "none",
      );

    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key !== "Escape" || event.isComposing) return;
      const target = event.target instanceof Element ? event.target : null;
      const stopAttr = target?.closest('[data-mantine-stop-propagation="true"]');
      const inConsole = Boolean(target?.closest(".terminal-screen, .console-screen"));
      const expandedInDrawer = contentRef.current?.querySelector<HTMLElement>(
        '[data-expanded="true"]',
      );
      const dropdownOpen = hasVisibleElement(
        '.mantine-Combobox-dropdown:not([data-hidden="true"]), .mantine-Select-dropdown:not([data-hidden="true"]), .mantine-Menu-dropdown, .mantine-Popover-dropdown',
      );
      const modalOpen = hasVisibleElement(".mantine-Modal-content");

      if (stopAttr || inConsole || expandedInDrawer || dropdownOpen || modalOpen) {
        if (
          expandedInDrawer &&
          target !== expandedInDrawer &&
          !target?.closest(
            ".mantine-Combobox-dropdown, .mantine-Select-dropdown, .mantine-Popover-dropdown",
          )
        ) {
          expandedInDrawer.dispatchEvent(
            new window.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }),
          );
        }
        return;
      }
      // Decide once the event has finished instead of waiting for it to bubble here: a tooltip under
      // the pointer stops it on the way, even one that is disabled and shows nothing.
      window.setTimeout(() => {
        if (!event.defaultPrevented) onCloseRef.current();
      });
    };

    window.addEventListener("keydown", onKeyDown, { capture: true });
    return () => window.removeEventListener("keydown", onKeyDown, { capture: true });
  }, [opened, closeOnEscape]);

  const handlePointerDown = (event: ReactPointerEvent<HTMLDivElement>) => {
    if (event.button !== 0 || isMobile || !isHorizontal) return;
    event.preventDefault();
    event.stopPropagation();
    try {
      event.currentTarget.setPointerCapture(event.pointerId);
    } catch {
      // Ignore synthetic/non-capturable pointer events.
    }
    dragRef.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startWidth: effectivePx,
      moved: false,
    };
    setResizing(true);
    document.documentElement.classList.add("nex-drawer-resizing");
  };

  const handlePointerMove = (event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    const delta = position === "right" ? drag.startX - event.clientX : event.clientX - drag.startX;
    if (Math.abs(delta) >= 2) {
      drag.moved = true;
    }
    if (!drag.moved) return;
    const next = clampWidth(drag.startWidth + delta, minWidth, window.innerWidth || viewportWidth);
    setCustomWidth(next);
  };

  const handlePointerUp = (event: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag || drag.pointerId !== event.pointerId) return;
    try {
      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId);
      }
    } catch {
      // Ignore if capture was already released.
    }
    const delta = position === "right" ? drag.startX - event.clientX : event.clientX - drag.startX;
    if (drag.moved || Math.abs(delta) >= 2) {
      const next = clampWidth(drag.startWidth + delta, minWidth, window.innerWidth || viewportWidth);
      setCustomWidth(next);
      writePreference(storageKey, String(next));
    }
    endDrag();
  };

  const handleKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (isMobile || !isHorizontal) return;
    const step = event.shiftKey ? 80 : 32;
    if (event.key === "ArrowLeft") {
      event.preventDefault();
      applyWidth(position === "right" ? effectivePx + step : effectivePx - step);
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      applyWidth(position === "right" ? effectivePx - step : effectivePx + step);
    } else if (event.key === "Home") {
      event.preventDefault();
      resetWidth();
    }
  };

  const hasHeader = title !== undefined || withCloseButton;
  const drawerClassName = ["nex-resizable-drawer", className].filter(Boolean).join(" ");

  return (
    <Drawer.Root
      opened={opened}
      onClose={onClose}
      closeOnEscape={false}
      position={position}
      size={effectiveSize}
      padding={padding}
      styles={styles}
      className={drawerClassName}
      {...rest}
    >
      {withOverlay && <Drawer.Overlay {...overlayProps} />}
      <Drawer.Content ref={contentRef} data-resizing={resizing ? "true" : undefined}>
        {hasHeader && (
          <Drawer.Header>
            {title !== undefined && <Drawer.Title>{title}</Drawer.Title>}
            {withCloseButton && <Drawer.CloseButton aria-label="Close" {...closeButtonProps} />}
          </Drawer.Header>
        )}

        <Drawer.Body>{children}</Drawer.Body>

        {isHorizontal && !isMobile && (
          <div
            role="separator"
            aria-orientation="vertical"
            aria-label="Resize side panel"
            aria-valuemin={minWidth}
            aria-valuemax={maxWidth}
            aria-valuenow={effectivePx}
            tabIndex={0}
            title="Drag to resize panel (double-click to reset)"
            className="nex-drawer-resize-handle"
            data-edge={position === "right" ? "left" : "right"}
            data-active={resizing ? "true" : undefined}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={endDrag}
            onLostPointerCapture={endDrag}
            onDoubleClick={resetWidth}
            onKeyDown={handleKeyDown}
          >
            <span className="nex-drawer-resize-grip" aria-hidden="true" />
          </div>
        )}
      </Drawer.Content>
    </Drawer.Root>
  );
}
