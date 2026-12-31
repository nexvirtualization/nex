// SPDX-License-Identifier: AGPL-3.0-only
// Puts focus back where it was when a dialog closes. Mantine does this only for a dialog that stays
// mounted while closed, and not when the control that opened it has gone or been disabled.
import { useEffect } from "react";

const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), [tabindex="0"]';

// The focused control and everything around it. A menu item stands for the button that opened its menu.
function focusPath(): Element[] {
  const focused = document.activeElement;
  const menuButton = focused?.closest('[role="menu"]')?.getAttribute("aria-labelledby");
  const path: Element[] = [];
  let element = (menuButton && document.getElementById(menuButton)) || focused;
  while (element && element !== document.body) {
    path.push(element);
    element = element.parentElement;
  }
  return path;
}

function returnFocus(path: Element[]) {
  const restore = () => {
    const focused = document.activeElement;
    if (focused && focused !== document.body && !focused.matches(":disabled")) return;
    for (const element of path) {
      if (!element.isConnected) continue;
      const target = element.matches(FOCUSABLE) ? element : element.querySelector(FOCUSABLE);
      if (target) return (target as HTMLElement).focus({ preventScroll: true });
    }
  };
  restore();
  // The control can still go once the change it asked for arrives, so watch until the next input.
  const watch = new MutationObserver(restore);
  watch.observe(document.body, { subtree: true, childList: true, attributeFilter: ["disabled"] });
  const stop = () => {
    watch.disconnect();
    window.removeEventListener("pointerdown", stop, { capture: true });
    window.removeEventListener("keydown", stop, { capture: true });
  };
  window.addEventListener("pointerdown", stop, { capture: true });
  window.addEventListener("keydown", stop, { capture: true });
}

export function useReturnFocus(opened: boolean) {
  useEffect(() => {
    if (!opened || typeof MutationObserver === "undefined") return; // no browser in the unit tests
    const path = focusPath();
    return () => returnFocus(path);
  }, [opened]);
}
