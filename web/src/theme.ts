// SPDX-License-Identifier: AGPL-3.0-only
import { readPreference } from "./dock";

export const themeKey = "nex.theme";

export function resolvedTheme(pref: string): "light" | "dark" {
  if (pref === "light" || pref === "dark") return pref;
  return typeof matchMedia === "function" && matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function applyTheme(pref: string) {
  const theme = resolvedTheme(pref);
  document.documentElement.dataset.theme = theme;
  // The two media-keyed tags in index.html follow the system; this makes both follow the toggle.
  document.querySelectorAll('meta[name="theme-color"]').forEach(meta => meta.setAttribute("content", theme === "dark" ? "#111422" : "#3f60e8"));
}

export function watchSystemTheme(onChange: () => void) {
  if (typeof matchMedia !== "function") return () => {};
  const mq = matchMedia("(prefers-color-scheme: dark)");
  const handler = () => { if (!readPreference(themeKey)) onChange(); };
  mq.addEventListener("change", handler);
  return () => mq.removeEventListener("change", handler);
}
