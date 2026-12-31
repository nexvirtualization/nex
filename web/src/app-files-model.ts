// SPDX-License-Identifier: AGPL-3.0-only
export const fileLimit = 256 * 1024;
export type AppFile = { name: string; type: string; size: number; modified: string; identity: string };
export type FilesResult = { volumes?: string[]; entries?: AppFile[]; content?: string; identity?: string };
export type FilesRequest = { expected_revision?: number; operation: string; volume?: string; path?: string; destination?: string; content?: string; identity?: string; overwrite?: boolean; destination_identity?: string };
export const joinFilePath = (folder: string, name: string) => folder ? `${folder}/${name}` : name;
export function fileNameValid(name: string) {
  return !!name && name !== "." && name !== ".." && !/[\\/\x00]/.test(name) && new TextEncoder().encode(name).length <= 255;
}
export function encodeFile(bytes: Uint8Array) {
  let raw = "";
  for (const b of bytes) raw += String.fromCharCode(b);
  return btoa(raw);
}
export function decodeFile(content = "") { return Uint8Array.from(atob(content), c => c.charCodeAt(0)); }
export function textFile(content = "") {
  const bytes = decodeFile(content);
  if (bytes.includes(0)) throw new Error("This is a binary file. Use Download to save it.");
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes); }
  catch { throw new Error("This file is not UTF-8 text. Use Download to save it."); }
}
export function visibleFiles(entries: AppFile[], query: string, hidden: boolean, sort: string, reverse: boolean) {
  return entries.filter(e => (hidden || !e.name.startsWith(".")) && e.name.toLocaleLowerCase().includes(query.toLocaleLowerCase())).sort((a, b) => {
    if (a.type !== b.type) return a.type === "directory" ? -1 : 1;
    const cmp = sort === "size" ? a.size - b.size : sort === "modified" ? Date.parse(a.modified) - Date.parse(b.modified) : a.name.localeCompare(b.name, undefined, { numeric: true });
    return (reverse ? -1 : 1) * (cmp || a.name.localeCompare(b.name));
  });
}

export const fileLineEnding = (text: string) => text.match(/\r\n|\r|\n/)?.[0] ?? "\n";
export const fileTextWithLineEnding = (text: string, ending: string) => text.replace(/\r\n|\r|\n/g, ending);

export const fileRouteChangeEvent = "nex:before-file-route-change";
export function watchHashRoute(change: (route: string) => void, canonical: (route: string) => string = route => route) {
  let route = location.hash.slice(1) || "/";
  let index: number = window.history.state?.nexRouteIndex ?? 0;
  let restoring = false;
  window.history.replaceState({ ...window.history.state, nexRouteIndex: index }, "");
  const accept = (nextRoute: string, nextIndex: number) => {
    route = canonical(nextRoute);
    index = nextIndex;
    // Keep the existing entry's index when normalizing a bookmark so Back can restore it after a veto.
    if (route !== nextRoute) window.history.replaceState(window.history.state, "", `#${route}`);
    change(route);
  };
  if (canonical(route) !== route) accept(route, index);
  const navigate = () => {
    const nextRoute = location.hash.slice(1) || "/";
    const nextIndex: number = window.history.state?.nexRouteIndex ?? index + 1;
    if (restoring) {
      if (nextIndex === index) restoring = false;
      return;
    }
    window.history.replaceState({ ...window.history.state, nexRouteIndex: nextIndex }, "");
    if (nextRoute === route) { index = nextIndex; return; }
    if (canonical(nextRoute) !== route && !window.dispatchEvent(new Event(fileRouteChangeEvent, { cancelable: true }))) {
      // Restore the original history entry, not just its URL, so Back still works after Cancel.
      restoring = true;
      window.history.go(index - nextIndex);
      return;
    }
    accept(nextRoute, nextIndex);
  };
  window.addEventListener("hashchange", navigate);
  window.addEventListener("popstate", navigate);
  return () => {
    window.removeEventListener("hashchange", navigate);
    window.removeEventListener("popstate", navigate);
  };
}
