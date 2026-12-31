// SPDX-License-Identifier: AGPL-3.0-only
import { useEffect, useRef, useState } from "react";
import { Alert, Button, Text } from "@mantine/core";
import { IconCopy } from "./icons";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import "./terminal.css";
import { StatusBadge } from "./controller-ui/StatusBadge";
import { consoleReader, dataFrames, errorText, frameData, frameError, frameExit, resizeFrame } from "./apps-model";

type Phase = "idle" | "connecting" | "connected" | "ended";

// xterm writes its colours and cell sizes into <style> elements of its own, which the console's
// content security policy refuses. While it opens, each <style> it makes is a stand-in that keeps
// those rules in a constructed style sheet instead, which the policy allows. It changes only their
// text and removes them, so the stand-in needs no more than that.
export function openWithSheets(t: Pick<Terminal, "open">, el: HTMLElement) {
  const doc = el.ownerDocument, create = doc.createElement;
  doc.createElement = ((tag: string, options?: ElementCreationOptions) => {
    const made = create.call(doc, tag === "style" ? "template" : tag, options);
    if (tag !== "style") return made;
    const sheet = new CSSStyleSheet();
    doc.adoptedStyleSheets = [...doc.adoptedStyleSheets, sheet];
    Object.defineProperty(made, "textContent", { set: (css: string) => sheet.replaceSync(css) });
    made.remove = () => { Element.prototype.remove.call(made); doc.adoptedStyleSheets = doc.adoptedStyleSheets.filter(s => s !== sheet); };
    return made;
  }) as typeof doc.createElement;
  try { t.open(el); } finally { delete (doc as { createElement?: unknown }).createElement; }
}

export function useTerminal({ closed }: { closed: string }) {
  const [phase, setPhase] = useState<Phase>("idle");
  const [connectedOnce, setConnectedOnce] = useState(false);
  const [note, setNote] = useState<{ text: string; bad?: boolean } | null>(null);
  const screen = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);
  const closeTerminal = useRef<(() => void) | null>(null);
  const socket = useRef<WebSocket | null>(null);
  const attempt = useRef(0);
  const live = phase === "connecting" || phase === "connected";

  // The terminal opens with the first connect and lives as long as the tab; leaving the tab ends the session.
  function openTerminal() {
    const el = screen.current!;
    const style = getComputedStyle(el);
    const t = new Terminal({
      cursorBlink: true, scrollback: 5000, fontSize: 13, fontFamily: style.getPropertyValue("--font-mono").trim() || "monospace",
      theme: { background: style.getPropertyValue("--console-bg").trim(), foreground: style.getPropertyValue("--on-topbar").trim() },
    });
    const fit = new FitAddon();
    t.loadAddon(fit);
    openWithSheets(t, el);
    fit.fit();
    // Ctrl+Shift+C copies the selection; Ctrl+Shift+V is left to the browser, which pastes.
    t.attachCustomKeyEventHandler(e => {
      if (e.type !== "keydown" || !e.ctrlKey || !e.shiftKey) return true;
      if (e.code === "KeyC") {
        void copy();
        e.preventDefault();
        return false;
      }
      return e.code !== "KeyV";
    });
    const send = (frame: Uint8Array) => { if (socket.current?.readyState === WebSocket.OPEN) socket.current.send(frame); };
    const encoder = new TextEncoder();
    t.onData(text => dataFrames(encoder.encode(text)).forEach(send));
    t.onBinary(text => dataFrames(Uint8Array.from(text, c => c.charCodeAt(0))).forEach(send));
    t.onResize(({ cols, rows }) => send(resizeFrame(cols, rows)));
    const observer = new ResizeObserver(() => fit.fit());
    observer.observe(el);
    term.current = t;
    closeTerminal.current = () => { observer.disconnect(); t.dispose(); };
    return t;
  }
  useEffect(() => () => {
    attempt.current++;
    const ws = socket.current;
    socket.current = null;
    ws?.close();
    closeTerminal.current?.();
    term.current = null;
  }, []);

  async function connect(open: () => Promise<string>) {
    if (live) return;
    const current = ++attempt.current;
    const t = term.current ?? openTerminal();
    setPhase("connecting");
    setNote(null);
    t.reset();
    let ws: WebSocket;
    try {
      const url = await open();
      if (attempt.current !== current) return;
      ws = new WebSocket(url);
    } catch (e) {
      if (attempt.current === current) {
        setPhase("ended");
        setNote({ text: errorText(e), bad: true });
      }
      return;
    }
    ws.binaryType = "arraybuffer";
    socket.current = ws;
    const read = consoleReader();
    let connected = false, finished = false;
    ws.onopen = () => {
      if (socket.current !== ws) return;
      ws.send(resizeFrame(t.cols, t.rows));
      connected = true;
      setPhase("connected");
      setConnectedOnce(true);
      t.focus();
    };
    ws.onmessage = e => {
      if (socket.current !== ws) return;
      for (const frame of read(new Uint8Array(e.data as ArrayBuffer))) {
        if (frame.kind === frameData) {
          t.write(frame.payload);
        } else if (frame.kind === frameExit || frame.kind === frameError) {
          if (frame.kind === frameExit) {
            const code = frame.payload.length === 4 ? new DataView(frame.payload.buffer).getInt32(0) : -1;
            setNote({ text: code >= 0 ? `The command ended with exit code ${code}.` : "The session ended." });
          } else {
            setNote({ text: new TextDecoder().decode(frame.payload), bad: true });
          }
          finished = true;
          setPhase("ended");
          ws.close();
          break;
        }
      }
    };
    ws.onclose = () => {
      if (socket.current !== ws) return;
      socket.current = null;
      setPhase("ended");
      if (!finished) setNote({ text: connected ? closed : "The host did not connect the console. Check that the host is online, then connect again.", bad: true });
    };
  }

  function disconnect() {
    attempt.current++;
    const ws = socket.current;
    socket.current = null;
    ws?.close();
    setPhase("ended");
    setNote({ text: "Disconnected." });
  }

  async function paste() {
    const ws = socket.current;
    try {
      const text = await navigator.clipboard.readText();
      if (socket.current !== ws) return;
      if (text) term.current?.paste(text);
    } catch {
      if (socket.current !== ws) return;
      setNote({ text: "The browser did not allow reading your clipboard; press Ctrl+Shift+V in the terminal instead.", bad: true });
    }
    term.current?.focus();
  }
  async function copy() {
    const t = term.current;
    if (t?.hasSelection()) {
      try {
        await navigator.clipboard.writeText(t.getSelection());
      } catch {
        if (term.current === t) setNote({ text: "The browser did not allow copying the terminal selection.", bad: true });
      }
    }
    t?.focus();
  }

  const badge = (
    <StatusBadge
      status={phase === "connected" ? "connected" : phase === "connecting" ? "connecting" : "unknown"}
      label={phase === "connected" ? "Connected" : phase === "connecting" ? "Connecting" : phase === "ended" && connectedOnce ? "Ended" : "Not connected"}
      size="xs"
    />
  );
  const actions = phase === "connected" && <>
    <Button type="button" size="compact-xs" variant="default" leftSection={<IconCopy size={14} aria-hidden="true" />} onClick={() => void copy()}>Copy selection</Button>
    <Button type="button" size="compact-xs" variant="default" onClick={() => void paste()}>Paste</Button>
  </>;
  const display = <>
    {note && (note.bad
      ? <Alert color="red" variant="light" radius="sm" py="xs" role="alert"><Text size="xs">{note.text}</Text></Alert>
      : <Text size="xs" role="status" style={{ color: "var(--nex-text-muted)" }}>{note.text}</Text>)}
    <div ref={screen} className="terminal-screen" data-phase={phase === "ended" && !connectedOnce ? "idle" : phase} />
  </>;
  return { badge, actions, display, connect, disconnect, live, connectedOnce };
}
