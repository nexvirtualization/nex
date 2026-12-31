// SPDX-License-Identifier: AGPL-3.0-only
// Share: the cluster card as a picture, its crest as a sticker, or both as text.
import { useCallback, useState } from "react";
import { Button, Modal, SegmentedControl, Switch } from "@mantine/core";
import { IconCopy, IconDownload } from "../../icons";
import { cardSpecs, cardText, guestSpec, shareTitle, wrap, type ClusterCardFacts } from "../../cluster-card-model";
import { crestLayers, paletteFor } from "../../cluster-crest";

type Format = "card" | "sticker" | "text";

function drawCrest(ctx: CanvasRenderingContext2D, facts: ClusterCardFacts, x: number, y: number, scale: number) {
  ctx.save();
  ctx.translate(x, y);
  ctx.scale(scale, scale);
  ctx.lineJoin = "round";
  for (const { points, fill, stroke, width, dash } of crestLayers(facts.id, facts.hosts).flatMap((layer) => layer.shapes)) {
    ctx.beginPath();
    points.forEach(([px, py], i) => (i ? ctx.lineTo(px, py) : ctx.moveTo(px, py)));
    ctx.closePath();
    if (fill) {
      ctx.fillStyle = fill;
      ctx.fill();
    }
    if (stroke) {
      ctx.strokeStyle = stroke;
      ctx.lineWidth = width ?? 1;
      ctx.setLineDash(dash ? [dash, dash] : []);
      ctx.stroke();
    }
  }
  ctx.restore();
}

function drawCard(ctx: CanvasRenderingContext2D, facts: ClusterCardFacts, names: boolean) {
  const palette = paletteFor(facts.id);
  ctx.fillStyle = palette.ground;
  ctx.fillRect(0, 0, 1200, 630);
  drawCrest(ctx, facts, 250, 315, 2.05);
  const title = (size: number) => { ctx.font = `850 ${size}px "Nex Rounded", sans-serif`; };
  const name = shareTitle(facts, names);
  title(66);
  title(Math.min(66, (66 * 640) / ctx.measureText(name).width));
  ctx.fillStyle = palette.ink;
  ctx.fillText(name, 500, 118);
  ctx.fillStyle = palette.metal;
  ctx.fillRect(500, 144, 640, 2);
  const rows = [...cardSpecs(facts, names), ...guestSpec(facts)].map(([label, value]) => ({ label, lines: wrap(value, 35) }));
  // Long lists shrink to fit above the bottom edge.
  const fit = Math.min(1, 410 / rows.reduce((height, { lines }) => height + lines.length * 29 + 11, 0));
  ctx.font = `${22 * fit}px "Nex Mono", monospace`;
  let y = 196;
  for (const { label, lines } of rows) {
    ctx.fillStyle = palette.muted;
    ctx.fillText(label, 500, y);
    ctx.fillStyle = palette.ink;
    for (const line of lines) {
      ctx.fillText(line, 636, y, 524);
      y += 29 * fit;
    }
    y += 11 * fit;
  }
}

function ShareCluster({ facts }: { facts: ClusterCardFacts }) {
  const [format, setFormat] = useState<Format>("card");
  const [names, setNames] = useState(false);
  const [note, setNote] = useState("");
  const [canvas, setCanvas] = useState<HTMLCanvasElement | null>(null);
  const text = cardText(facts, names);

  // Drawn at twice its size so it stays sharp when shared.
  const draw = useCallback((element: HTMLCanvasElement | null) => {
    setCanvas(element);
    const ctx = element?.getContext("2d");
    if (!element || !ctx) return;
    const paint = () => {
      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, element.width, element.height);
      ctx.scale(2, 2);
      if (format === "sticker") drawCrest(ctx, facts, 500, 500, 5);
      else drawCard(ctx, facts, names);
    };
    paint();
    // A canvas does not wait for fonts, so draw again once they have loaded.
    void Promise.all(['850 66px "Nex Rounded"', '22px "Nex Mono"'].map((font) => document.fonts.load(font))).then(paint, () => {});
  }, [facts, format, names]);

  const picture = () => new Promise<Blob>((resolve, reject) => {
    if (!canvas) reject(new Error("The picture is not ready."));
    else canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error("The picture could not be made."))), "image/png");
  });
  const copy = async () => {
    try {
      if (format === "text") await navigator.clipboard.writeText(text);
      else await navigator.clipboard.write([new ClipboardItem({ "image/png": picture() })]);
      setNote("Copied.");
    } catch {
      setNote(format === "text" ? "Your browser blocked copying. Select the text instead." : "Your browser blocked copying. Download it instead.");
    }
  };
  const download = async () => {
    try {
      const url = URL.createObjectURL(await picture());
      const link = document.createElement("a");
      link.href = url;
      link.download = `${shareTitle(facts, names).toLowerCase().replace(/\W+/g, "-")}-${format}.png`;
      link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
      setNote("");
    } catch {
      setNote("The picture could not be made. Try again.");
    }
  };

  return (
    <div className="cluster-share">
      <SegmentedControl fullWidth aria-label="Format" value={format} onChange={(value) => { setFormat(value as Format); setNote(""); }}
        data={[{ value: "card", label: "Card" }, { value: "sticker", label: "Sticker" }, { value: "text", label: "Text" }]} />
      <div className="cluster-share-preview">
        {format === "text"
          ? <pre tabIndex={0} role="region" aria-label="Card as text">{text}</pre>
          : <canvas ref={draw} key={format} width={format === "card" ? 2400 : 2000} height={format === "card" ? 1260 : 2000}
            data-format={format} role="img" aria-label={format === "card" ? `Card for ${facts.name}` : `Crest of ${facts.name}`} />}
      </div>
      <div className="cluster-share-actions">
        {format !== "sticker" && (
          <Switch label="Show host names" checked={names} onChange={(event) => { setNames(event.currentTarget.checked); setNote(""); }} />
        )}
        <span role="status">{note}</span>
        {format !== "text" && <Button variant="default" leftSection={<IconDownload size={17} />} onClick={() => void download()}>Download</Button>}
        <Button leftSection={<IconCopy size={17} />} onClick={() => void copy()}>Copy</Button>
      </div>
    </div>
  );
}

// The dialog's content goes away when it closes, so host names are off again the next time.
export function ShareClusterModal({ facts, opened, onClose }: { facts: ClusterCardFacts; opened: boolean; onClose: () => void }) {
  return (
    <Modal opened={opened} onClose={onClose} title={`Share ${facts.name}`} size={760} centered radius="md">
      <ShareCluster facts={facts} />
    </Modal>
  );
}
