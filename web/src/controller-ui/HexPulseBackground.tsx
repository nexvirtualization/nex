// SPDX-License-Identifier: AGPL-3.0-only
// Decorative hexagon lattice behind the sign-in screen; light ripples out from random points or the pointer.
import { useEffect, useRef } from "react";
import { useComputedColorScheme } from "@mantine/core";

type Wave = { x: number; y: number; start: number };

const HEX_RADIUS = 22;
const WAVE_EVERY_MS = 3000;
const WAVE_LIFE_MS = 8000;
const WAVE_SPEED = 0.18; // px per ms
const WAVE_WIDTH = 70;

export function HexPulseBackground() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const dark = useComputedColorScheme("light", { getInitialValueInEffect: true }) === "dark";

  useEffect(() => {
    const canvas = canvasRef.current;
    const ctx = canvas?.getContext("2d");
    if (!canvas || !ctx) return;

    const rgb = dark ? "116, 143, 252" : "66, 99, 235";
    const reducedMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const hexWidth = Math.sqrt(3) * HEX_RADIUS;
    let width = 0;
    let height = 0;
    let cells: { x: number; y: number }[] = [];
    let waves: Wave[] = [];
    let nextWave = 0;
    let pointer: { x: number; y: number } | null = null;
    let frame = 0;

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = canvas.clientWidth;
      height = canvas.clientHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      cells = [];
      for (let row = 0; row * HEX_RADIUS * 1.5 < height + HEX_RADIUS * 2; row++) {
        for (let col = -1; col * hexWidth < width + hexWidth; col++) {
          cells.push({ x: col * hexWidth + (row % 2 ? hexWidth / 2 : 0), y: row * HEX_RADIUS * 1.5 });
        }
      }
    };

    const hexPath = (x: number, y: number, r: number) => {
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const angle = (Math.PI / 180) * (60 * i - 30);
        const px = x + r * Math.cos(angle);
        const py = y + r * Math.sin(angle);
        if (i === 0) ctx.moveTo(px, py);
        else ctx.lineTo(px, py);
      }
      ctx.closePath();
    };

    const draw = (now: number) => {
      ctx.clearRect(0, 0, width, height);
      ctx.lineWidth = 1;
      for (const cell of cells) {
        let pulse = 0;
        for (const wave of waves) {
          const age = now - wave.start;
          const ring = 1 - Math.abs(Math.hypot(cell.x - wave.x, cell.y - wave.y) - age * WAVE_SPEED) / WAVE_WIDTH;
          if (ring > 0) pulse += ring * (1 - age / WAVE_LIFE_MS);
        }
        pulse = Math.min(1, pulse);
        hexPath(cell.x, cell.y, HEX_RADIUS - 3);
        ctx.strokeStyle = `rgba(${rgb}, ${0.07 + 0.5 * pulse})`;
        ctx.stroke();
        if (pulse > 0.25) {
          ctx.fillStyle = `rgba(${rgb}, ${0.14 * pulse})`;
          ctx.fill();
        }
      }
    };

    const step = (now: number) => {
      if (now > nextWave) {
        waves.push({
          x: pointer ? pointer.x : Math.random() * width,
          y: pointer ? pointer.y : Math.random() * height,
          start: now,
        });
        nextWave = now + WAVE_EVERY_MS;
      }
      waves = waves.filter((wave) => now - wave.start < WAVE_LIFE_MS);
      draw(now);
      frame = requestAnimationFrame(step);
    };

    const start = () => {
      cancelAnimationFrame(frame);
      if (reducedMotion) draw(0);
      else if (!document.hidden) frame = requestAnimationFrame(step);
    };
    const onResize = () => {
      resize();
      start();
    };
    const onPointerMove = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      pointer = { x: event.clientX - rect.left, y: event.clientY - rect.top };
    };
    const onPointerLeave = () => {
      pointer = null;
    };

    resize();
    start();
    window.addEventListener("resize", onResize);
    document.addEventListener("visibilitychange", start);
    window.addEventListener("pointermove", onPointerMove);
    document.addEventListener("pointerleave", onPointerLeave);
    return () => {
      cancelAnimationFrame(frame);
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", start);
      window.removeEventListener("pointermove", onPointerMove);
      document.removeEventListener("pointerleave", onPointerLeave);
    };
  }, [dark]);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      style={{
        position: "absolute",
        inset: 0,
        width: "100%",
        height: "100%",
        pointerEvents: "none",
        maskImage: "radial-gradient(ellipse at center, rgba(0,0,0,0.35) 0%, #000 70%)",
        WebkitMaskImage: "radial-gradient(ellipse at center, rgba(0,0,0,0.35) 0%, #000 70%)",
      }}
    />
  );
}
