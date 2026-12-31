// SPDX-License-Identifier: AGPL-3.0-only
import type { ReactNode } from "react";
import * as nex from "./icons";
import type { IconProps } from "./icons";

// The state dot keeps the colour of the state it marks, so it is not a library icon.
const Dot = ({ size, className }: IconProps) => <svg width={size} height={size} className={className} viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="5" fill="currentColor" /></svg>;

// The Nex Core host page's icon names, drawn from the shared icon library.
const icons = {
  check: nex.IconCheck,
  success: nex.IconSuccess,
  close: nex.IconClose,
  plus: nex.IconPlus,
  minus: nex.IconMinus,
  info: nex.IconInformation,
  warning: nex.IconWarning,
  error: nex.IconError,
  pause: nex.IconPause,
  clock: nex.IconWaiting,
  dot: Dot,
  refresh: nex.IconRefresh,
  deploy: nex.IconDeploy,
  vm: nex.IconVm,
  console: nex.IconConsole,
  updates: nex.IconHostUpdate,
  system: nex.IconHosts,
  settings: nex.IconSettings,
  sun: nex.IconLight,
  moon: nex.IconDark,
  monitor: nex.IconMatchSystem,
  power: nex.IconPower,
  stop: nex.IconStop,
  play: nex.IconStart,
  controller: nex.IconController,
  external: nex.IconOpenExternal,
  "sign-out": nex.IconSignOut,
  copy: nex.IconCopy,
  eye: nex.IconShow,
  "eye-off": nex.IconHide,
  "chevron-left": nex.IconChevronLeft,
  network: nex.IconNetworks,
  disk: nex.IconDisk,
  cpu: nex.IconProcessor,
  memory: nex.IconMemory,
  server: nex.IconHosts,
  speaker: nex.IconSoundOn,
  "speaker-off": nex.IconSoundOff,
} satisfies Record<string, (props: IconProps) => ReactNode>;

export type IconName = keyof typeof icons;
export type Destination = "deploy" | "vms" | "console" | "updates" | "recovery" | "system";

export function Icon({ name, size = 20 }: { name: IconName; size?: number }) {
  const Glyph = icons[name];
  return <Glyph size={size} className="icon" />;
}

// Hex dots: the Nex mark's tile shape as a small decorative cluster for tile corners and empty states.
export function HexDots({ count = 3 }: { count?: number }) {
  return <span className="hex-dots" aria-hidden="true">{Array.from({ length: count }, (_, i) => <i key={i} />)}</span>;
}
