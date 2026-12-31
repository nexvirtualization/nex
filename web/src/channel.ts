// SPDX-License-Identifier: AGPL-3.0-only
import { createElement, Fragment, useEffect, useId, useState } from "react";

// Update channels. Stable follows the main branch; Development follows dev and is a pre-release of the next
// stable release. The channel is a setting Core keeps on each host: the picker only asks the host to change it
// and shows what the host reports.
export const CHANNELS = [{ id: "stable", label: "Stable" }, { id: "dev", label: "Development" }];
const about: Record<string, string> = {
  stable: "Tested releases. The default.",
  dev: "Pre-releases of the next stable release; they get less testing. For disposable hosts that try early builds.",
};
export const channelLabel = (id?: string) => CHANNELS.find(c => c.id === id)?.label ?? (id === "lab" ? "Lab" : id ?? "-");
/** The channels to choose from, with a host's own one when it follows another. */
export const channelChoices = (current: string) =>
  CHANNELS.some(c => c.id === current) ? CHANNELS : [...CHANNELS, { id: current, label: channelLabel(current) }];

// Used by the host-local page (local-updates.tsx); kept dependency-free and free of JSX/CSS.
export function ChannelPicker({ current, disabled, apply }: { current?: string; disabled: boolean; apply: (channel: string) => Promise<void> }) {
  const reported = current || "stable";
  const options = channelChoices(reported);
  const name = useId();
  const [choice, setChoice] = useState(reported);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => setChoice(reported), [reported]);
  async function change() {
    setPending(true);
    setError("");
    try {
      await apply(choice);
    } catch (e) {
      setError((e as Error).message || "The request failed.");
    } finally {
      setPending(false);
    }
  }
  return createElement(
    "div",
    { className: "channel-picker" },
    createElement(
      "fieldset",
      { disabled: disabled || pending },
      createElement("legend", null, "Update channel"),
      options.map(c =>
        createElement(
          "label",
          { key: c.id, className: "backup-choice" },
          createElement("input", { type: "radio", name, value: c.id, checked: choice === c.id, onChange: () => setChoice(c.id) }),
          createElement(
            "strong",
            null,
            c.label,
            c.id === "dev" ? createElement(Fragment, null, " ", createElement("span", { className: "kind" }, "Pre-release")) : null,
          ),
          createElement("small", null, about[c.id] ?? "Set through the API."),
        ),
      ),
    ),
    createElement(
      "button",
      { type: "button", className: "sm", disabled: disabled || pending || choice === reported, onClick: () => void change() },
      "Change channel",
    ),
    createElement("p", { className: "small" }, "Moving back to Stable offers nothing until Stable publishes a newer release than the one this host runs."),
    error ? createElement("p", { className: "warning", role: "alert" }, error) : null,
  );
}
