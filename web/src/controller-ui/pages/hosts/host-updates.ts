// SPDX-License-Identifier: AGPL-3.0-only
// Shared Nex Core host image update state and cluster rollout target helpers.
import type { ImageAction, ImageRelease, ImageStatus } from "../../../cluster-types";
import { releaseVersion } from "../../../labels";
import type { Host } from "../../../types";

export function hostImageFromInventory(host: Host): ImageStatus | undefined {
  return (host.inventory as { image?: ImageStatus } | null)?.image;
}

export function hostCoreVersion(host: Host): string {
  const raw = host.inventory?.os_version || host.inventory?.agent_version || "";
  const matched = raw.match(/Nex Core\s+(\S+)/i)?.[1];
  return releaseVersion(matched || host.inventory?.agent_version || raw) || "Not reported";
}

export const IMAGE_PHASE_LABELS: Record<string, string> = {
  idle: "Up to date",
  checking: "Checking",
  downloading: "Downloading",
  writing: "Writing unused slot",
  staged: "Staged (next boot unchanged)",
  armed: "Armed (reboot pending)",
  booted: "Booted (awaiting health check)",
  committed: "Committed",
  rolled_back: "Rolled back",
  swapping: "Swapping Controller image",
};

export function formatRelease(release?: ImageRelease, includeSlot = true): string {
  if (!release) return "-";
  return `${release.label} (seq ${release.sequence}${includeSlot && release.slot ? `, slot ${release.slot}` : ""})`;
}

export function activeImageOperationLabel(image?: ImageStatus): string {
  if (!image) return "";
  if (image.operation && !image.operation.finished_at) {
    return IMAGE_PHASE_LABELS[image.operation.phase] || image.operation.phase || "Updating";
  }
  if (
    image.phase === "checking" ||
    image.phase === "downloading" ||
    image.phase === "writing" ||
    image.phase === "swapping"
  ) {
    return IMAGE_PHASE_LABELS[image.phase] || image.phase;
  }
  return "";
}

export function computeImageActions(
  image: ImageStatus | undefined,
  connection: string,
): Record<ImageAction, { enabled: boolean; why: string }> {
  const off = (why: string) => ({ enabled: false, why });
  const on = { enabled: true, why: "" };
  if (!image) {
    const why = "This host has not reported its image state yet.";
    return { check: off(why), apply: off(why), activate: off(why), rollback: off(why), cancel: off(why) };
  }
  if (connection !== "fresh") {
    const why = "This host is offline or not reporting. Update actions wait until it reconnects.";
    return { check: off(why), apply: off(why), activate: off(why), rollback: off(why), cancel: off(why) };
  }
  const opBusy = Boolean(image.operation && !image.operation.finished_at);
  const armed = image.phase === "armed" || image.phase === "booted";
  const op = opBusy ? image.operation : undefined;
  const cancelBlocked = armed
    ? "Cancel is refused once the update is armed."
    : op?.kind === "activate" || op?.kind === "rollback"
      ? "Activation or rollback cannot be cancelled."
      : op?.phase === "swapping"
        ? "The Controller swap cannot be cancelled."
        : opBusy && (op?.phase === "writing" || image.phase === "writing")
          ? "The image is being written."
          : "";
  return {
    check: opBusy ? off("An update operation is running.") : on,
    apply: opBusy
      ? off("An update operation is running.")
      : armed
        ? off("The update is armed; reboot or roll back first.")
        : !image.available || image.available.sequence <= image.booted.sequence
          ? off("No newer release found. Check first.")
          : on,
    activate: opBusy
      ? off("An update operation is running.")
      : image.phase === "staged" && image.staged
        ? on
        : off("Nothing is staged."),
    rollback: opBusy
      ? off("An update operation is running.")
      : image.previous && (image.phase === "committed" || image.phase === "booted")
        ? on
        : off("No previous release available to roll back to."),
    cancel: cancelBlocked
      ? off(cancelBlocked)
      : opBusy || image.phase === "staged"
        ? on
        : off("No update is running or staged."),
  };
}

export type KnownClusterRelease = {
  sequence: number;
  label: string;
  availableHosts: number;
  stagedHosts: number;
  bootedHosts: number;
};

export type ClusterUpdateSummary = {
  knownReleases: KnownClusterRelease[];
  recommended?: { sequence: number; label: string; needsUpdateCount: number };
  partialCandidate?: {
    sequence: number;
    label: string;
    missingHostNames: string[];
    offlineHostNames: string[];
  };
};

export type ResolvedTargetRelease = {
  sequence: number;
  label: string;
  source: "detected" | "manual" | "none";
  error: string;
};

export function summarizeClusterUpdates(
  hosts: { name: string; online?: boolean; image?: ImageStatus }[],
): ClusterUpdateSummary {
  const bySeq = new Map<number, KnownClusterRelease>();
  const record = (rel: ImageRelease | undefined, kind: "available" | "staged" | "booted") => {
    if (!rel || !rel.sequence || rel.sequence < 1) return;
    const existing = bySeq.get(rel.sequence) ?? {
      sequence: rel.sequence,
      label: rel.label,
      availableHosts: 0,
      stagedHosts: 0,
      bootedHosts: 0,
    };
    if (!existing.label && rel.label) existing.label = rel.label;
    if (kind === "available") existing.availableHosts += 1;
    else if (kind === "staged") existing.stagedHosts += 1;
    else if (kind === "booted") existing.bootedHosts += 1;
    bySeq.set(rel.sequence, existing);
  };

  const offeredSeqs: number[] = [];
  for (const h of hosts) {
    const img = h.image;
    if (!img) continue;
    record(img.booted, "booted");
    record(img.staged, "staged");
    record(img.available, "available");
    if (img.available && img.booted && img.available.sequence > img.booted.sequence) {
      offeredSeqs.push(img.available.sequence);
    }
  }

  const knownReleases = Array.from(bySeq.values()).sort((a, b) => b.sequence - a.sequence);

  if (offeredSeqs.length === 0) {
    return { knownReleases };
  }

  const candidateSeq = Math.min(...offeredSeqs);
  const candidateLabel = bySeq.get(candidateSeq)?.label || "";
  const missingHostNames: string[] = [];
  const offlineHostNames: string[] = [];
  let needsUpdateCount = 0;

  for (const h of hosts) {
    const img = h.image;
    const bootedSeq = img?.booted?.sequence ?? 0;
    const availSeq = img?.available?.sequence ?? 0;
    const stagedSeq = img?.staged?.sequence ?? 0;
    if (bootedSeq < candidateSeq) needsUpdateCount += 1;
    if (availSeq < candidateSeq && bootedSeq < candidateSeq && stagedSeq < candidateSeq) {
      if (h.online === false) offlineHostNames.push(h.name);
      else missingHostNames.push(h.name);
    }
  }

  if (missingHostNames.length === 0 && offlineHostNames.length === 0) {
    return {
      knownReleases,
      recommended: { sequence: candidateSeq, label: candidateLabel, needsUpdateCount },
    };
  }

  return {
    knownReleases,
    partialCandidate: {
      sequence: candidateSeq,
      label: candidateLabel,
      missingHostNames,
      offlineHostNames,
    },
  };
}

export function resolveTargetRelease(
  rawInput: string,
  summary: ClusterUpdateSummary,
): ResolvedTargetRelease {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    if (summary.recommended) {
      return {
        sequence: summary.recommended.sequence,
        label: summary.recommended.label,
        source: "detected",
        error: "",
      };
    }
    return { sequence: 0, label: "", source: "none", error: "" };
  }

  // Plain positive sequence number: "122", "seq 122", "#122"
  const seqMatch = /^(?:seq\s*|#)?(\d+)$/i.exec(trimmed);
  if (seqMatch) {
    const seq = Number(seqMatch[1]);
    if (!Number.isSafeInteger(seq)) {
      return { sequence: 0, label: "", source: "none", error: "Release sequence number is out of range." };
    }
    if (seq < 1) {
      return { sequence: 0, label: "", source: "none", error: "Enter a release sequence of 1 or higher." };
    }
    const known = summary.knownReleases.find((r) => r.sequence === seq);
    return { sequence: seq, label: known?.label || "", source: "manual", error: "" };
  }

  // Formatted copy-paste from the table: "0.9.8-dev.122 (seq 122)" or "0.9.8-dev.122 (seq 122, slot b)"
  const formattedMatch = /^(.*?)\s*\(seq\s*(\d+)(?:,\s*[^)]+)?\)$/i.exec(trimmed);
  if (formattedMatch) {
    const seq = Number(formattedMatch[2]);
    if (!Number.isSafeInteger(seq)) {
      return { sequence: 0, label: "", source: "none", error: "Release sequence number is out of range." };
    }
    if (seq < 1) {
      return { sequence: 0, label: "", source: "none", error: "Release sequence must be 1 or higher." };
    }
    const known = summary.knownReleases.find((r) => r.sequence === seq);
    return {
      sequence: seq,
      label: known?.label || formattedMatch[1].trim(),
      source: "manual",
      error: "",
    };
  }

  // Pasted version string (e.g. "0.9.8-dev.122"): resolve against releases reported by cluster hosts
  const lower = trimmed.toLowerCase();
  const matches = summary.knownReleases.filter((r) => r.label.toLowerCase() === lower);
  if (matches.length === 1) {
    return { sequence: matches[0].sequence, label: matches[0].label, source: "manual", error: "" };
  }
  if (matches.length > 1) {
    return {
      sequence: 0,
      label: "",
      source: "none",
      error: `Multiple sequences match "${trimmed}" (${matches.map((m) => `seq ${m.sequence}`).join(", ")}). Enter the sequence number instead.`,
    };
  }
  return {
    sequence: 0,
    label: "",
    source: "none",
    error: `Version "${trimmed}" has not been reported by any host in this cluster yet. Click Check all hosts first, or enter a sequence number.`,
  };
}
