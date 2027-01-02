// SPDX-License-Identifier: AGPL-3.0-only
// Create VM: Nex asks one question per screen. Each answer prints onto a build ticket beside the
// questions; clicking a ticket line returns to that question, and Create stamps it and tears it off.
import "./CreateVMWizard.css";
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode, type RefObject } from "react";
import { Modal, NumberInput, SegmentedControl, Select, Switch, TextInput, Textarea } from "@mantine/core";
import { useMediaQuery } from "@mantine/hooks";
import { IconClose, IconIso, IconPlus, IconSearch, IconVm } from "../../../icons";
import { allows, clusterPlace, refusal } from "../../../access";
import type { MembersReport } from "../../../cluster-types";
import { guestLogoSrc } from "../../../guest-os";
import type { Host as ManagedHost, Media } from "../../../managed";
import type { ShellContext } from "../../../shell-types";
import type { Data } from "../../../types";
import { diskProvisioningSupported } from "../../../storage-model";
import {
  adapterNames,
  adapterNotes,
  applyTopology,
  baselineUnavailable,
  blankDraft,
  busNames,
  cacheHelp,
  cacheNames,
  cpuChoices,
  cpuMigrationHelp,
  createIssues,
  createPayload,
  createSteps,
  defaultDriversMedia,
  describeNetwork,
  discGroups,
  driversDriveReady,
  fixedCPU,
  hostChoices,
  hostLimits,
  hostResources,
  issueStep,
  leftOutWarning,
  nestedHelp,
  readyHost,
  removeDisk,
  renumberBoot,
  selectNested,
  stepIssue,
  storageFree,
  suggestName,
  MAX_DEVICES,
  toggleNetwork,
  updateDisk,
  updateNIC,
  withCPUModel,
  withDisk,
  withGuestOS,
  withHost,
  withHostCPU,
  withMedia,
  withName,
  type ClusterResources,
  type CreateStep,
  type PlacementState,
  type VMDraft,
} from "../../../vm-create-model";
import { pendingVMCreate, submitVMCreate, takeDraft, type PendingVMCreate } from "../../../vm-draft";
import { NexBrandMark } from "../../NexBrandMark";
import { formatBytes } from "../../format";
import { renderCacheOption } from "./CacheOption";
import { useVMHostInventory } from "./useVMHostInventory";

type Option = { key: string; title: ReactNode; sub?: ReactNode; icon?: ReactNode; pressed: boolean; disabled?: boolean; pick: () => void };
type Line = { id: CreateStep; label: string; value: string };

const OS = [
  { id: "linux", title: "Linux", sub: "VirtIO defaults" },
  { id: "windows", title: "Windows", sub: "Driver disc and TPM 2.0" },
  { id: "other", title: "Something else", sub: "Standard UEFI" },
];
const PRESETS = [
  { id: "light", title: "Light", cpu: 1, mem: 2 },
  { id: "standard", title: "Standard", cpu: 2, mem: 4 },
  { id: "heavy", title: "Heavy", cpu: 8, mem: 16 },
];
const SIZES = [20, 40, 80, 160];
const UNAVAILABLE = "Controller inventory could not be loaded.";
const clusterResources = (data: Data, id: string): ClusterResources => ({
  hosts: data.hosts.filter((h) => h.cluster_id === id) as unknown as ManagedHost[],
  storage: data.storage.filter((s) => s.cluster_id === id),
  networks: data.networks.filter((n) => n.cluster_id === id),
  media: data.media.filter((m) => m.cluster_id === id),
});
const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;

export type CreateVMModalProps = {
  opened: boolean;
  onClose: () => void;
  ctx: ShellContext;
  defaultClusterID: string;
  defaultHostID?: string;
  onCreated?: (vmID: string, clusterID: string) => void;
};

export function CreateVMModal({ opened, onClose, ctx, defaultClusterID, defaultHostID, onCreated }: CreateVMModalProps) {
  const { data, access, reload, unavailable, onNotice, session } = ctx;
  const apiRef = useRef(ctx.api);
  apiRef.current = ctx.api;

  const creatableClusters = useMemo(
    () => data.clusters.filter((c) => allows(access, "vm.create", clusterPlace(data, c.id))),
    [data, access],
  );
  const preferredCluster = creatableClusters.find((c) => c.id === defaultClusterID)?.id
    ?? creatableClusters.find((c) => pendingVMCreate(session.username, c.id))?.id
    ?? creatableClusters[0]?.id ?? "";

  const [clusterID, setClusterID] = useState(preferredCluster);
  const [draft, setDraft] = useState<VMDraft>(blankDraft);
  const [held, setHeld] = useState<PendingVMCreate>();
  const [cpuChosen, setCpuChosen] = useState(false);
  const [tpmChosen, setTpmChosen] = useState(false);
  const [placement, setPlacement] = useState<Record<string, PlacementState> | null>(null);
  const [placementLoading, setPlacementLoading] = useState(false);
  const [working, setWorking] = useState(false);
  const [error, setError] = useState("");
  const sending = useRef(false);

  const [at, setAt] = useState<CreateStep>("os");
  const [dir, setDir] = useState<"fwd" | "back">("fwd");
  const [seen, setSeen] = useState<Set<CreateStep>>(new Set());
  const [returnTo, setReturnTo] = useState<CreateStep | null>(null);
  const [tried, setTried] = useState(false);
  const [autoNext, setAutoNext] = useState(false);
  const [custom, setCustom] = useState(false);
  const [details, setDetails] = useState<Set<number>>(new Set());
  const [phase, setPhase] = useState<"edit" | "stamp" | "tear">("edit");
  const [nod, setNod] = useState(0);
  const [printedAt] = useState(() => new Date().toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }));
  const narrow = useMediaQuery("(max-width: 900px)");
  const headingRef = useRef<HTMLHeadingElement>(null);
  const nameRef = useRef<HTMLInputElement>(null);
  const discRef = useRef<HTMLInputElement>(null);
  const qRef = useRef<HTMLDivElement>(null);
  const feedRef = useRef<HTMLLIElement>(null);
  const ticketRef = useRef<HTMLDivElement>(null);
  const ticketRect = useRef<DOMRect | null>(null);

  const cluster = data.clusters.find((c) => c.id === clusterID);
  const resources = useMemo(() => clusterResources(data, clusterID), [data, clusterID]);
  const clusterHosts = resources.hosts;
  const clusterVMs = useMemo(() => data.vms.filter((v) => v.cluster_id === clusterID), [data.vms, clusterID]);
  const manyClusters = creatableClusters.length > 1;

  /** Start the draft for a cluster; returns the question it opens on. */
  function openCluster(id: string): CreateStep {
    const pending = pendingVMCreate(session.username, id);
    const restored: Partial<VMDraft> = pending ? JSON.parse(pending.payload) : takeDraft(id, session.username);
    setClusterID(id);
    setPlacement(null);
    setPlacementLoading(false);
    setHeld(pending);
    const defaults = blankDraft();
    const merged: VMDraft = { ...defaults, ...restored, cpu: { ...defaults.cpu, ...restored.cpu } };
    const preferredHost = !pending && defaultHostID && data.hosts.some((h) => h.id === defaultHostID && h.cluster_id === id) ? defaultHostID : "";
    setDraft(preferredHost ? withHost(merged, preferredHost, clusterResources(data, id)) : merged);
    setCpuChosen(Boolean(restored.cpu?.model));
    setTpmChosen(Boolean(restored.boot?.tpm));
    setError("");
    // A reopened failed creation starts on its full ticket; a fresh one on the first question.
    const first: CreateStep = restored.name ? "review" : manyClusters ? "cluster" : "os";
    setAt(first);
    setDir("fwd");
    setSeen(new Set());
    setReturnTo(null);
    setTried(false);
    setCustom(false);
    setDetails(new Set());
    setPhase("edit");
    return first;
  }

  const wasOpenedRef = useRef(false);
  useEffect(() => {
    if (!opened) {
      wasOpenedRef.current = false;
    } else if (!wasOpenedRef.current && preferredCluster) {
      wasOpenedRef.current = true;
      openCluster(preferredCluster);
    }
  }, [opened, preferredCluster]);

  // The cluster master's report says which members are in maintenance (apiRef keeps api out of deps).
  useEffect(() => {
    if (!opened || !clusterID) {
      setPlacement(null);
      return;
    }
    if (!allows(access, "config.read", clusterPlace(data, clusterID))) {
      setPlacement({});
      return;
    }
    const controller = new AbortController();
    setPlacementLoading(true);
    setPlacement(null);
    apiRef.current<MembersReport>(`clusters/${encodeURIComponent(clusterID)}/members`, "GET", undefined, undefined, undefined, controller.signal)
      .then((report) => {
        if (controller.signal.aborted) return;
        const map: Record<string, PlacementState> = {};
        for (const m of report.members ?? []) {
          map[m.host_id] = report.authoritative
            ? { maintenance: Boolean(m.maintenance) }
            : { reason: "The cluster master's maintenance report is not current." };
        }
        setPlacement(map);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        const msg = err instanceof Error ? err.message : String(err);
        setPlacement(Object.fromEntries(clusterHosts.map((h) => [h.id, { reason: msg }])));
      })
      .finally(() => {
        if (!controller.signal.aborted) setPlacementLoading(false);
      });
    return () => controller.abort();
  }, [opened, clusterID]);

  const summaryHost = data.hosts.find((h) => h.id === draft.host_id && h.cluster_id === clusterID);
  const hostReport = useVMHostInventory(ctx, opened && !held ? summaryHost : undefined);
  const selectedHost = (hostReport.host ?? summaryHost) as ManagedHost | undefined;
  useEffect(() => {
    const host = hostReport.host as ManagedHost | undefined;
    if (host) setDraft((current) => withHostCPU(current, host, cpuChosen));
  }, [hostReport.host, cpuChosen]);

  const usable = useMemo(() => hostResources(resources, draft.host_id), [resources, draft.host_id]);
  const driversReady = driversDriveReady(selectedHost);
  const { maxCPUs, maxGiB } = hostLimits(selectedHost);
  const issues = createIssues(draft, {
    clusterID,
    clusterName: cluster?.name || "",
    vms: clusterVMs,
    storage: resources.storage,
    usableNetworks: usable.networks,
    host: selectedHost,
    summaryHost: summaryHost as unknown as ManagedHost | undefined,
    placement,
    placementLoading,
    inventory: hostReport,
  });
  const permissionIssue = clusterID && allows(access, "vm.create", clusterPlace(data, clusterID)) ? "" : refusal("create VMs in this cluster");
  const blocked = permissionIssue || (unavailable ? UNAVAILABLE : "");
  const hosts = useMemo(() => hostChoices(clusterHosts, clusterVMs, placement), [clusterHosts, clusterVMs, placement]);
  const uefi = draft.boot.firmware === "uefi";
  const steps = createSteps(manyClusters, draft);
  const index = steps.indexOf(at);
  // A held request whose own send is in flight keeps the torn ticket; the retry screen is for one left unanswered.
  const retry = Boolean(held) && phase === "edit";
  const reviewing = at === "review" || retry;
  const blocker = stepIssue(at, issues);
  const showIssue = tried || (at === "name" ? Boolean(draft.name) : at === "host" ? Boolean(draft.host_id) : true);

  useEffect(() => {
    if (!opened) return;
    const t = setTimeout(() => (at === "name" ? nameRef.current : at === "media" ? discRef.current : headingRef.current)?.focus(), 60);
    return () => clearTimeout(t);
  }, [at, opened, retry]);

  // The ticket glides between the side column and the centre when review opens or closes.
  useLayoutEffect(() => {
    const el = ticketRef.current;
    if (!el) return;
    const now = el.getBoundingClientRect();
    const prev = ticketRect.current;
    ticketRect.current = now;
    if (prev && !reducedMotion() && Math.abs(prev.left - now.left) > 40) {
      el.animate([{ transform: `translate(${prev.left - now.left}px, ${prev.top - now.top}px)` }, { transform: "none" }],
        { duration: 600, easing: "cubic-bezier(.2,.8,.2,1)" });
    }
  }, [reviewing]);

  // A picked answer continues by itself once nothing blocks it, such as the host's inventory still loading.
  useEffect(() => {
    if (!autoNext || blocker) return;
    const t = setTimeout(next, reducedMotion() ? 0 : 280);
    return () => clearTimeout(t);
  }, [autoNext, blocker]);

  // Create: the stamp lands, the ticket tears off, then the request is sent.
  useEffect(() => {
    if (phase === "edit") return;
    const quick = reducedMotion();
    const t = phase === "stamp"
      ? setTimeout(() => setPhase("tear"), quick ? 350 : 800)
      : setTimeout(() => void handleSubmit(), quick ? 450 : 1100);
    return () => clearTimeout(t);
  }, [phase]);

  const handleSubmit = async () => {
    if (sending.current || blocked || (!held && issues.first)) {
      setPhase("edit");
      return;
    }
    sending.current = true;
    setWorking(true);
    setError("");
    try {
      const accepted = await submitVMCreate(apiRef.current, session.username, clusterID, held,
        held ? {} : createPayload(draft, clusterID, driversReady), (request) => {
          if (request && request.id !== held?.id) {
            const saved: VMDraft = JSON.parse(request.payload);
            setDraft({ ...blankDraft(), ...saved });
            setCpuChosen(true);
            setTpmChosen(true);
          }
          setHeld(request);
        });
      onNotice(
        `Creating ${draft.name.trim()} on ${selectedHost?.hostname || draft.host_id}.`,
        accepted.operation.id,
      );
      onClose();
      await reload().catch(() => {});
      onCreated?.(accepted.vm_id, clusterID);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      setPhase("edit");
    } finally {
      sending.current = false;
      setWorking(false);
    }
  };

  function go(step: CreateStep, direction: "fwd" | "back") {
    setAutoNext(false);
    setDir(direction);
    setTried(false);
    setAt(step);
  }

  function next() {
    if (blocker) { setTried(true); return; }
    const line = allLines.find((l) => l.id === at);
    if (line) fly(`${line.label}  ${line.value.split("\n")[0]}`);
    setSeen((s) => new Set(s).add(at));
    setNod((n) => n + 1);
    const target = returnTo && returnTo !== at ? returnTo : steps[index + 1];
    setReturnTo(null);
    go(target, "fwd");
  }

  function back() {
    if (index > 0) go(steps[index - 1], "back");
  }

  function jump(step: CreateStep) {
    if (phase !== "edit" || retry || step === at) return;
    const earlier = steps.indexOf(step) < index;
    if (earlier) setReturnTo(at === "review" ? "review" : returnTo);
    go(step, earlier ? "back" : "fwd");
  }

  // The answer chip flies from the chosen control to the ticket's next empty line.
  function fly(text: string) {
    const q = qRef.current;
    const from = (q?.querySelector<HTMLElement>('[aria-pressed="true"]') ?? q?.querySelector<HTMLElement>('[aria-selected="true"]') ?? q?.querySelector<HTMLElement>("input"))?.getBoundingClientRect();
    const to = feedRef.current?.getBoundingClientRect();
    if (!from || !to || reducedMotion()) return;
    const chip = document.createElement("div");
    chip.className = "gw-flyer";
    chip.textContent = text;
    chip.style.left = `${from.left}px`;
    chip.style.top = `${from.top + from.height / 2 - 18}px`;
    document.body.appendChild(chip);
    const dx = to.left - from.left;
    const dy = to.top - (from.top + from.height / 2 - 18);
    chip.animate(
      [
        { transform: "translate(0, 0) scale(1) rotate(0deg)", opacity: 1 },
        { transform: `translate(${dx * 0.55}px, ${dy * 0.55 - 70}px) scale(0.92) rotate(-4deg)`, opacity: 1, offset: 0.55 },
        { transform: `translate(${dx}px, ${dy}px) scale(0.7) rotate(0deg)`, opacity: 0 },
      ],
      { duration: 620, easing: "cubic-bezier(.45,0,.25,1)" },
    ).onfinish = () => chip.remove();
  }

  function pick(update: (d: VMDraft) => VMDraft, advance = false) {
    setDraft(update);
    if (advance) setAutoNext(true);
  }

  function create() {
    if (issues.first || blocked) { setTried(true); return; }
    setPhase("stamp");
  }

  function close() {
    if (phase === "edit" && !working) onClose();
  }

  function onKey(e: KeyboardEvent) {
    if (phase !== "edit" || retry || permissionIssue) return;
    const t = e.target as HTMLElement;
    if (e.key === "Enter" && !e.shiftKey && !t.matches("textarea, button, [aria-expanded='true']:not(#gw-disc-search)")) {
      e.preventDefault();
      if (at === "review") create(); else next();
    } else if (/^[1-9]$/.test(e.key) && !e.ctrlKey && !e.metaKey && !e.altKey && !t.matches("input, textarea")) {
      const option = keyed?.filter((o) => !o.disabled)[Number(e.key) - 1];
      if (option) { e.preventDefault(); option.pick(); }
    }
  }

  const hostName = (id: string) => clusterHosts.find((h) => h.id === id)?.hostname ?? "";
  const storageName = (id: string) => resources.storage.find((s) => s.id === id)?.name ?? "unselected";
  const networkName = (id: string) => resources.networks.find((n) => n.id === id)?.name ?? "";
  const mediaName = (id: string) => resources.media.find((m) => m.id === id)?.name ?? "";
  const clusterLabel = (id: string) => {
    const c = data.clusters.find((x) => x.id === id);
    const site = data.sites.find((s) => s.id === c?.site_id);
    return site ? `${site.name} / ${c?.name}` : c?.name ?? id;
  };

  // Available choices

  const clusterOptions: Option[] = creatableClusters.map((c) => ({
    key: c.id, title: clusterLabel(c.id), pressed: c.id === clusterID,
    pick: () => {
      if (c.id === clusterID || openCluster(c.id) === "cluster") setAutoNext(true);
    },
  }));

  const osOptions: Option[] = OS.map((o) => ({
    key: o.id, title: o.title, sub: o.sub, pressed: draft.guest_os === o.id,
    icon: o.id === "other" ? <IconVm size={40} /> : <img src={guestLogoSrc(o.id)} width={40} height={40} alt="" />,
    pick: () => pick((d) => withGuestOS(d, o.id, usable.media, driversReady, tpmChosen), true),
  }));

  const hostOptions: Option[] = hosts.map((h) => ({
    key: h.host.id,
    title: <>{h.host.hostname}{h.host.id === cluster?.master_host_id && <span className="gw-tag">cluster master</span>}</>,
    sub: h.blocker || (h.totalCPUs
      ? `${h.freeCPUs} of ${h.totalCPUs} vCPU free, ${formatBytes(h.freeBytes)} of ${formatBytes(h.totalBytes)} memory free`
      : "Resources not reported"),
    pressed: draft.host_id === h.host.id,
    disabled: Boolean(h.blocker),
    pick: () => {
      if (h.host.id !== draft.host_id) setDraft((d) => withHost(d, h.host.id, resources));
      setAutoNext(true);
    },
  }));

  const memGiB = Number((draft.memory.size_mib / 1024).toFixed(1));
  const presetOptions: Option[] = [
    ...PRESETS.map((p) => ({
      key: p.id, title: p.title, sub: `${p.cpu} vCPU, ${p.mem} GiB`,
      pressed: !custom && draft.cpu.count === p.cpu && draft.memory.size_mib === p.mem * 1024,
      pick: () => { setCustom(false); setDraft((d) => ({ ...d, cpu: { ...d.cpu, count: p.cpu }, memory: { ...d.memory, size_mib: p.mem * 1024 } })); },
    })),
    {
      key: "custom", title: "Custom", sub: "Choose exact numbers",
      pressed: custom || !PRESETS.some((p) => draft.cpu.count === p.cpu && draft.memory.size_mib === p.mem * 1024),
      pick: () => setCustom(true),
    },
  ];

  const firstDisk = draft.disks[0];
  const withSize = (d: VMDraft, size_gib: number) =>
    updateDisk(d.disks.length ? d : withDisk(d, usable.storage, cluster?.name || ""), 0, { size_gib }, resources.storage);
  const sizeOptions: Option[] = [
    ...SIZES.map((s) => ({ key: String(s), title: `${s} GiB`, pressed: firstDisk?.size_gib === s, pick: () => setDraft((d) => withSize(d, s)) })),
    { key: "none", title: "No disk", sub: "Add one later", pressed: !firstDisk, pick: () => setDraft((d) => renumberBoot({ ...d, disks: [] })) },
  ];

  const netOptions: Option[] = usable.networks.map((n) => {
    const pressed = draft.nics.some((nic) => nic.network_id === n.id);
    const full = !pressed && draft.nics.length >= MAX_DEVICES;
    return {
      key: n.id, title: n.name, sub: full ? `A VM takes at most ${MAX_DEVICES} interfaces` : describeNetwork(n), pressed, disabled: full,
      pick: () => { setDetails(new Set()); setDraft((d) => toggleNetwork(d, n.id)); },
    };
  });
  // A selected network can lose its check while the wizard is open. Keep it removable.
  for (const { network_id: id } of draft.nics) {
    if (netOptions.some(option => option.key === id)) continue;
    netOptions.push({
      key: id, title: networkName(id) || id, sub: "Unavailable · select to remove", pressed: true,
      pick: () => { setDetails(new Set()); setDraft((d) => toggleNetwork(d, id)); },
    });
  }

  const keyed = ({ cluster: clusterOptions, os: osOptions, host: hostOptions, power: presetOptions, space: sizeOptions, network: netOptions } as Partial<Record<CreateStep, Option[]>>)[at];

  // Ticket lines

  const driverLine = [
    draft.drivers_media_id ? mediaName(draft.drivers_media_id) : "",
    uefi && draft.boot.tpm === "2.0" ? "TPM 2.0" : "",
    draft.media_id ? "installer boots first" : "",
  ].filter(Boolean).join(", ");
  const cpuLine = !draft.cpu.model ? "No CPU model" : fixedCPU(draft.cpu) ? `${draft.cpu.model} (baseline)` : cpuChoices(draft, selectedHost).find((c) => c.value === draft.cpu.model)?.label ?? draft.cpu.model;
  const allLines: Line[] = [
    { id: "cluster", label: "Cluster", value: clusterLabel(clusterID) },
    { id: "os", label: "Runs", value: OS.find((o) => o.id === draft.guest_os)?.title ?? draft.guest_os },
    { id: "name", label: "Name", value: draft.name || "Unnamed" },
    { id: "host", label: "Host", value: hostName(draft.host_id) || "Not chosen" },
    { id: "media", label: "Installer", value: mediaName(draft.media_id) || "None" },
    { id: "power", label: "Power", value: `${draft.cpu.count} vCPU, ${memGiB} GiB ${draft.memory.mode}` },
    { id: "space", label: "Disks", value: draft.disks.map((d) => `${d.size_gib} GiB on ${storageName(d.storage_id)}${d.cache && d.cache !== "none" ? `, ${cacheNames[d.cache]}` : ""}`).join("\n") || "None" },
    { id: "extras", label: "Extras", value: driverLine || "None" },
    { id: "network", label: "Network", value: draft.nics.map((n) => networkName(n.network_id) || "unselected").join("\n") || "Isolated" },
    { id: "tune", label: "Firmware", value: `${uefi ? `UEFI, Secure Boot ${draft.boot.secure_boot === "off" ? "off" : "on"}${draft.boot.tpm === "2.0" ? ", TPM 2.0" : ""}` : "BIOS"}\n${cpuLine}` },
    { id: "tune", label: "Power on", value: [draft.start_after_create && "after create", draft.autostart && "when host boots"].filter(Boolean).join(", ") || "Manually" },
  ];
  const lines = permissionIssue ? [] : allLines.filter((l) => steps.includes(l.id) && (seen.has(l.id) || reviewing));

  // Questions

  const hostLabel = hostName(draft.host_id) || "This host";
  const freeHost = hosts.find((h) => h.host.id === draft.host_id);
  const windowsExtras = draft.guest_os === "windows";
  const driversDisc = defaultDriversMedia("windows", usable.media, draft.media_id);
  const baselineWarn = baselineUnavailable(selectedHost);
  const leftOut = leftOutWarning(draft, selectedHost);
  const QUESTIONS: Record<CreateStep, { title: ReactNode; lede: string }> = {
    cluster: { title: "Which cluster is it for?", lede: "Its host, storage and networks come from this cluster." },
    os: { title: "What will this machine run?", lede: "This picks sensible defaults. Every one of them can be changed later." },
    name: { title: "What should we call it?", lede: "Any name up to 200 bytes, without slashes. It must be unique on its host." },
    host: { title: "Where should it live?", lede: "Hosts in maintenance or not reporting can't take new machines." },
    media: { title: "Start from an installer disc?", lede: `Discs on storage that ${hostLabel} can reach.` },
    power: {
      title: "How much power?",
      lede: freeHost?.totalCPUs ? `${hostLabel} has ${freeHost.freeCPUs} vCPU and ${formatBytes(freeHost.freeBytes)} of memory not yet committed.` : "",
    },
    space: { title: "How much space?", lede: "Thin disks only use space as the guest writes to them." },
    extras: windowsExtras
      ? { title: "Keep the Windows extras?", lede: "I'll attach the virtio-win driver disc and an emulated TPM 2.0. Keep that?" }
      : { title: "Here's how it will boot.", lede: "The installer runs first. Once the system is installed, it boots from its disk." },
    network: { title: "Which networks?", lede: `Pick every network it should join. Each one becomes an interface. These are the networks ${hostLabel} is connected to.` },
    tune: { title: "Anything else?", lede: "All optional. Everything here already has a good default." },
    review: {
      title: <>Ready to build <span className="gw-nowrap">{draft.name || "it"}?</span></>,
      lede: issues.first || blocked ? "One answer needs another look first." : "Check the ticket. Click any line to change it.",
    },
  };

  const issue = (msg: string) => (msg && showIssue ? <p className="gw-issue" role="alert">{msg}</p> : null);

  function body(): ReactNode {
    switch (at) {
      case "cluster": return <Choices options={clusterOptions} label="Cluster" wide />;
      case "os": return <Choices options={osOptions} label="Guest operating system" />;
      case "name": return (
        <div className="gw-name">
          <input
            ref={nameRef} className="gw-big-input" value={draft.name} placeholder="web-03" spellCheck={false} autoComplete="off" maxLength={200}
            aria-label="Machine name" aria-invalid={Boolean(issues.name && showIssue)}
            onChange={(e) => { const name = e.currentTarget.value; setDraft((d) => withName(d, name, cluster?.name || "")); }}
          />
          <button type="button" className="gw-link"
            onClick={() => { const name = suggestName(draft.name, clusterVMs.map((v) => v.name)); setDraft((d) => withName(d, name, cluster?.name || "")); }}>
            Suggest a name
          </button>
          {issue(issues.name)}
        </div>
      );
      case "host": return (
        <>
          <Choices options={hostOptions} label="Placement host" wide />
          {!placementLoading && !clusterHosts.some(readyHost) && <p className="gw-note">An online host with managed-VM support is required before creating a VM.</p>}
          {issue(issues.host)}
        </>
      );
      case "media": return (
        <DiscList discs={usable.media} value={draft.media_id} inputRef={discRef} storageName={storageName}
          onPick={(id) => setDraft((d) => withMedia(d, id))} onCommit={(id) => pick((d) => withMedia(d, id), true)} />
      );
      case "power": return (
        <>
          <Choices options={presetOptions} label="Size" />
          {presetOptions[3].pressed && (
            <div className="gw-custom">
              <NumberInput label="vCPU" size="lg" min={1} max={maxCPUs} step={1} allowDecimal={false} value={draft.cpu.count} error={showIssue && issues.vcpus}
                onChange={(v) => setDraft((d) => ({ ...d, cpu: { ...d.cpu, count: typeof v === "number" ? v : 1 } }))} />
              <NumberInput label="Memory (GiB)" size="lg" min={0.5} max={maxGiB} step={0.5} decimalScale={1} value={memGiB} error={showIssue && issues.memory}
                onChange={(v) => setDraft((d) => ({ ...d, memory: { ...d.memory, size_mib: typeof v === "number" ? Math.round(v * 1024) : 512 } }))} />
              <SegmentedControl className="gw-seg" aria-label="Memory mode" value={draft.memory.mode}
                onChange={(mode) => setDraft((d) => ({ ...d, memory: { ...d.memory, mode } }))}
                data={[{ value: "dedicated", label: "Dedicated (locked RAM)" }, { value: "maximum", label: "Maximum (ceiling only)" }]} />
            </div>
          )}
          {!presetOptions[3].pressed && issue(issues.vcpus || issues.memory)}
        </>
      );
      case "space": return (
        <>
          <div className="gw-row">
            <Choices options={sizeOptions} label="System disk size" />
            {firstDisk && (
              <NumberInput className="gw-other" aria-label="Other size in GiB" placeholder="Other" suffix=" GiB" min={1} max={2048} allowDecimal={false}
                value={SIZES.includes(firstDisk.size_gib) ? "" : firstDisk.size_gib}
                onChange={(v) => { if (typeof v === "number") setDraft((d) => updateDisk(d, 0, { size_gib: v }, resources.storage)); }} />
            )}
          </div>
          {firstDisk ? (
            <>
              <p className="gw-sub-q">Stored on</p>
              <Choices label="System disk storage" wide unkeyed options={usable.storage.map((s) => {
                const free = storageFree(s, draft.host_id);
                return {
                  key: s.id, title: s.name, pressed: firstDisk.storage_id === s.id,
                  sub: `${free === undefined ? "Free space not reported" : `${formatBytes(free)} free`}${s.capabilities?.shared ? ", shared" : ""}`,
                  pick: () => setDraft((d) => updateDisk(d, 0, { storage_id: s.id }, resources.storage)),
                };
              })} />
              {usable.storage.length === 0 && <p className="gw-note">{hostLabel} reaches no VM-ready storage.</p>}
            </>
          ) : <p className="gw-note">No disks configured. You can add or attach a disk later in the VM Hardware tab.</p>}
          {draft.disks.slice(1).map((disk, j) => (
            <div className="gw-extra" key={j + 1}>
              <span className="gw-extra-label">Disk {j + 2}</span>
              <Select aria-label={`Disk ${j + 2} storage`} placeholder="Select storage" value={disk.storage_id || null} allowDeselect={false}
                data={usable.storage.map((s) => ({ value: s.id, label: s.name }))}
                onChange={(v) => v && setDraft((d) => updateDisk(d, j + 1, { storage_id: v }, resources.storage))} />
              <NumberInput aria-label={`Disk ${j + 2} size in GiB`} suffix=" GiB" min={1} max={2048} allowDecimal={false} value={disk.size_gib}
                onChange={(v) => setDraft((d) => updateDisk(d, j + 1, { size_gib: typeof v === "number" ? v : 1 }, resources.storage))} />
              <button type="button" className="gw-icon" aria-label={`Remove disk ${j + 2}`}
                onClick={() => { setDraft((d) => removeDisk(d, j + 1)); headingRef.current?.focus(); }}><IconClose size={16} /></button>
            </div>
          ))}
          {issue(issues.diskSetup)}
          {issues.diskWarning && <p className="gw-note">{issues.diskWarning}</p>}
          {firstDisk && (
            <button type="button" className="gw-link" disabled={draft.disks.length >= MAX_DEVICES} onClick={() => setDraft((d) => withDisk(d, usable.storage, cluster?.name || ""))}>
              <IconPlus size={15} /> Add another disk
            </button>
          )}
        </>
      );
      case "extras": return (
        <>
          {windowsExtras && (
            <div className="gw-toggles">
              <Toggle checked={Boolean(draft.drivers_media_id)} disabled={!driversReady || !driversDisc}
                title="virtio-win driver disc"
                sub={!driversReady ? "The host is offline or not reporting" : mediaName(draft.drivers_media_id) || (driversDisc ? "Not attached" : "No virtio-win disc on reachable storage")}
                onChange={(on) => setDraft((d) => ({ ...d, drivers_media_id: on ? driversDisc : "" }))} />
              <Toggle checked={uefi && draft.boot.tpm === "2.0"} disabled={!uefi} title="Emulated TPM 2.0" sub={uefi ? "Windows 11 needs it" : "Needs UEFI firmware"}
                onChange={(on) => { setTpmChosen(true); setDraft((d) => ({ ...d, boot: { ...d.boot, tpm: on ? "2.0" : "none" } })); }} />
            </div>
          )}
          {draft.media_id && (
            <ol className="gw-boot" aria-label="Boot order">
              {[mediaName(draft.media_id), ...draft.disks.map((d) => d.name)].map((n, i) => <li key={i}><span>{i + 1}</span>{n}</li>)}
            </ol>
          )}
        </>
      );
      case "network": return (
        <>
          <Choices options={netOptions} label="Networks" multi />
          {usable.networks.length === 0 && <p className="gw-note">{hostLabel} has no verified network yet.</p>}
          {draft.nics.length === 0 && <p className="gw-note">No network chosen. The machine starts isolated, and you can add one later.</p>}
          {draft.nics.length > 0 && (
            <ol className="gw-nics" aria-label="Interfaces">
              {draft.nics.map((nic, i) => (
                <li className="gw-nic" key={`${nic.network_id}-${i}`}>
                  <div className="gw-nic-row">
                    <span className="gw-nic-n" aria-hidden>{i + 1}</span>
                    <span className="gw-nic-name">{networkName(nic.network_id)}</span>
                    <span className="gw-nic-meta">{adapterNames[nic.model] ?? nic.model}, {nic.mac || "automatic MAC"}</span>
                    <button type="button" className="gw-link" aria-expanded={details.has(i)} aria-label={`Adapter and MAC for interface ${i + 1}`}
                      onClick={() => setDetails((s) => { const n = new Set(s); if (n.has(i)) n.delete(i); else n.add(i); return n; })}>
                      {details.has(i) ? "Done" : "Adapter and MAC"}
                    </button>
                  </div>
                  {details.has(i) && (
                    <>
                      <div className="gw-pair">
                        <Select label="Adapter" value={nic.model} allowDeselect={false} data={Object.entries(adapterNames).map(([value, label]) => ({ value, label }))}
                          onChange={(v) => v && setDraft((d) => updateNIC(d, i, { model: v }))} />
                        <TextInput label="MAC address" placeholder="Automatic" value={nic.mac}
                          onChange={(e) => { const mac = e.currentTarget.value.trim().toLowerCase().replace(/-/g, ":"); setDraft((d) => updateNIC(d, i, { mac })); }} />
                      </div>
                      <p className="gw-note gw-nic-note">{adapterNotes[nic.model]}</p>
                    </>
                  )}
                </li>
              ))}
            </ol>
          )}
          {issue(issues.network)}
        </>
      );
      case "tune": return (
        <div className="gw-sheet">
          <Row label="Processor model">
            <Select aria-label="Processor model" value={fixedCPU(draft.cpu) ? "__saved-baseline" : draft.cpu.model} allowDeselect={false}
              data={cpuChoices(draft, selectedHost)} error={showIssue && issues.cpuModel}
              onChange={(v) => { if (v) { setCpuChosen(v !== "__cluster-baseline" && v !== "__saved-baseline"); setDraft((d) => withCPUModel(d, v, selectedHost)); } }} />
            <Switch label="Nested virtualization" description={nestedHelp} checked={Boolean(draft.cpu.nested)}
              onChange={(e) => {
                const nested = e.currentTarget.checked;
                if (nested) setCpuChosen(true);
                setDraft((d) => ({
                  ...d,
                  cpu: selectNested(d.cpu, nested, selectedHost),
                  ...(nested ? { left_out: undefined, left_out_generation: undefined } : {}),
                }));
              }} />
            {baselineWarn && <p className="gw-note">{baselineWarn}</p>}
            {leftOut && <p className="gw-issue" role="status">{leftOut}</p>}
            <p className="gw-note">{cpuMigrationHelp}</p>
          </Row>
          <Row label="Topology" hint="Leave empty to choose automatically">
            <div className="gw-topo">
              {(["sockets", "cores", "threads"] as const).map((k) => (
                <NumberInput key={k} label={k[0].toUpperCase() + k.slice(1)} placeholder="Auto" min={1} max={maxCPUs} allowDecimal={false} value={draft.cpu[k] || ""}
                  onChange={(v) => setDraft((d) => ({ ...d, cpu: applyTopology(d.cpu, k, typeof v === "number" ? v : 0) }))} />
              ))}
            </div>
            {issue(issues.topology)}
          </Row>
          <Row label="Firmware">
            <SegmentedControl className="gw-seg" aria-label="Firmware" value={draft.boot.firmware} data={[{ value: "uefi", label: "UEFI" }, { value: "bios", label: "BIOS" }]}
              onChange={(firmware) => setDraft((d) => ({ ...d, boot: { ...d.boot, firmware } }))} />
            <Switch label="Secure Boot" disabled={!uefi} checked={uefi && draft.boot.secure_boot !== "off"}
              onChange={(e) => { const on = e.currentTarget.checked; setDraft((d) => ({ ...d, boot: { ...d.boot, secure_boot: on ? "on" : "off" } })); }} />
            <Switch label="Emulated TPM 2.0" disabled={!uefi} checked={uefi && draft.boot.tpm === "2.0"}
              onChange={(e) => { const on = e.currentTarget.checked; setTpmChosen(true); setDraft((d) => ({ ...d, boot: { ...d.boot, tpm: on ? "2.0" : "none" } })); }} />
          </Row>
          <Row label="Driver disc">
            <Select aria-label="Driver disc" clearable disabled={!driversReady} placeholder={driversReady ? "None" : "The host is offline or not reporting"}
              value={draft.drivers_media_id || null} data={usable.media.filter((m) => m.id !== draft.media_id).map((m) => ({ value: m.id, label: m.name }))}
              onChange={(v) => setDraft((d) => ({ ...d, drivers_media_id: v ?? "" }))} />
          </Row>
          {draft.disks.map((disk, i) => {
            const repo = resources.storage.find((s) => s.id === disk.storage_id);
            return (
              <Row key={i} label={`Disk ${i + 1}`} hint={`${disk.size_gib} GiB on ${storageName(disk.storage_id)}`}>
                <div className="gw-disk">
                  <TextInput aria-label={`Disk ${i + 1} name`} value={disk.name} maxLength={63}
                    onChange={(e) => { const name = e.currentTarget.value; setDraft((d) => updateDisk(d, i, { name }, resources.storage)); }} />
                  <Select aria-label={`Disk ${i + 1} bus`} value={disk.bus} allowDeselect={false} data={Object.entries(busNames).map(([value, label]) => ({ value, label }))}
                    onChange={(v) => v && setDraft((d) => updateDisk(d, i, { bus: v }, resources.storage))} />
                  <Switch label="Thin" checked={disk.thin} disabled={!diskProvisioningSupported(repo, !disk.thin)}
                    onChange={(e) => { const thin = e.currentTarget.checked; setDraft((d) => updateDisk(d, i, { thin }, resources.storage)); }} />
                  <Select className="gw-disk-cache" aria-label={`Disk ${i + 1} cache`} value={disk.cache || "none"} allowDeselect={false}
                    description={cacheHelp[disk.cache || "none"]} inputWrapperOrder={["input", "description"]}
                    classNames={{ description: disk.cache === "unsafe" ? "gw-disk-help gw-disk-warn" : "gw-disk-help" }}
                    data={Object.entries(cacheNames).map(([value, label]) => ({ value, label }))} renderOption={renderCacheOption}
                    onChange={(v) => v && setDraft((d) => updateDisk(d, i, { cache: v }, resources.storage))} />
                </div>
                {i === draft.disks.length - 1 && issue(issues.diskNames)}
              </Row>
            );
          })}
          <Row label="Power on">
            <Switch label="Start it once it's created" checked={draft.start_after_create} onChange={(e) => { const v = e.currentTarget.checked; setDraft((d) => ({ ...d, start_after_create: v })); }} />
            <Switch label="Start it when the host boots" checked={draft.autostart} onChange={(e) => { const v = e.currentTarget.checked; setDraft((d) => ({ ...d, autostart: v })); }} />
          </Row>
          <Row label="Description">
            <Textarea aria-label="Description" autosize minRows={2} maxRows={4} maxLength={4096} placeholder="What it's for, who looks after it" value={draft.description}
              onChange={(e) => { const v = e.currentTarget.value; setDraft((d) => ({ ...d, description: v })); }} />
          </Row>
        </div>
      );
      case "review": return (
        <>
          {issues.first ? (
            <div className="gw-fix"><p className="gw-issue" role="alert">{issues.first}</p><button type="button" className="gw-link" onClick={() => jump(issueStep(issues))}>Fix it</button></div>
          ) : blocked && <p className="gw-issue" role="alert">{blocked}</p>}
          {error && <p className="gw-issue" role="alert">{error}</p>}
          {leftOut && <p className="gw-issue" role="status">{leftOut}</p>}
        </>
      );
    }
  }

  // The retry and refusal screens reuse the question layout with their own text and actions.
  const screen: { title: ReactNode; lede: ReactNode; body: ReactNode; foot: ReactNode } = retry ? {
    title: "Send it again?",
    lede: <>The previous creation request has no final response. Retry sends the saved request for <strong>{draft.name}</strong> on <strong>{hostName(draft.host_id) || draft.host_id}</strong> in <strong>{cluster?.name || clusterID}</strong>.</>,
    body: (error || blocked) && <p className="gw-issue" role="alert">{error || blocked}</p>,
    foot: (
      <>
        <button type="button" className="gw-back" onClick={close} disabled={working}>Close</button>
        <button type="button" className="gw-next" aria-disabled={Boolean(blocked) || undefined} disabled={working}
          onClick={() => { if (!blocked) void handleSubmit(); }}>{working ? "Sending…" : "Retry creation"}</button>
      </>
    ),
  } : permissionIssue ? {
    title: "You can't create a VM here.",
    lede: permissionIssue,
    body: null,
    foot: <button type="button" className="gw-next" onClick={close}>Close</button>,
  } : {
    title: QUESTIONS[at].title,
    lede: QUESTIONS[at].lede,
    body: body(),
    foot: (
      <>
        <button type="button" className="gw-back" onClick={back} disabled={index === 0 || phase !== "edit"}>Back</button>
        <span className="gw-hint">{at === "media" ? "Type to search, arrow keys to choose, Enter to continue"
          : keyed?.length ? `Press 1 to ${Math.min(9, keyed.filter((o) => !o.disabled).length)} to ${at === "network" ? "toggle" : "choose"}, Enter to continue` : "Press Enter to continue"}</span>
        {at === "review"
          ? <button type="button" className="gw-next" aria-disabled={Boolean(issues.first || blocked) || undefined} disabled={phase !== "edit" || working} onClick={create}>Create VM</button>
          : <button type="button" className="gw-next" aria-disabled={Boolean(blocker) || undefined} onClick={next}>{returnTo ? "Back to the ticket" : "Continue"}</button>}
      </>
    ),
  };
  const status = phase !== "edit" ? `Queued, sending to ${hostName(draft.host_id)}`
    : retry ? "Waiting for a final response" : at === "review" && !issues.first && !blocked ? "Ready to build" : "Waiting for answers";

  return (
    <Modal opened={opened} onClose={close} fullScreen={narrow} size="min(1360px, 88vw)" centered radius={28}
      withCloseButton={false} padding={0} title="Create virtual machine"
      overlayProps={{ backgroundOpacity: 0.35, blur: 14 }}
      closeOnEscape={phase === "edit" && !working} closeOnClickOutside={phase === "edit" && !working}
      transitionProps={{ transition: "pop", duration: 260 }}
      classNames={{ content: "gw-root", header: "gw-hidden", body: "gw-body" }}>
      <div className="gw-shell" onKeyDown={onKey}>
        <header className="gw-top">
          {/* The retry and refusal screens close from their own footer. */}
          {!retry && !permissionIssue && (
            <>
              <p className="gw-count">Question {index + 1} of {steps.length}</p>
              <div className="gw-progress" aria-hidden>
                {steps.map((s, i) => <span key={s} data-on={i <= index || undefined} />)}
              </div>
              <button type="button" className="gw-icon" aria-label="Close" onClick={close} disabled={phase !== "edit" || working}><IconClose size={20} /></button>
            </>
          )}
        </header>

        <main className="gw-main" data-review={reviewing || undefined}>
          <section className="gw-q" key={retry ? "retry" : at} data-dir={dir} ref={qRef} aria-labelledby="gw-q-title">
            <span className="gw-guide" aria-hidden><span key={nod} className="gw-nod"><NexBrandMark size={44} /></span></span>
            <h2 id="gw-q-title" className="gw-title" ref={headingRef} tabIndex={-1}>{screen.title}</h2>
            {screen.lede && <p className="gw-lede">{screen.lede}</p>}
            <div className="gw-answer">{screen.body}</div>
          </section>

          <div className="gw-ticket-area" ref={ticketRef}>
            <div className="gw-ticket" data-phase={phase}>
              <div className="gw-paper gw-ticket-main">
                <div className="gw-ticket-head">
                  <NexBrandMark size={22} inverted />
                  <div><strong>Build ticket</strong><span>Cluster {cluster?.name || "not chosen"}, {printedAt}</span></div>
                </div>
                <ol className="gw-lines" aria-label="Your answers">
                  {lines.length === 0 && <li className="gw-empty">Your answers print here.</li>}
                  {lines.map((l) => (
                    <li key={`${l.label}:${l.value}`} className="gw-line">
                      <button type="button" onClick={() => jump(l.id)} aria-label={`${l.label}: ${l.value}. Change`} disabled={phase !== "edit" || retry}
                        data-current={l.id === at || undefined} data-issue={(!retry && Boolean(stepIssue(l.id, issues))) || undefined}>
                        <span className="gw-k">{l.label}</span><span className="gw-v">{l.value}</span>
                      </button>
                    </li>
                  ))}
                  <li ref={feedRef} className="gw-feed" aria-hidden />
                </ol>
                {phase !== "edit" && <div className="gw-stamp" aria-hidden><span>Queued</span></div>}
              </div>
              <div className="gw-paper gw-stub">
                <strong className="gw-stub-name">{draft.name || "New machine"}</strong>
                <span className="gw-stub-status" role="status">{status}</span>
                <span className="gw-barcode" aria-hidden>
                  {[...(draft.name || "nex")].flatMap((c, i) => [c.charCodeAt(0) % 3 + 1, (c.charCodeAt(0) >> 2) % 2 + 1].map((w, k) => <i key={`${i}-${k}`} style={{ width: w * 2 }} />))}
                </span>
              </div>
            </div>
          </div>

          <footer className="gw-foot">{screen.foot}</footer>
        </main>
      </div>
    </Modal>
  );
}

/** `unkeyed` hides number badges on a group the number keys do not drive (only one group per question is keyed). */
function Choices({ options, label, wide, multi, unkeyed }: { options: Option[]; label: string; wide?: boolean; multi?: boolean; unkeyed?: boolean }) {
  let n = 0;
  return (
    <div className="gw-choices" data-wide={wide || undefined} role="group" aria-label={label}>
      {options.map((o, i) => {
        const key = o.disabled ? 0 : ++n;
        return (
          <button key={o.key} type="button" className={multi ? "gw-pill gw-toggle" : "gw-pill"} aria-pressed={o.pressed} disabled={o.disabled} onClick={o.pick}
            style={{ animationDelay: `${120 + i * 40}ms` }}>
            {!unkeyed && key > 0 && key < 10 && <kbd className="gw-key" aria-hidden>{key}</kbd>}
            {multi && <span className="gw-check" aria-hidden />}
            {o.icon}
            <span className="gw-pill-text"><span className="gw-pill-title">{o.title}</span>{o.sub && <span className="gw-pill-sub">{o.sub}</span>}</span>
          </button>
        );
      })}
    </div>
  );
}

/** A searchable, compact list of install discs; a repository can hold hundreds. Driver discs are
 *  listed apart. Arrow keys move the choice, a click chooses and continues. */
function DiscList({ discs, value, inputRef, storageName, onPick, onCommit }: {
  discs: Media[];
  value: string;
  inputRef: RefObject<HTMLInputElement | null>;
  storageName: (id: string) => string;
  onPick: (id: string) => void;
  onCommit: (id: string) => void;
}) {
  const [query, setQuery] = useState("");
  const groups = discGroups(discs, query);
  const ids = ["", ...groups.flatMap((g) => g.items.map((m) => m.id))];
  const optionID = (id: string) => `gw-disc-${id || "none"}`;

  function move(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    e.preventDefault();
    const i = Math.max(0, ids.indexOf(value));
    const next = ids[Math.min(ids.length - 1, Math.max(0, i + (e.key === "ArrowDown" ? 1 : -1)))];
    onPick(next);
    document.getElementById(optionID(next))?.scrollIntoView({ block: "nearest" });
  }

  const row = (id: string, title: string, meta: string) => (
    <div key={id || "none"} id={optionID(id)} role="option" aria-selected={value === id} className="gw-disc" onClick={() => onCommit(id)}>
      <IconIso size={18} aria-hidden />
      <span className="gw-disc-name" title={title}>{title}</span>
      <span className="gw-disc-meta">{meta}</span>
    </div>
  );

  return (
    <div className="gw-discs">
      <label className="gw-search">
        <IconSearch size={18} aria-hidden />
        <input id="gw-disc-search" ref={inputRef} value={query} placeholder={`Search ${discs.length} disc${discs.length === 1 ? "" : "s"}`} spellCheck={false}
          role="combobox" aria-expanded="true" aria-controls="gw-disc-list" aria-activedescendant={ids.includes(value) ? optionID(value) : undefined} aria-label="Search install discs"
          onChange={(e) => setQuery(e.currentTarget.value)} onKeyDown={move} />
        {query && <button type="button" className="gw-icon" aria-label="Clear search" onClick={() => { setQuery(""); inputRef.current?.focus(); }}><IconClose size={16} /></button>}
      </label>
      <div id="gw-disc-list" role="listbox" aria-label="Install disc" className="gw-disc-list">
        {row("", "No installer", "Attach one later")}
        {groups.map((g) => (
          <div role="group" aria-label={g.label} key={g.label}>
            <div className="gw-disc-group" aria-hidden>{g.label}<span>{g.items.length}</span></div>
            {g.items.map((m) => row(m.id, m.name, `${formatBytes(m.size_bytes)}, ${storageName(m.storage_id)}`))}
          </div>
        ))}
        {query.trim() && !groups.length && <p className="gw-disc-empty">No disc matches "{query}".</p>}
      </div>
    </div>
  );
}

function Toggle({ checked, disabled, title, sub, onChange }: { checked: boolean; disabled?: boolean; title: string; sub: string; onChange: (on: boolean) => void }) {
  return (
    <button type="button" className="gw-pill gw-toggle" aria-pressed={checked} disabled={disabled} onClick={() => onChange(!checked)}>
      <span className="gw-check" aria-hidden />
      <span className="gw-pill-text"><span className="gw-pill-title">{title}</span><span className="gw-pill-sub">{sub}</span></span>
    </button>
  );
}

function Row({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <div className="gw-sheet-row">
      <div className="gw-sheet-label"><span>{label}</span>{hint && <small>{hint}</small>}</div>
      <div className="gw-sheet-control">{children}</div>
    </div>
  );
}
