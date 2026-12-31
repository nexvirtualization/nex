// SPDX-License-Identifier: AGPL-3.0-only
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { Alert, Button, Card, Group, NumberInput, Radio, Select, Stack, Table, TagsInput, Text, Tooltip } from "@mantine/core";
import { IconMinus, IconMore, IconPlus, IconRefresh } from "../../../icons";
import { ConfirmModal, StatusBadge, type ToastMessage } from "../..";
import { allows, clusterPlace, refusal } from "../../../access";
import type { BondRegistration, HostNetworkView, ManagementSpec } from "../../../cluster-types";
import { unfinished } from "../../../dock";
import { heldRequestID } from "../../../labels";
import type { ShellContext } from "../../../shell-types";
import type { Host } from "../../../types";
import {
  bondDHCPBlocked, countdownText, countPendingChanges, DEFAULT_WINDOW_MINUTES, diffRows, editSeed,
  invalidDNSEntries, manageableNICs, managementBondSpec, MAX_DNS_SERVERS, MAX_WINDOW_MINUTES,
  MIN_WINDOW_MINUTES, networkReviewKey, nextRowMode, parseIPv4, reportedRollbackSeconds,
  rowsFromHost, specFromRows, stagedWindowText, stageLabel, suggestGateway,
  untaggedBondDHCPError, validateRow, windowError, type ManagementRow,
} from "./management-network";

const MODE_LABELS: Record<string, string> = {
  disabled: "Off",
  dhcp: "DHCP",
  static: "Static",
};

const IPV4_CIDR_RE = /^\d+\.\d+\.\d+\.\d+\/\d+$/;

function StageForm({ view, disabled, onStage }: {
  view: HostNetworkView;
  disabled: boolean;
  onStage: (spec: ManagementSpec, minutes: number) => void;
}) {
  const formId = useId();
  const record = view.management_network;
  const seed = editSeed(record);

  const initialRows = useMemo(
    () => rowsFromHost(view.nics, seed, view.bondInterfaces, true),
    // StageForm is keyed by revision, so initial values match the host's running config at mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  const initialManagement = useMemo(
    () => seed?.interfaces.find(n => n.management)?.name || manageableNICs(view.nics)[0]?.name || "",
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  const initialDNS = useMemo(
    () => (seed?.dns ?? []).map(entry => entry.trim()).filter(Boolean),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );

  const [rows, setRows] = useState<ManagementRow[]>(() => initialRows.map(row => ({ ...row })));
  const [management, setManagement] = useState(() => initialManagement);
  const [dnsTags, setDNSTags] = useState<string[]>(() => [...initialDNS]);
  const [dnsSearch, setDNSSearch] = useState("");
  const [minutes, setMinutes] = useState<number | string>(DEFAULT_WINDOW_MINUTES);
  const [bondChange, setBondChange] = useState("");
  const [expandedRows, setExpandedRows] = useState<Record<string, boolean>>({});
  const [autoSwitched, setAutoSwitched] = useState<Record<string, "disabled" | "dhcp">>({});
  const dnsWrapRef = useRef<HTMLDivElement>(null);

  const candidate = view.bond_changes?.find(change => change.operation_id === bondChange);
  const baseSpec = specFromRows(rows, management, dnsTags);
  const bridge = view.nics?.find(nic => nic.name === "br0");
  const bridgeMAC = bridge?.mac || seed?.interfaces.find(nic => nic.management)?.bridge_mac || "";
  const spec = candidate ? managementBondSpec(baseSpec, candidate, view.host_id, bridgeMAC) : baseSpec;

  const liveDHCP = record?.current?.interfaces.find(nic => nic.management && nic.mode === "dhcp");
  const bridgeIPv4 = bridge?.addresses?.find(address => IPV4_CIDR_RE.test(address)) || "";
  const nicByName = useMemo(
    () => new Map((view.nics ?? []).map(nic => [nic.name, nic])),
    [view.nics],
  );

  const locked = disabled || Boolean(candidate);
  const rowErrors = useMemo(
    () => rows.map(row => candidate ? { address: "", gateway: "", vlan: "" } : validateRow(row, row.name === management)),
    [rows, management, candidate],
  );
  const invalidDNS = useMemo(() => invalidDNSEntries(dnsTags), [dnsTags]);
  const numericMinutes = typeof minutes === "number" ? minutes : minutes.trim() === "" ? NaN : Number(minutes);
  const windowIssue = windowError(numericMinutes);
  const formBlocker = (!spec ? "The host has not reported its current bond or bridge details. Refresh the host." : "")
    || (bondChange && !candidate ? "The pending bond changed. Review the available bond changes." : "")
    || untaggedBondDHCPError(rows, management);

  const errorCount = useMemo(() => {
    let total = 0;
    for (const err of rowErrors) {
      if (err.address) total += 1;
      if (err.gateway) total += 1;
      if (err.vlan) total += 1;
    }
    total += invalidDNS.length;
    if (windowIssue) total += 1;
    if (formBlocker) total += 1;
    return total;
  }, [rowErrors, invalidDNS.length, windowIssue, formBlocker]);

  const pendingChanges = useMemo(
    () => countPendingChanges(initialRows, rows, initialManagement, management, initialDNS, dnsTags, bondChange),
    [initialRows, rows, initialManagement, management, initialDNS, dnsTags, bondChange],
  );

  useLayoutEffect(() => {
    const root = dnsWrapRef.current;
    if (!root) return;
    const pills = root.querySelectorAll<HTMLElement>(".mantine-TagsInput-pill");
    pills.forEach((pill, idx) => {
      const value = dnsTags[idx];
      if (value !== undefined && parseIPv4(value) === null) {
        pill.setAttribute("data-invalid", "true");
      } else {
        pill.removeAttribute("data-invalid");
      }
    });
  }, [dnsTags]);

  const editRow = (name: string, patch: Partial<ManagementRow>) =>
    setRows(current => current.map(row => row.name === name ? { ...row, ...patch } : row));

  const handleCycleMode = (row: ManagementRow) => {
    if (locked) return;
    const next = nextRowMode(row.mode, bondDHCPBlocked(row, management));
    editRow(row.name, { mode: next });
    setAutoSwitched(current => {
      if (!(row.name in current)) return current;
      const copy = { ...current };
      delete copy[row.name];
      return copy;
    });
  };

  const handleAddressChange = (row: ManagementRow, value: string) => {
    if (locked) return;
    if (row.mode !== "static") {
      if (!value) return;
      const prevMode: "disabled" | "dhcp" = row.mode === "dhcp" ? "dhcp" : "disabled";
      setAutoSwitched(current => ({ ...current, [row.name]: prevMode }));
      editRow(row.name, { mode: "static", address: value, gateway: "" });
      return;
    }
    editRow(row.name, { address: value });
  };

  const handleGatewayChange = (row: ManagementRow, value: string) => {
    if (locked) return;
    if (row.mode !== "static") {
      if (!value) return;
      const prevMode: "disabled" | "dhcp" = row.mode === "dhcp" ? "dhcp" : "disabled";
      setAutoSwitched(current => ({ ...current, [row.name]: prevMode }));
      editRow(row.name, { mode: "static", address: "", gateway: value });
      return;
    }
    editRow(row.name, { gateway: value });
  };

  const handleUndoAutoSwitch = (name: string) => {
    if (locked) return;
    const prevMode = autoSwitched[name];
    if (!prevMode) return;
    editRow(name, { mode: prevMode, address: "", gateway: "" });
    setAutoSwitched(current => {
      const copy = { ...current };
      delete copy[name];
      return copy;
    });
  };

  const handleReset = () => {
    if (disabled) return;
    setRows(initialRows.map(row => ({ ...row })));
    setManagement(initialManagement);
    setDNSTags([...initialDNS]);
    setDNSSearch("");
    setMinutes(DEFAULT_WINDOW_MINUTES);
    setBondChange("");
    setAutoSwitched({});
  };

  const stepMinutes = (delta: number) => {
    if (disabled) return;
    const base = Number.isFinite(numericMinutes) ? Math.floor(numericMinutes) : DEFAULT_WINDOW_MINUTES;
    const clamped = Math.max(MIN_WINDOW_MINUTES, Math.min(MAX_WINDOW_MINUTES, base + delta));
    setMinutes(clamped);
  };

  const canStage = !disabled && pendingChanges > 0 && errorCount === 0 && Boolean(spec);
  const stageDisabledReason = errorCount > 0
    ? `Fix ${errorCount} ${errorCount === 1 ? "error" : "errors"} first`
    : pendingChanges === 0
      ? "No changes to stage"
      : disabled
        ? "Waiting for host network report"
        : "";

  const dnsInputId = `${formId}-dns`;
  const rollbackInputId = `${formId}-rollback`;
  const dnsErrorText = invalidDNS.length > 0
    ? invalidDNS.map(bad => `${bad} is not a valid IPv4 address`).join(" · ")
    : undefined;

  if (!rows.length) return <Text size="xs" c="dimmed">The host has reported no physical or bonded interfaces.</Text>;
  return (
    <form onSubmit={event => {
      event.preventDefault();
      if (canStage && spec) onStage(spec, numericMinutes);
    }}>
      <Stack gap="sm">
        {!!view.bond_changes?.length && <Select
          label="Pending management bond"
          value={bondChange || null}
          placeholder="Addressing only"
          disabled={disabled}
          data={view.bond_changes.map(change => ({
            value: change.operation_id, label: `${change.bond.name} · revision ${change.bond.generation}`,
          }))}
          onChange={value => setBondChange(value || "")}
          clearable
        />}
        {candidate && <Alert color="orange" variant="light">
          Stage {candidate.bond.name} using {candidate.bond.bindings.find(binding => binding.host_id === view.host_id)?.members.map(m => m.name).join(", ")}.
          {candidate.bond.mode === "802.3ad" && " Keep SSH connected through an independent interface."}
        </Alert>}

        <Radio.Group label="Management interface" value={management} onChange={setManagement}>
          <div className="mgmt-net-table">
            <div className="mgmt-net-table-inner" role="table" aria-label="Management interfaces">
              <div className="mgmt-net-grid mgmt-net-head" role="row">
                <div className="mgmt-net-head-cell" role="columnheader"><span className="mgmt-sr-only">Management</span></div>
                <div className="mgmt-net-head-cell" role="columnheader">Interface</div>
                <div className="mgmt-net-head-cell" role="columnheader">Mode</div>
                <div className="mgmt-net-head-cell" role="columnheader">IPv4 address / prefix</div>
                <div className="mgmt-net-head-cell" role="columnheader">Gateway</div>
                <div className="mgmt-net-head-cell" role="columnheader"><span className="mgmt-sr-only">More options</span></div>
              </div>
              {rows.map((row, idx) => {
                const isSelected = management === row.name;
                const isDHCP = row.mode === "dhcp";
                const isStatic = row.mode === "static";
                const errors = rowErrors[idx];
                const expanded = Boolean(expandedRows[row.name]);
                const hasExtra = Boolean(row.vlan.trim() || row.ipv6Address.trim());
                const switchedFrom = autoSwitched[row.name];

                const nicInfo = nicByName.get(row.name);
                const nicIPv4 = nicInfo?.addresses?.find(addr => IPV4_CIDR_RE.test(addr)) || "";
                const isLiveDHCP = liveDHCP?.name === row.name;
                const leaseIP = isLiveDHCP ? (bridgeIPv4 || nicIPv4) : nicIPv4;
                const leaseGateway = isLiveDHCP ? (record?.observed_gateway || "") : "";
                const suggestedGw = isSelected && isStatic && !row.gateway.trim() ? suggestGateway(row.address) : "";

                const ipv4Placeholder = isDHCP
                  ? (leaseIP ? `${leaseIP} (DHCP)` : "DHCP (no lease)")
                  : isStatic
                    ? "192.0.2.10/24"
                    : "type to set static";
                const gatewayPlaceholder = isDHCP
                  ? leaseGateway
                  : isStatic
                    ? (isSelected ? (suggestedGw ? `${suggestedGw} ⇥` : "") : "Management only")
                    : "";

                const ipv4ErrId = `${formId}-r${idx}-ipv4-err`;
                const gwErrId = `${formId}-r${idx}-gw-err`;
                const vlanErrId = `${formId}-r${idx}-vlan-err`;
                const vlanInputId = `${formId}-r${idx}-vlan`;
                const ipv6InputId = `${formId}-r${idx}-ipv6`;

                return (
                  <div
                    key={row.name}
                    className="mgmt-net-grid mgmt-net-row"
                    role="row"
                    data-selected={isSelected ? "true" : undefined}
                    data-unconfigured={row.mode === "disabled" ? "true" : undefined}
                  >
                    <div className="mgmt-net-radio-cell" role="cell">
                      <Radio
                        size="xs"
                        value={row.name}
                        disabled={locked}
                        aria-label={`Use ${row.name} as management interface`}
                      />
                    </div>
                    <div className="mgmt-net-iface-cell" role="cell">
                      <div className="mgmt-net-iface-top">
                        <span
                          className="mgmt-link-dot"
                          data-up={row.linkUp ? "true" : undefined}
                          title={row.linkUp ? "Link up" : "Link down"}
                          aria-hidden="true"
                        />
                        <span className="mgmt-net-iface-name">{row.name}</span>
                      </div>
                      {row.mac && <span className="mgmt-net-iface-mac">{row.mac}</span>}
                    </div>
                    <div className="mgmt-net-mode-cell" role="cell">
                      <button
                        type="button"
                        className="mgmt-mode-pill"
                        data-mode={row.mode}
                        disabled={locked}
                        aria-label={`Mode for ${row.name}: ${MODE_LABELS[row.mode] || row.mode}. Click to cycle`}
                        title="Click to cycle mode (Off → DHCP → Static)"
                        onClick={() => handleCycleMode(row)}
                      >
                        <span className="mgmt-mode-dot" aria-hidden="true" />
                        <span>{MODE_LABELS[row.mode] || row.mode}</span>
                      </button>
                    </div>
                    <div className="mgmt-net-cell-input mgmt-net-cell-ipv4" role="cell">
                      <input
                        type="text"
                        className="mgmt-input mgmt-input-mono"
                        aria-label={`IPv4 address and prefix for ${row.name}`}
                        aria-invalid={errors.address ? "true" : undefined}
                        aria-describedby={errors.address ? ipv4ErrId : undefined}
                        data-invalid={errors.address ? "true" : undefined}
                        placeholder={ipv4Placeholder}
                        readOnly={locked}
                        value={isStatic ? row.address : ""}
                        onChange={event => handleAddressChange(row, event.currentTarget.value)}
                      />
                      {errors.address && (
                        <div id={ipv4ErrId} className="mgmt-field-error" role="alert">
                          {errors.address}
                        </div>
                      )}
                    </div>
                    <div className="mgmt-net-cell-input mgmt-net-cell-gw" role="cell">
                      <input
                        type="text"
                        className="mgmt-input mgmt-input-mono"
                        aria-label={`Gateway for ${row.name}`}
                        aria-invalid={errors.gateway ? "true" : undefined}
                        aria-describedby={errors.gateway ? gwErrId : undefined}
                        data-invalid={errors.gateway ? "true" : undefined}
                        placeholder={gatewayPlaceholder}
                        readOnly={locked}
                        value={isStatic ? row.gateway : ""}
                        onChange={event => handleGatewayChange(row, event.currentTarget.value)}
                        onKeyDown={event => {
                          if (
                            !locked
                            && event.key === "Tab"
                            && !event.shiftKey
                            && !event.altKey
                            && !event.ctrlKey
                            && !event.metaKey
                            && isSelected
                            && isStatic
                            && !row.gateway.trim()
                            && suggestedGw
                          ) {
                            event.preventDefault();
                            editRow(row.name, { gateway: suggestedGw });
                          }
                        }}
                      />
                      {errors.gateway && (
                        <div id={gwErrId} className="mgmt-field-error" role="alert">
                          {errors.gateway}
                        </div>
                      )}
                    </div>
                    <div className="mgmt-net-more-cell" role="cell">
                      <button
                        type="button"
                        className="mgmt-more-btn"
                        aria-label={`VLAN and IPv6 options for ${row.name}`}
                        aria-expanded={expanded}
                        data-active={expanded || hasExtra ? "true" : undefined}
                        data-invalid={errors.vlan && !expanded ? "true" : undefined}
                        onClick={() => setExpandedRows(current => ({ ...current, [row.name]: !current[row.name] }))}
                      >
                        <IconMore size={15} aria-hidden="true" />
                      </button>
                    </div>

                    {switchedFrom && (
                      <div className="mgmt-auto-chip-row">
                        <span className="mgmt-auto-chip">
                          Switched to Static ·{" "}
                          <button
                            type="button"
                            className="mgmt-auto-undo"
                            disabled={locked}
                            onClick={() => handleUndoAutoSwitch(row.name)}
                          >
                            Undo
                          </button>
                        </span>
                      </div>
                    )}

                    {expanded && (
                      <div className="mgmt-row-expander">
                        <div className="mgmt-expander-field">
                          <label className="mgmt-field-label" htmlFor={vlanInputId}>VLAN tag</label>
                          <input
                            id={vlanInputId}
                            type="text"
                            className="mgmt-input mgmt-input-mono"
                            aria-label={`VLAN tag for ${row.name}`}
                            aria-invalid={errors.vlan ? "true" : undefined}
                            aria-describedby={errors.vlan ? vlanErrId : undefined}
                            data-invalid={errors.vlan ? "true" : undefined}
                            placeholder="Untagged"
                            inputMode="numeric"
                            readOnly={locked}
                            value={row.vlan}
                            onChange={event => { if (!locked) editRow(row.name, { vlan: event.currentTarget.value }); }}
                          />
                          {errors.vlan && (
                            <div id={vlanErrId} className="mgmt-expander-error" role="alert">
                              {errors.vlan}
                            </div>
                          )}
                        </div>
                        <div className="mgmt-expander-field">
                          <label className="mgmt-field-label" htmlFor={ipv6InputId}>IPv6 address / prefix</label>
                          <input
                            id={ipv6InputId}
                            type="text"
                            className="mgmt-input mgmt-input-mono"
                            aria-label={`IPv6 address and prefix for ${row.name}`}
                            placeholder="2001:db8::10/64"
                            readOnly={locked}
                            value={row.ipv6Address}
                            onChange={event => { if (!locked) editRow(row.name, { ipv6Address: event.currentTarget.value }); }}
                          />
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
          <p className="mgmt-table-tip">
            Type an address in any row to make it Static. Press Tab in an empty gateway to accept the suggestion.
          </p>
        </Radio.Group>

        <div className="mgmt-dns-rollback-row">
          <div className="mgmt-field-col" ref={dnsWrapRef}>
            <TagsInput
              id={dnsInputId}
              className="mgmt-dns-input"
              label="DNS servers"
              aria-label="DNS servers"
              inputWrapperOrder={["label", "input", "error", "description"]}
              value={dnsTags}
              onChange={next => {
                const seen = new Set<string>();
                const cleaned: string[] = [];
                for (const raw of next) {
                  const trimmed = raw.trim();
                  if (!trimmed) continue;
                  const key = trimmed.toLowerCase();
                  if (seen.has(key)) continue;
                  seen.add(key);
                  cleaned.push(trimmed);
                  if (cleaned.length >= MAX_DNS_SERVERS) break;
                }
                setDNSTags(cleaned);
              }}
              searchValue={dnsSearch}
              onSearchChange={val => {
                if (val.trim() === "" && val.length > 0) {
                  setDNSSearch("");
                  return;
                }
                if (dnsTags.length >= MAX_DNS_SERVERS && val.length > 0) return;
                setDNSSearch(val);
              }}
              splitChars={[",", " ", "\t", "\n"]}
              maxTags={MAX_DNS_SERVERS}
              allowDuplicates={false}
              openOnFocus={false}
              readOnly={disabled}
              placeholder={dnsTags.length < MAX_DNS_SERVERS ? "Add DNS server" : ""}
              error={dnsErrorText}
              description={`Up to ${MAX_DNS_SERVERS} IPv4 addresses · ${dnsTags.length} of ${MAX_DNS_SERVERS}`}
            />
          </div>

          <div className="mgmt-field-col mgmt-rollback-col">
            <NumberInput
              id={rollbackInputId}
              className="mgmt-rollback-input"
              label="Rollback window"
              aria-label="Rollback window in minutes"
              inputWrapperOrder={["label", "input", "error", "description"]}
              min={MIN_WINDOW_MINUTES}
              max={MAX_WINDOW_MINUTES}
              step={1}
              allowDecimal={false}
              clampBehavior="none"
              hideControls
              readOnly={disabled}
              value={minutes}
              onChange={setMinutes}
              error={windowIssue || undefined}
              description="Restores the previous config if the change isn't confirmed in time."
              rightSectionWidth={88}
              rightSectionPointerEvents="all"
              rightSection={
                <div className="mgmt-rollback-right">
                  <span className="mgmt-rollback-suffix" aria-hidden="true">min</span>
                  <div className="mgmt-rollback-steppers">
                    <button
                      type="button"
                      className="mgmt-stepper-btn"
                      aria-label="Decrease rollback window"
                      disabled={disabled || (Number.isFinite(numericMinutes) && numericMinutes <= MIN_WINDOW_MINUTES)}
                      onClick={() => stepMinutes(-1)}
                    >
                      <IconMinus size={11} aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      className="mgmt-stepper-btn"
                      aria-label="Increase rollback window"
                      disabled={disabled || (Number.isFinite(numericMinutes) && numericMinutes >= MAX_WINDOW_MINUTES)}
                      onClick={() => stepMinutes(1)}
                    >
                      <IconPlus size={11} aria-hidden="true" />
                    </button>
                  </div>
                </div>
              }
            />
          </div>
        </div>

        {formBlocker && <Alert color="orange">{formBlocker}</Alert>}

        <div className="mgmt-footer-bar">
          <div className="mgmt-footer-status">
            {pendingChanges > 0 ? (
              <>
                <span className="mgmt-footer-changes">
                  <strong className="mgmt-footer-count">{pendingChanges}</strong>{" "}
                  pending {pendingChanges === 1 ? "change" : "changes"} vs running config
                </span>
                <button type="button" className="mgmt-reset-link" disabled={disabled} onClick={handleReset}>
                  Reset
                </button>
              </>
            ) : (
              <span className="mgmt-footer-empty">No changes</span>
            )}
          </div>
          <Tooltip label={stageDisabledReason || undefined} disabled={!stageDisabledReason}>
            <span style={{ display: "inline-flex" }}>
              <Button type="submit" size="xs" color="nexBlue" disabled={!canStage}>
                Stage this configuration
              </Button>
            </span>
          </Tooltip>
        </div>
      </Stack>
    </form>
  );
}

function NetworkDiff({ view, spec }: { view: HostNetworkView; spec: ManagementSpec }) {
  const record = view.management_network;
  const dns = spec.dns?.join(", ") || (spec.interfaces.some(nic => nic.management && nic.mode === "dhcp") ? "Supplied by DHCP" : "None configured");
  return (
    <Stack gap="xs">
      <Table.ScrollContainer minWidth={320}>
        <Table fz="xs">
          <Table.Thead><Table.Tr><Table.Th>Interface</Table.Th><Table.Th>Now (reported by the host)</Table.Th><Table.Th>Proposed</Table.Th></Table.Tr></Table.Thead>
          <Table.Tbody>
            {diffRows(view.nics, spec, record?.current).map(row => (
              <Table.Tr key={row.name}>
                <Table.Th scope="row">{row.name}</Table.Th><Table.Td>{row.now}</Table.Td>
                <Table.Td fw={row.changed ? 700 : undefined}>{row.proposed}</Table.Td>
              </Table.Tr>
            ))}
            <Table.Tr><Table.Th scope="row">DNS servers</Table.Th><Table.Td>{record?.current ? record.current.dns?.join(", ") || "No override configured" : "Unknown"}</Table.Td><Table.Td>{dns}</Table.Td></Table.Tr>
          </Table.Tbody>
        </Table>
      </Table.ScrollContainer>
      {spec.bond && <Text size="xs">Bond {spec.bond.bond.name} · {spec.bond.bond.mode} · {spec.bond.bond.bindings.find(binding => binding.host_id === view.host_id)?.members.map(m => m.name).join(", ")}</Text>}
      <Text size="xs" c="dimmed">{stagedWindowText(record?.window_seconds)}</Text>
    </Stack>
  );
}

export function ManagementNetworkCard({ ctx, host, bonds, bondsReady, onNotify }: {
  ctx: ShellContext;
  host: Host;
  bonds: BondRegistration[];
  bondsReady: boolean;
  onNotify: (message: string, options?: Omit<ToastMessage, "message">) => void;
}) {
  const { access, data, unavailable } = ctx;
  const place = clusterPlace(data, host.cluster_id);
  const canRead = allows(access, "config.read", place);
  const canChange = allows(access, "host.network", place);
  const canReadBonds = allows(access, "network.manage", place);
  const path = `hosts/${encodeURIComponent(host.id)}/network`;
  const api = useRef(ctx.api);
  api.current = ctx.api;
  const [view, setView] = useState<HostNetworkView>();
  const [readError, setReadError] = useState("");
  const [loading, setLoading] = useState(true);
  const [stepError, setStepError] = useState("");
  const [busy, setBusy] = useState(false);
  const [remaining, setRemaining] = useState<number | null>(null);
  const [review, setReview] = useState<HostNetworkView>();
  const held = useRef({ id: "", signature: "" });
  const request = useRef(0);
  const sending = useRef(false);

  const refresh = useCallback(async () => {
    if (!canRead) return;
    const at = ++request.current;
    setLoading(true);
    try {
      const next = await api.current<HostNetworkView>(path);
      if (request.current !== at) return;
      if (next.host_id !== host.id) throw new Error("The network report is for a different host.");
      setView(next);
      setReadError("");
      setRemaining(reportedRollbackSeconds(next));
    } catch (error) {
      if (request.current === at) setReadError(error instanceof Error ? error.message : String(error));
    } finally {
      if (request.current === at) setLoading(false);
    }
  }, [canRead, host.id, path]);

  useEffect(() => {
    if (!canRead) return;
    const catchUp = () => { if (document.visibilityState === "visible") void refresh(); };
    void refresh();
    const timer = window.setInterval(catchUp, 10000);
    document.addEventListener("visibilitychange", catchUp);
    window.addEventListener("online", catchUp);
    return () => {
      request.current++;
      window.clearInterval(timer);
      document.removeEventListener("visibilitychange", catchUp);
      window.removeEventListener("online", catchUp);
    };
  }, [canRead, refresh]);

  const record = view?.management_network;
  const fresh = !unavailable && !readError && !host.revoked && host.connection === "fresh" && view?.connection === "fresh";
  const state = fresh ? view.state : "unknown";
  const flow = state === "unknown" ? record?.stage : state;
  const pending = Boolean(fresh && view?.last_operation && unfinished.has(view.last_operation.status));
  const ready = Boolean(fresh && canRead && canChange && !pending && !loading && !busy);
  const bonded = Boolean(view?.nics?.some(nic => nic.kind === "bond"));
  const stageReady = ready && (!bonded || (canReadBonds && bondsReady));
  const canCancel = Boolean(canRead && canChange && view && !host.revoked && record?.operation_id && !busy && !pending);
  const reviewMatches = Boolean(review && networkReviewKey(review) && networkReviewKey(review) === networkReviewKey(view));

  const ticking = fresh && flow === "applied" && remaining !== null;
  useEffect(() => {
    if (!ticking) return;
    const timer = window.setInterval(() => setRemaining(value => value === null ? null : Math.max(0, value - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [ticking]);

  async function step(action: "stage" | "apply" | "confirm" | "cancel", extra: Record<string, unknown>, notice: string) {
    if (sending.current || (action === "stage" ? !stageReady : action === "cancel" ? !canCancel : !ready)) return;
    if (action !== "stage" && !record?.operation_id) return;
    if (action === "apply" && (!reviewMatches || flow !== "staged")) return;
    if (action === "confirm" && (flow !== "applied" || remaining === 0)) return;
    sending.current = true;
    setBusy(true);
    setStepError("");
    const body = { action, ...(action !== "stage" ? { change_id: record?.operation_id } : {}), ...extra };
    const request_id = heldRequestID(held.current, JSON.stringify([host.id, record?.revision, body]));
    try {
      const result = await api.current<{ operation: { id: string; status: string } }>(path, "POST", { ...body, request_id });
      setReview(undefined);
      onNotify(notice, { tone: "info", operationID: result.operation?.id });
    } catch (error) {
      setStepError(error instanceof Error ? error.message : String(error));
    } finally {
      await refresh();
      sending.current = false;
      setBusy(false);
    }
  }

  const status = stageLabel(state, record?.requested_rollback);
  return (
    <Card className="nex-card mgmt-net-card" padding="md" radius="md">
      <Stack gap="sm">
        <Group justify="space-between">
          <Group gap="xs">
            <Text size="xs" fw={700} c="dimmed">Management network</Text>
            {view && <StatusBadge size="xs" status={status.badge} label={status.label} />}
            {fresh && <Text size="xs" c="dimmed">Revision {record?.revision ?? 0}</Text>}
          </Group>
          {canRead && <Button size="compact-xs" variant="default" leftSection={<IconRefresh size={14} />} loading={loading} onClick={() => void refresh()}>Refresh</Button>}
        </Group>
        {!canRead ? <Text size="xs" c="dimmed">{refusal("read the host network configuration")}</Text> : <>
          {readError && <Alert color="red">{readError}</Alert>}
          {stepError && <Alert color="red">{stepError}</Alert>}
          {!view && loading && <Text size="xs" role="status">Reading host management network status…</Text>}
          {view && <>
            {!canChange && <Text size="xs" c="dimmed">{refusal("change this host's management network")}</Text>}
            {!fresh && <Alert color="orange">The current management network state is unknown. Displayed configuration is from the last host report.</Alert>}
            {view.last_operation?.status === "failed" && <Alert color="red">{view.last_operation.error || "Nex Core refused the last network request."}</Alert>}
            {pending && <Text size="xs" role="status">Waiting for Nex Core to report the outcome of the last network request.</Text>}
            {flow === "staged" && record?.spec && <>
              <Text size="sm" fw={600}>Review staged configuration</Text>
              <NetworkDiff view={view} spec={record.spec} />
              <Group gap="xs">
                <Button size="xs" disabled={!ready || !networkReviewKey(view)} onClick={() => setReview(view)}>Apply…</Button>
                <Button size="xs" variant="default" disabled={!canCancel} onClick={() => void step("cancel", {}, "Network change discard requested.")}>Discard staged change</Button>
              </Group>
            </>}
            {flow === "applied" && <Stack gap="xs">
              <Alert color="orange">
                {fresh ? countdownText(remaining) || "Nex Core is waiting for confirmation." : "Waiting for the host to reconnect over the new configuration."}
                {record?.deadline && <Text size="xs">Host rollback deadline {new Date(record.deadline).toLocaleString()}.</Text>}
              </Alert>
              <Group gap="xs">
                <Button size="xs" disabled={!ready || remaining === 0 || !record?.operation_id}
                  onClick={() => void step("confirm", {}, "Network change confirmation requested.")}>Keep this configuration</Button>
                <Button size="xs" color="red" variant="light" disabled={!canCancel}
                  onClick={() => void step("cancel", {}, "Network change rollback requested.")}>Roll back now</Button>
              </Group>
            </Stack>}
            {fresh && canChange && flow !== "staged" && flow !== "applied" && (
              bonded && !canReadBonds
                ? <Text size="xs" c="dimmed">{refusal("read the bonds needed to stage a change on this host")}</Text>
                : bonded && !bondsReady
                  ? <Text size="xs" c="dimmed">Staging requires a current report of this host’s bonds.</Text>
                  : <StageForm key={record?.revision ?? 0} view={{
                  ...view, bondInterfaces: bonds.filter(row => !row.tombstone && row.bond.id).flatMap(row =>
                    row.bond.bindings.filter(binding => binding.host_id === host.id && binding.device)
                      .map(binding => ({ interface: binding.device!, bond_id: row.bond.id }))),
                }} disabled={!stageReady} onStage={(spec, minutes) => void step("stage", {
                  spec, window_seconds: minutes * 60, expected_revision: record?.revision ?? 0,
                }, "Network change staging requested.")} />
            )}
          </>}
        </>}
      </Stack>
      {canRead && review?.management_network?.spec && (
        <ConfirmModal opened onClose={() => setReview(undefined)}
          onConfirm={() => step("apply", {
            confirmation: review.hostname || host.id, expected_revision: review.management_network?.revision ?? 0,
          }, "Applying the network change. Confirm it before the rollback window ends.")}
          title={`Apply management network change on ${review.hostname || host.id}?`}
          description="The host may become unreachable. Nex Core restores its previous configuration if the rollback window expires or the host reboots before confirmation."
          targetName={review.hostname || host.id} targetNoun="host" confirmLabel="Apply and start countdown"
          confirmColor="orange" busy={busy} disabled={!ready || !reviewMatches || flow !== "staged"}
          error={!reviewMatches ? "The staged configuration changed. Close this review and open the current change." : stepError || readError || undefined}>
          <NetworkDiff view={review} spec={review.management_network.spec} />
        </ConfirmModal>
      )}
    </Card>
  );
}
