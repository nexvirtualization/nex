// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { bundleTestModule, fullAccess } from "./test-helpers.mjs";

const srcDir = path.dirname(fileURLToPath(import.meta.url));

const statusBadgeURL = bundleTestModule(
  new URL("./controller-ui/StatusBadge.tsx", import.meta.url),
  "controller-status-badge",
);
const themeURL = bundleTestModule(
  new URL("./controller-ui/theme.ts", import.meta.url),
  "controller-theme",
);
const objectActionsURL = bundleTestModule(
  new URL("./object-actions.ts", import.meta.url),
  "controller-object-actions",
);
const vmStateURL = bundleTestModule(
  new URL("./vm-state.ts", import.meta.url),
  "controller-vm-state",
);

const { statusTone, statusColor } = await import(statusBadgeURL);
const { nexTheme, nexCssVariablesResolver, nexBlue, pastelMint, pastelCoral } = await import(themeURL);
const { vmActionBlocks, hostActionStates } = await import(objectActionsURL);
const { powerActions, vmAddressReason } = await import(vmStateURL);

{
  const vm = { state: "running", guest: { agent: "disconnected" } };
  assert.equal(vmAddressReason(vm, false), "Unknown");
  assert.equal(vmAddressReason({ state: "running" }, true), "Unknown");
  assert.equal(vmAddressReason({ ...vm, state: "shut off" }, true), "VM stopped");
  assert.equal(vmAddressReason({ ...vm, state: "pmsuspended" }, true), "VM asleep");
  for (const [agent, reason] of [
    ["disconnected", "Guest agent disconnected"],
    ["unresponsive", "Guest agent not responding"],
    ["no-channel", "No guest agent channel"],
    ["connected", "No IP reported"],
  ]) {
    assert.equal(vmAddressReason({ ...vm, guest: { agent } }, true), reason);
  }
}

// Status badge colors by observed state
{
  const expected = [
    // ok -> teal
    ["running", "ok", "teal"],
    ["healthy", "ok", "teal"],
    ["fresh", "ok", "teal"],
    // info -> nexBlue
    ["in_progress", "info", "nexBlue"],
    ["migrating", "info", "nexBlue"],
    ["updating", "info", "nexBlue"],
    // warn -> orange
    ["stale", "warn", "orange"],
    ["degraded", "warn", "orange"],
    ["maintenance", "warn", "orange"],
    // bad -> red
    ["failed", "bad", "red"],
    ["revoked", "bad", "red"],
    ["offline", "bad", "red"],
    // neutral -> gray
    ["stopped", "neutral", "gray"],
    ["shut off", "neutral", "gray"],
    ["unknown", "neutral", "gray"],
    // normalization edge cases
    ["  Running  ", "ok", "teal"],
    ["In-Progress", "info", "nexBlue"],
    ["Needs Attention", "warn", "orange"],
    ["", "neutral", "gray"],
  ];

  for (const [state, tone, color] of expected) {
    assert.equal(statusTone(state), tone, `statusTone(${JSON.stringify(state)}) === ${tone}`);
    assert.equal(statusColor(state), color, `statusColor(${JSON.stringify(state)}) === ${color}`);
  }
}

// Both themes must meet the WCAG contrast threshold of 4.5:1.
{
  function parseColor(value) {
    const trimmed = String(value).trim();
    if (trimmed.startsWith("#")) {
      const hex = trimmed.slice(1);
      const full = hex.length === 3 ? hex.split("").map(c => c + c).join("") : hex;
      assert.equal(full.length, 6, `valid 6-digit hex color: ${value}`);
      return [
        parseInt(full.slice(0, 2), 16),
        parseInt(full.slice(2, 4), 16),
        parseInt(full.slice(4, 6), 16),
        1,
      ];
    }
    const match = trimmed.match(
      /^rgba?\(\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)\s*,\s*(\d+(?:\.\d+)?)(?:\s*,\s*(\d+(?:\.\d+)?))?\s*\)$/,
    );
    assert.ok(match, `parseable rgb/rgba color: ${value}`);
    return [
      Number(match[1]),
      Number(match[2]),
      Number(match[3]),
      match[4] === undefined ? 1 : Number(match[4]),
    ];
  }

  function composite(fgValue, bgRgb) {
    const [fr, fg, fb, alpha] = Array.isArray(fgValue) ? fgValue : parseColor(fgValue);
    const [br, bg, bb] = Array.isArray(bgRgb) ? bgRgb : parseColor(bgRgb);
    return [
      Math.round(fr * alpha + br * (1 - alpha)),
      Math.round(fg * alpha + bg * (1 - alpha)),
      Math.round(fb * alpha + bb * (1 - alpha)),
    ];
  }

  function luminance([r, g, b]) {
    const channel = v => {
      const s = v / 255;
      return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
    };
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
  }

  function contrast(fg, bg) {
    const l1 = luminance(Array.isArray(fg) ? fg : parseColor(fg));
    const l2 = luminance(Array.isArray(bg) ? bg : parseColor(bg));
    const lighter = Math.max(l1, l2);
    const darker = Math.min(l1, l2);
    return (lighter + 0.05) / (darker + 0.05);
  }

  function assertWCAG(label, fg, bg, min = 4.5) {
    const ratio = contrast(fg, bg);
    assert.ok(
      ratio >= min,
      `${label}: expected contrast >= ${min}:1, got ${ratio.toFixed(2)}:1 (fg=${JSON.stringify(fg)}, bg=${JSON.stringify(bg)})`,
    );
  }

  const resolved = nexCssVariablesResolver(nexTheme);
  assert.equal(nexTheme.primaryColor, "nexBlue");
  assert.equal(nexTheme.respectReducedMotion, true, "nexTheme enables respectReducedMotion");
  assert.equal(nexBlue[6], "#4263eb");
  assert.doesNotMatch(nexTheme.fontFamily || "", /Inter/i, "UI font stack omits unbundled Inter");
  assert.doesNotMatch(
    nexTheme.fontFamilyMonospace || "",
    /JetBrains Mono/i,
    "Monospace font stack omits unbundled JetBrains Mono",
  );

  // Default palette bases for semantic light badges (shade 6 fill tint & shade 3 dark-mode text).
  const defaultPalette = {
    nexBlue: { shade6: nexBlue[6], darkText: nexBlue[3] },
    teal: { shade6: "#12b886", darkText: "#63e6be" },
    pastelMint: { shade6: pastelMint[6], darkText: pastelMint[3] },
    orange: { shade6: "#fd7e14", darkText: "#ffc078" },
    red: { shade6: "#fa5252", darkText: "#ffa8a8" },
    pastelCoral: { shade6: pastelCoral[6], darkText: pastelCoral[3] },
    cyan: { shade6: "#15aabf", darkText: "#66d9e8" },
    gray: { shade6: "#868e96", darkText: "#dee2e6" },
  };

  for (const [mode, vars] of [
    ["light", resolved.light],
    ["dark", resolved.dark],
  ]) {
    const canvas = vars["--nex-canvas"];
    const surface = vars["--nex-surface"];
    const subtle = vars["--nex-surface-subtle"];
    const topbar = vars["--nex-topbar"];

    // Body text & muted text on canvas, surface, subtle, topbar
    assertWCAG(`${mode} body text on canvas`, vars["--mantine-color-text"], canvas);
    assertWCAG(`${mode} body text on surface`, vars["--nex-text"], surface);
    assertWCAG(`${mode} body text on topbar`, vars["--nex-text"], topbar);
    assertWCAG(`${mode} muted text on canvas`, vars["--mantine-color-dimmed"], canvas);
    assertWCAG(`${mode} muted text on surface`, vars["--nex-text-muted"], surface);
    assertWCAG(`${mode} muted text on subtle`, vars["--nex-text-muted"], subtle);

    // Sidebar nav items, section labels, hover composite, badge composite
    for (const stop of ["--nex-sidebar-top", "--nex-sidebar-mid", "--nex-sidebar-bottom"]) {
      const bg = vars[stop];
      assertWCAG(`${mode} sidebar nav item on ${stop}`, "#ffffff", bg);
      assertWCAG(`${mode} sidebar section label on ${stop}`, "#eef2ff", bg);
      const hoverBg = composite(vars["--nex-sidebar-hover-bg"], bg);
      assertWCAG(`${mode} sidebar hover composite on ${stop}`, "#ffffff", hoverBg);
      const badgeBg = composite(vars["--nex-sidebar-badge-bg"], bg);
      assertWCAG(`${mode} sidebar badge composite on ${stop}`, "#ffffff", badgeBg);
    }

    // Active sidebar bar & active badge
    assertWCAG(
      `${mode} active sidebar bar`,
      vars["--nex-sidebar-active-fg"],
      vars["--nex-sidebar-active-bg"],
    );
    assertWCAG(
      `${mode} active sidebar badge`,
      vars["--nex-sidebar-active-fg"],
      vars["--nex-sidebar-active-badge-bg"],
    );

    // Filled buttons & hover states (primary nexBlue, red, pastelCoral, teal, pastelMint, orange, cyan, gray)
    assertWCAG(`${mode} filled primary button`, "#ffffff", nexBlue[6]);
    assertWCAG(`${mode} filled red button`, "#ffffff", vars["--mantine-color-red-filled"]);
    assertWCAG(`${mode} filled red hover`, "#ffffff", vars["--mantine-color-red-filled-hover"]);
    assertWCAG(
      `${mode} filled pastelCoral button`,
      "#ffffff",
      vars["--mantine-color-pastelCoral-filled"],
    );
    assertWCAG(
      `${mode} filled pastelCoral hover`,
      "#ffffff",
      vars["--mantine-color-pastelCoral-filled-hover"],
    );
    assertWCAG(`${mode} filled teal button`, "#ffffff", vars["--mantine-color-teal-filled"]);
    assertWCAG(`${mode} filled teal hover`, "#ffffff", vars["--mantine-color-teal-filled-hover"]);
    assertWCAG(
      `${mode} filled pastelMint button`,
      "#ffffff",
      vars["--mantine-color-pastelMint-filled"],
    );
    assertWCAG(
      `${mode} filled pastelMint hover`,
      "#ffffff",
      vars["--mantine-color-pastelMint-filled-hover"],
    );
    assertWCAG(`${mode} filled orange button`, "#ffffff", vars["--mantine-color-orange-filled"]);
    assertWCAG(
      `${mode} filled orange hover`,
      "#ffffff",
      vars["--mantine-color-orange-filled-hover"],
    );
    assertWCAG(`${mode} filled cyan button`, "#ffffff", vars["--mantine-color-cyan-filled"]);
    assertWCAG(`${mode} filled cyan hover`, "#ffffff", vars["--mantine-color-cyan-filled-hover"]);
    assertWCAG(`${mode} filled gray button`, "#ffffff", vars["--mantine-color-gray-filled"]);
    assertWCAG(`${mode} filled gray hover`, "#ffffff", vars["--mantine-color-gray-filled-hover"]);
    if (mode === "light") {
      assertWCAG(`${mode} outline gray badge on surface`, vars["--mantine-color-gray-outline"], surface);
      assertWCAG(`${mode} outline gray badge on canvas`, vars["--mantine-color-gray-outline"], canvas);
    }

    // Semantic text tokens against surface and canvas
    for (const token of [
      "--mantine-color-orange-text",
      "--mantine-color-red-text",
      "--mantine-color-teal-text",
      "--mantine-color-pastelMint-text",
      "--mantine-color-pastelCoral-text",
      "--mantine-color-cyan-text",
      "--mantine-color-gray-text",
    ]) {
      assert.ok(vars[token], `${mode} defines ${token}`);
      assertWCAG(`${mode} ${token} on surface`, vars[token], surface);
      assertWCAG(`${mode} ${token} on canvas`, vars[token], canvas);
    }

    // Light-variant semantic badges on card/topbar surfaces (--nex-surface)
    for (const [colorName, spec] of Object.entries(defaultPalette)) {
      const [r, g, b] = parseColor(spec.shade6);
      if (mode === "light") {
        const fg = vars[`--mantine-color-${colorName}-light-color`];
        assert.ok(fg, `light mode defines --mantine-color-${colorName}-light-color`);
        const tintedSurface = composite([r, g, b, 0.1], surface);
        assertWCAG(`${mode} light-variant ${colorName} badge on surface`, fg, tintedSurface);
      } else {
        const fg = vars[`--mantine-color-${colorName}-light-color`] ?? spec.darkText;
        const tintedSurface = composite([r, g, b, 0.15], surface);
        const tintedCanvas = composite([r, g, b, 0.15], canvas);
        assertWCAG(`${mode} light-variant ${colorName} badge on surface`, fg, tintedSurface);
        assertWCAG(`${mode} light-variant ${colorName} badge on canvas`, fg, tintedCanvas);
      }
    }

    // Chart non-text contrast >= 3:1 against card surface and distinct series colors
    for (const token of [
      "--nex-chart-cpu",
      "--nex-chart-memory",
      "--nex-workload-vms",
      "--nex-workload-apps",
      "--nex-workload-storage",
      "--nex-workload-networks",
    ]) {
      assertWCAG(`${mode} chart ${token} on surface`, vars[token], surface, 3.0);
    }
    assert.notEqual(
      vars["--nex-chart-cpu"],
      vars["--nex-chart-memory"],
      `${mode} CPU and Memory chart series use distinct colors`,
    );
    const workloadColors = [
      vars["--nex-workload-vms"],
      vars["--nex-workload-apps"],
      vars["--nex-workload-storage"],
      vars["--nex-workload-networks"],
    ];
    assert.equal(
      new Set(workloadColors).size,
      workloadColors.length,
      `${mode} workload donut segments use distinct colors`,
    );

    // KPI positive / negative delta tokens
    assertWCAG(`${mode} positive delta on surface`, vars["--nex-delta-positive"], surface);
    assertWCAG(`${mode} negative delta on surface`, vars["--nex-delta-negative"], surface);
  }
}

// VM and host action permissions
{
  const masterHost = {
    id: "h1",
    cluster_id: "c1",
    hostname: "node-1",
    connection: "fresh",
    revoked: false,
    inventory: {},
  };
  const memberHost = {
    ...masterHost,
    id: "h2",
    hostname: "node-2",
  };
  const baseData = {
    sites: [{ id: "s1", name: "Main" }],
    clusters: [{ id: "c1", site_id: "s1", name: "Primary", master_host_id: "h1" }],
    hosts: [masterHost, memberHost],
    operations: [],
    audit: [],
    storage: [],
    networks: [],
    media: [],
    vms: [],
  };
  const runningVM = {
    id: "vm-1",
    name: "web-01",
    host_id: "h1",
    cluster_id: "c1",
    state: "running",
    freshness: "fresh",
    protected: false,
  };
  const startAction = powerActions.find(a => a.action === "start");
  const forceStopAction = powerActions.find(a => a.action === "force-stop");
  // Force stop is the one action a paused or crashed VM takes.
  for (const state of ["paused", "crashed"]) {
    assert.deepEqual(powerActions.filter(a => a.when(state)).map(a => a.action), ["force-stop"], state);
  }

  // Full access, fresh VM data and a sibling target allow all actions.
  {
    const blocks = vmActionBlocks(runningVM, {
      data: baseData,
      access: fullAccess,
      unavailable: false,
    });
    assert.equal(blocks.power(startAction), "");
    assert.equal(blocks.power(forceStopAction), "");
    assert.equal(blocks.console, "");
    assert.equal(blocks.snapshot, "");
    assert.equal(blocks.move, "");
    assert.equal(blocks.backup, "");
  }

  // A paused VM is not blocked as a whole, so its Force stop can be sent.
  {
    const blocks = vmActionBlocks({ ...runningVM, state: "paused" }, { data: baseData, access: fullAccess, unavailable: false });
    assert.equal(blocks.power(forceStopAction), "");
  }

  // Normal and forced power actions require separate permissions.
  {
    const readOnly = {
      full_access: false,
      access: [{ scope: { cluster_id: "c1" }, permissions: ["inventory.read"] }],
    };
    const blocks = vmActionBlocks(runningVM, {
      data: baseData,
      access: readOnly,
      unavailable: false,
    });
    assert.match(blocks.power(startAction), /don't have permission to change VM power/);
    assert.match(blocks.power(forceStopAction), /don't have permission to change VM power/);
    assert.match(blocks.console, /don't have permission to open a console/);
    assert.match(blocks.snapshot, /don't have permission to take snapshots/);
    assert.match(blocks.move, /don't have permission to migrate this VM/);
    assert.match(blocks.backup, /don't have permission to back up VMs/);

    // vm.power allows graceful start/shutdown, while vm.power.force is still required for force-stop.
    const softPowerOnly = {
      full_access: false,
      access: [{ scope: { cluster_id: "c1" }, permissions: ["vm.power"] }],
    };
    const softBlocks = vmActionBlocks(runningVM, {
      data: baseData,
      access: softPowerOnly,
      unavailable: false,
    });
    assert.equal(softBlocks.power(startAction), "");
    assert.match(softBlocks.power(forceStopAction), /don't have permission to change VM power/);
  }

  // A protected Controller VM requires global controller.appliance and blocks migration, snapshots and backups.
  {
    const controllerVM = { ...runningVM, id: "vm-ctrl", name: "nex-controller", protected: true };
    const withoutAppliance = {
      full_access: false,
      access: [
        {
          scope: { global: true },
          permissions: ["vm.power", "vm.power.force", "vm.console", "snapshot.create", "vm.migrate", "backup.run"],
        },
      ],
    };
    const deniedBlocks = vmActionBlocks(controllerVM, {
      data: baseData,
      access: withoutAppliance,
      unavailable: false,
    });
    assert.match(deniedBlocks.power(startAction), /don't have permission to change VM power/);
    assert.match(deniedBlocks.console, /don't have permission to open a console/);
    assert.match(deniedBlocks.snapshot, /don't have permission to take snapshots/);
    assert.match(deniedBlocks.move, /don't have permission to migrate this VM/);
    assert.match(deniedBlocks.backup, /don't have permission to back up VMs/);

    // Even with controller.appliance (or full access), Controller appliance blocks snapshot/move/backup via host-local/panel rules.
    const withAppliance = {
      full_access: false,
      access: [
        {
          scope: { global: true },
          permissions: [
            "controller.appliance",
            "vm.power",
            "vm.console",
            "snapshot.create",
            "vm.migrate",
            "backup.run",
          ],
        },
      ],
    };
    const applianceBlocks = vmActionBlocks(controllerVM, {
      data: baseData,
      access: withAppliance,
      unavailable: false,
    });
    assert.equal(applianceBlocks.power(startAction), "");
    assert.equal(applianceBlocks.console, "");
    assert.match(applianceBlocks.snapshot, /Controller appliance/);
    assert.match(applianceBlocks.move, /Controller appliance/);
    assert.match(applianceBlocks.backup, /Controller appliance/);
  }

  // Stale host data or an unavailable Controller can't establish that a VM is stopped.
  {
    const unavailBlocks = vmActionBlocks(runningVM, {
      data: baseData,
      access: fullAccess,
      unavailable: true,
    });
    assert.match(unavailBlocks.power(startAction), /inventory could not be loaded/i);
    assert.match(unavailBlocks.console, /inventory could not be loaded/i);
    assert.match(unavailBlocks.snapshot, /inventory could not be loaded/i);
    assert.match(unavailBlocks.move, /inventory could not be loaded/i);
    assert.match(unavailBlocks.backup, /inventory could not be loaded/i);

    const staleData = {
      ...baseData,
      hosts: [{ ...masterHost, connection: "stale" }, memberHost],
    };
    const staleBlocks = vmActionBlocks(runningVM, {
      data: staleData,
      access: fullAccess,
      unavailable: false,
    });
    assert.match(staleBlocks.power(startAction), /offline or not reporting/);
    assert.match(staleBlocks.console, /offline or not reporting/);
    assert.match(staleBlocks.snapshot, /offline or not reporting/);
    assert.match(staleBlocks.backup, /offline or not reporting/);

    const staleVM = { ...runningVM, freshness: "stale" };
    const unknownStateBlocks = vmActionBlocks(staleVM, {
      data: baseData,
      access: fullAccess,
      unavailable: false,
    });
    assert.match(unknownStateBlocks.power(startAction), /unknown/i);
    assert.match(unknownStateBlocks.console, /unknown/i);
    assert.match(unknownStateBlocks.snapshot, /unknown/i);
    assert.match(unknownStateBlocks.backup, /unknown/i);
  }

  // Host permissions and availability
  {
    const report = {
      cluster_id: "c1",
      cluster_name: "Primary",
      master_host_id: "h1",
      master_connection: "fresh",
      generation: 4,
      authoritative: true,
      members: [
        {
          host_id: "h1",
          name: "node-1",
          role: "master",
          status: "active",
          connection: "fresh",
          maintenance: false,
        },
      ],
    };

    const allowedState = hostActionStates(masterHost, report, {
      data: baseData,
      access: fullAccess,
      busy: false,
      unavailable: false,
    });
    assert.equal(allowedState.ready, true);
    assert.equal(allowedState.maintenance, "");
    assert.equal(allowedState.maintenanceLabel, "Enter maintenance");
    assert.equal(allowedState.maintenanceDisabled, false);
    assert.equal(allowedState.evacuateDisabled, false);
    assert.equal(allowedState.consoleWhy, "");

    // Maintenance active switches label to "Exit maintenance".
    const inMaintReport = {
      ...report,
      members: [{ ...report.members[0], maintenance: true }],
    };
    assert.equal(
      hostActionStates(masterHost, inMaintReport, {
        data: baseData,
        access: fullAccess,
        busy: false,
        unavailable: false,
      }).maintenanceLabel,
      "Exit maintenance",
    );

    // Missing host.maintenance and host.console permissions refuse both cleanly.
    const noHostPerms = {
      full_access: false,
      access: [{ scope: { cluster_id: "c1" }, permissions: ["inventory.read"] }],
    };
    const refusedHost = hostActionStates(masterHost, report, {
      data: baseData,
      access: noHostPerms,
      busy: false,
      unavailable: false,
    });
    assert.match(refusedHost.maintenance, /don't have permission to change host maintenance/);
    assert.equal(refusedHost.maintenanceDisabled, true);
    assert.equal(refusedHost.evacuateDisabled, true);
    assert.match(refusedHost.consoleWhy, /don't have permission to open the host console/);

    // An unavailable Controller blocks maintenance and evacuation and explains why the console is disabled.
    const unavailHost = hostActionStates(masterHost, report, {
      data: baseData,
      access: fullAccess,
      busy: false,
      unavailable: true,
    });
    assert.equal(unavailHost.ready, false);
    assert.equal(unavailHost.maintenanceDisabled, true);
    assert.equal(unavailHost.evacuateDisabled, true);
    assert.equal(unavailHost.consoleWhy, "Inventory is unavailable.");

    // Stale member connection blocks evacuation and stale host blocks host console.
    const staleHost = { ...masterHost, connection: "stale" };
    const staleReport = {
      ...report,
      members: [{ ...report.members[0], connection: "stale" }],
    };
    const staleHostState = hostActionStates(staleHost, staleReport, {
      data: baseData,
      access: fullAccess,
      busy: false,
      unavailable: false,
    });
    assert.equal(staleHostState.evacuateDisabled, true);
    assert.match(staleHostState.consoleWhy, /offline or not reporting/);
  }
}

// Shared theme and embedded console CSS variables
{
  const shellCss = readFileSync(path.join(srcDir, "controller-ui", "shell.css"), "utf8");
  const rootBlockMatch = shellCss.match(/:root\s*\{([\s\S]*?)\}/);
  const darkBlockMatch = shellCss.match(/\[data-mantine-color-scheme="dark"\]\s*\{([\s\S]*?)\}/);
  assert.ok(rootBlockMatch, "shell.css defines :root block");
  assert.ok(darkBlockMatch, "shell.css defines [data-mantine-color-scheme=\"dark\"] block");

  const parseVars = (block) => {
    const out = {};
    for (const m of block.matchAll(/(--[a-zA-Z0-9-]+)\s*:\s*([^;]+);/g)) {
      out[m[1]] = m[2].trim().replace(/\s+/g, " ");
    }
    return out;
  };
  const rootVars = parseVars(rootBlockMatch[1]);
  const darkVars = parseVars(darkBlockMatch[1]);
  const resolved = nexCssVariablesResolver(nexTheme);

  // Exact --nex-* parity between theme.ts and shell.css across light & dark modes.
  for (const [key, val] of Object.entries(resolved.light)) {
    if (!key.startsWith("--nex-")) continue;
    assert.equal(rootVars[key], val, `shell.css :root ${key} matches theme.ts light`);
  }
  for (const [key, val] of Object.entries(resolved.dark)) {
    if (!key.startsWith("--nex-")) continue;
    assert.equal(darkVars[key], val, `shell.css dark ${key} matches theme.ts dark`);
  }

  // Every custom property used without fallback in console.css and terminal.css must exist in shell.css :root.
  for (const cssFile of ["console.css", "terminal.css"]) {
    const css = readFileSync(path.join(srcDir, cssFile), "utf8");
    for (const m of css.matchAll(/var\((--[a-zA-Z0-9-]+)(?:\s*,|\s*\))/g)) {
      const token = m[1];
      assert.ok(
        token in rootVars,
        `${cssFile} references ${token} which must be defined in controller-ui/shell.css :root`,
      );
    }
  }
}

console.log("controller-ui.test.mjs: ok");
