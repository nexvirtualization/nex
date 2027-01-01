// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleExports, bundleTestModule } from "./test-helpers.mjs";

const { bridgeChoices, bridgeMatches, bridgePorts, isDockerBridge, leftOutText, sharedNetworkBody, sharedNetworkChanges, toggleBridge } =
  await import(bundleTestModule(new URL("./shared-network.ts", import.meta.url), "shared-network"));
const { networkUsable, describeNetwork } = await import(
  bundleTestModule(new URL("./vm-create-model.ts", import.meta.url), "shared-network-usable")
);

const nic = (name, kind = "physical", extra = {}) => ({ name, kind, mac: "", addresses: [], state: "up", ...extra });
const host = (n, nics, extra = {}) => ({ id: `h${n}`, hostname: `node${n}`, cluster_id: "c", connection: "fresh", inventory: { nics }, ...extra });
const lan = (port, extra) => [nic(port, "physical", { master: "br0" }), nic("br0", "bridge", { addresses: ["192.0.2.10/24"], ...extra })];
const row = (host_id, bridge = "br0") => ({ host_id, bridge });
const shared = (bridges, extra = {}) => ({ id: "n1", name: "VLAN1", kind: "shared", cluster_id: "c", host_id: "h1", status: "succeeded", generation: 2, source: "br0", bridges, ...extra });
const names = (choices) => choices.map((c) => `${c.hostname}/${c.bridge}`);

// Only bridges with a real port that Docker and Nex did not build can be ticked; hosts sort by number.
{
  const hosts = [
    host(10, lan("eno1")),
    host(2, [
      ...lan("eno1", { state: "down" }),
      nic("bond0", "bond", { master: "br1" }), nic("br1", "bridge"),
      nic("eno2.5", "vlan", { master: "br2" }), nic("br2", "bridge"),
      nic("vnet0", "tap", { master: "br3" }), nic("br3", "bridge"),
      nic("eno3", "physical", { master: "br-0123456789ab" }), nic("br-0123456789ab", "bridge"),
      nic("eno6", "physical", { master: "br-lan" }), nic("br-lan", "bridge"),
      nic("eno4", "physical", { master: "docker0" }), nic("docker0", "bridge"),
      nic("eno5.9", "vlan", { master: "eno5v9" }), nic("eno5v9", "bridge"),
    ]),
    host(1, [...lan("eno1"), nic("eno5.9", "vlan", { master: "eno5v9" }), nic("eno5v9", "bridge")]),
  ];
  const vlan = { id: "v9", name: "VLAN 9", kind: "vlan", host_id: "h1", source: "eno5v9", member_access: [{ host_id: "h2", bridge: "eno5v9" }] };
  const choices = bridgeChoices(hosts, [vlan], [], []);
  assert.deepEqual(names(choices), ["node1/br0", "node2/br-lan", "node2/br0", "node2/br1", "node2/br2", "node10/br0"]);
  assert.deepEqual(bridgePorts(hosts[1], "br1"), ["bond0"]);
  assert.deepEqual(choices.map((c) => c.state), ["up", "up", "down", "up", "up", "up"]);
  assert.equal(choices[0].management, true);
  assert.equal(choices[1].management, false);
  assert.deepEqual(["docker0", "docker_gwbridge", "br-0123456789ab", "br-lan", "br-0123456789abc", "br0", ""].map(isDockerBridge),
    [true, true, true, false, false, false, false]);
  assert.ok(choices.every((c) => !c.locked && !c.note));
  assert.deepEqual(bridgeChoices([host(1, [nic("br0", "bridge")])], [], [], []), []);
}

// Locked rows say why, and a network being edited does not block itself.
{
  const hosts = [host(1, lan("eno1")), host(2, [...lan("eno1"), nic("eno2", "physical", { master: "br1" }), nic("br1", "bridge")]), host(3, lan("eno1"), { connection: "stale" })];
  const networks = [shared([row("h1"), row("h2")])];
  const vms = [1, 2].map((n) => ({ id: `vm${n}`, host_id: "h2", spec: { nics: [{ network_id: "n1" }] } }));
  const notes = (choices) => choices.map((c) => [c.note, c.locked]);
  assert.deepEqual(notes(bridgeChoices(hosts, networks, vms, [])), [
    ["Already in VLAN1", true], ["Already in VLAN1", true], ["", false], ["Host is not reporting", true],
  ]);
  assert.deepEqual(notes(bridgeChoices(hosts, networks, vms, networks[0].bridges, networks[0])), [
    ["", false], ["2 VMs use it", true], ["2 VMs use br0", true], ["Host is not reporting", true],
  ]);
  assert.equal(bridgeChoices(hosts, networks, vms.slice(1), networks[0].bridges, networks[0])[1].note, "1 VM uses it");
  assert.equal(bridgeChoices(hosts, [shared([row("h1")], { status: "failed" })], [], [])[0].note, "");
  // A host's old report is not shown as its current link state.
  assert.equal(bridgeChoices(hosts, [], [], [])[3].state, "");
  // A silent host can be left out and put back, but not moved to another bridge, and not while VMs use it.
  const quiet = [host(1, lan("eno1")), host(2, [...lan("eno1"), nic("eno2", "physical", { master: "br1" }), nic("br1", "bridge")], { connection: "stale" })];
  const out = toggleBridge(networks[0].bridges, row("h2"));
  for (const ticked of [networks[0].bridges, out]) {
    assert.deepEqual(notes(bridgeChoices(quiet, networks, [], ticked, networks[0])), [
      ["", false], ["Host is not reporting", false], ["Host is not reporting", true],
    ]);
  }
  assert.deepEqual(notes(bridgeChoices(quiet, networks, vms, networks[0].bridges, networks[0])).slice(1), [
    ["Host is not reporting · 2 VMs use it", true], ["Host is not reporting · 2 VMs use br0", true],
  ]);
  // A row ticked before its host went quiet can be taken back.
  assert.equal(bridgeChoices(hosts, [], [], [row("h3")])[3].locked, false);
}

// Ticked rows the inventory no longer has stay listed and go back to Core unchanged.
{
  const hosts = [host(1, lan("eno1")), host(2, [nic("eno1")]), host(3, [], { connection: "stale" })];
  const edited = shared([row("h1"), row("h2", "lan0"), row("h3", "lan1"), row("gone", "br9")]);
  const choices = bridgeChoices(hosts, [edited], [], edited.bridges, edited);
  assert.deepEqual(choices.map((c) => [c.hostname, c.bridge, c.note, c.locked]), [
    ["gone", "br9", "Host is not reporting", false],
    ["node1", "br0", "", false],
    ["node2", "lan0", "Not found on this host", false],
    ["node3", "lan1", "Host is not reporting", false],
  ]);
  const saved = { name: edited.name, bridges: edited.bridges, body: { cluster_id: "c", expected_generation: 2 } };
  const changed = sharedNetworkChanges(saved, "VLAN1", toggleBridge(edited.bridges, row("h1")));
  assert.deepEqual(changed.bridges, [row("gone", "br9"), row("h2", "lan0"), row("h3", "lan1")]);
  // Unticking a missing bridge leaves its row there to tick again.
  assert.equal(bridgeChoices(hosts, [edited], [], toggleBridge(edited.bridges, row("h2", "lan0")), edited).length, 4);
}

// Search takes host, bridge or NIC, and more than one word.
{
  const [a, b] = bridgeChoices([host(1, lan("eno1")), host(12, lan("enp3s0"))], [], [], []);
  const hits = (query) => names([a, b].filter((c) => bridgeMatches(c, query)));
  assert.equal(hits("").length, 2);
  assert.deepEqual(hits("NODE12"), ["node12/br0"]);
  assert.deepEqual(hits("eno1"), ["node1/br0"]);
  assert.deepEqual(hits("br0 enp"), ["node12/br0"]);
  assert.deepEqual(hits("br0 on eno1"), ["node1/br0"]);
  assert.deepEqual(hits("node9"), []);
}

// One bridge per host.
assert.deepEqual(toggleBridge([row("h1"), row("h2")], row("h2", "br1")), [row("h1"), row("h2", "br1")]);
assert.deepEqual(toggleBridge([row("h1"), row("h2")], row("h2")), [row("h1")]);

{
  const hosts = Array.from({ length: 20 }, (_, i) => host(20 - i, []));
  const pick = (...n) => n.map((i) => row(`h${i}`));
  assert.equal(leftOutText(hosts, []), "");
  assert.equal(leftOutText(hosts, pick(...Array.from({ length: 20 }, (_, i) => i + 1))), "");
  assert.equal(leftOutText(hosts.slice(18), pick(1)), "VMs on this network can't move to node2.");
  assert.equal(leftOutText(hosts.slice(16), pick(1)), "VMs on this network can't move to node2, node3 or node4.");
  assert.equal(leftOutText(hosts, pick(1)), "VMs on this network can't move to node2, node3, node4 and 16 more hosts.");
}

// Requests: the tick order does not matter, and an edit carries only what changed.
{
  assert.deepEqual(sharedNetworkBody(" VLAN1 ", "c", "h1", [row("h2"), row("h1")]), {
    name: "VLAN1", host_id: "h1", cluster_id: "c", kind: "shared", bridges: [row("h1"), row("h2")],
  });
  const body = { cluster_id: "c", expected_generation: 3 };
  const saved = { name: "VLAN1", bridges: [row("h2"), row("h1")], body };
  assert.equal(sharedNetworkChanges(saved, "VLAN1 ", [row("h1"), row("h2")]), null);
  assert.deepEqual(sharedNetworkChanges(saved, "LAN", [row("h1"), row("h2")]), { ...body, name: "LAN" });
  assert.deepEqual(sharedNetworkChanges(saved, "VLAN1", [row("h1")]), { ...body, bridges: [row("h1")] });
}

// A VM can use the network only on an included host whose bridge was checked at this generation.
{
  const hosts = [1, 2, 3, 4].map((n) => host(n, []));
  const access = (host_id, extra = {}) => ({ network_id: "n1", host_id, generation: 2, bridge: "br0", uplink_present: true, observed_at: new Date().toISOString(), ...extra });
  const n = shared([row("h2"), row("h3"), row("h4")], {
    member_access: [access("h1"), access("h2"), access("h3", { error: "br0 can't reach the other hosts." }), access("h4", { generation: 1 })],
  });
  assert.deepEqual(["h1", "h2", "h3", "h4", "h5"].filter((h) => networkUsable(n, h, hosts)), ["h2"]);
  assert.equal(networkUsable({ ...n, member_access: undefined }, "h2", hosts), false);
  assert.equal(describeNetwork(n), "Shared network");
}

// Hosts left out are neutral and not counted. The master needs its own access row like any other host.
{
  const { networkHealthSummary, networkHostAccess, networkSubtitle } = await bundleExports(
    `export { networkHealthSummary, networkHostAccess, networkSubtitle } from "./controller-ui/pages/networks/NetworkModals";`, "shared-network-health");
  const hosts = [host(1, []), host(2, []), host(3, []), host(4, [], { connection: "stale" })];
  const access = (host_id, error) => ({ network_id: "n1", host_id, generation: 2, bridge: "br0", uplink_present: true, observed_at: new Date().toISOString(), error });
  const labels = (n) => networkHostAccess(n, hosts).map((a) => a.label);
  const ready = shared([row("h2"), row("h3")], { member_access: [access("h2"), access("h3")] });
  assert.deepEqual(labels(ready), ["Not included", "Accessible", "Accessible", "Not included"]);
  const summaryOnly = { ...ready, bridges: undefined, member_access: undefined };
  assert.deepEqual(labels(summaryOnly), hosts.map(() => "Unknown"));
  assert.equal(networkHealthSummary(summaryOnly, hosts).label, "Unknown");
  assert.equal(networkSubtitle(summaryOnly, hosts), "Shared network");
  const health = networkHealthSummary(ready, hosts);
  assert.deepEqual([health.label, health.readyCount, health.totalCount], ["Healthy", 2, 2]);
  // Even when the master is left out, the current check must come from a reporting master.
  const memberOnly = shared([row("h2")], { member_access: [access("h2")] });
  const unknown = (network, reportingHosts) => {
    assert.equal(networkUsable(network, "h2", reportingHosts), false);
    assert.equal(networkHostAccess(network, reportingHosts).find(a => a.host.id === "h2").label, "Unknown");
    assert.equal(networkHealthSummary(network, reportingHosts).readyCount, 0);
  };
  for (const id of ["h1", "h2"]) {
    unknown(memberOnly, hosts.map(h => h.id === id ? { ...h, connection: "stale" } : h));
    unknown(memberOnly, hosts.map(h => h.id === id ? { ...h, revoked: true } : h));
  }
  unknown(memberOnly, hosts.slice(1));
  const expired = new Date(Date.now() - 61_000).toISOString();
  for (const patch of [{ observed_at: expired }, { observed_at: expired, error: "old failure" },
    { observed_at: new Date(Date.now() + 60_000).toISOString() }, { observed_at: undefined },
    { observed_at: "invalid" }, { network_id: "other" }, { generation: 1 }, { bridge: "br9" }]) {
    unknown({ ...memberOnly, member_access: [{ ...access("h2"), ...patch }] }, hosts);
  }
  // A host waiting for its first check is pending, on shared and VLAN networks alike.
  const waiting = [access("h2"), { ...access("h3", "awaiting member reconciliation"), bridge: undefined, uplink_present: false, observed_at: undefined }];
  for (const n of [shared([row("h2"), row("h3")], { member_access: waiting }),
    { ...shared([]), kind: "vlan", uplink: "eno1", vlan: 5, member_access: waiting }]) {
    const access = networkHostAccess(n, hosts).find((a) => a.host.id === "h3");
    assert.deepEqual([access.label, access.statusKey, access.detail], ["Checking", "pending", "Waiting for a current check from this host."]);
    const summary = networkHealthSummary(n, hosts.slice(0, 3));
    assert.deepEqual([summary.tone, summary.statusKey, summary.error], ["neutral", "pending", ""]);
    assert.match(summary.label, /^Checking 1 of \d hosts$/);
    assert.equal(networkUsable(n, "h3", hosts), false);
  }
  const mixed = shared([row("h1"), row("h2"), row("h4")], { member_access: [access("h2", "br0 can't reach the other hosts.")] });
  assert.deepEqual(labels(mixed), ["Unknown", "Error", "Not included", "Unknown"]);
  assert.equal(networkHealthSummary(mixed, hosts).error, "node2: br0 can't reach the other hosts.");
}
