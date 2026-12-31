// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { bundleExports } from "./test-helpers.mjs";

const { cardSpecs, cardText, clusterCardFacts, cpuName, crestLayers, crestText, guestName, guestSpec, hostCells, PALETTES, paletteFor, shareTitle, wrap } =
  await bundleExports('export * from "./cluster-card-model.ts"; export * from "./cluster-crest.ts";', "cluster-card");

const GiB = 1024 ** 3;
const observed_at = new Date().toISOString();
const host = (id, hostname, inventory = {}, rest = {}) => ({
  id, cluster_id: "c-1", hostname, connection: "fresh", revoked: false,
  inventory: { observed_at, cpu_model: "AMD Ryzen 9 7950X 16-Core Processor", cpu_count: 32, memory_bytes: 128 * GiB, uptime_seconds: 86400 * 3, agent_version: "0.10.13", checks: [], ...inventory }, ...rest,
});
const vm = (id, host_id, state, os) => ({ id, name: id, host_id, cluster_id: "c-1", state, freshness: "fresh", detected_os: os ? { os, os_id: "", observed_at } : null });
const cluster = { id: "c-1", site_id: "s-1", name: "homelab", master_host_id: "h-2" };
const data = {
  hosts: [
    host("h-1", "atlas.example.test", { uptime_seconds: 86400 * 41 + 3600 * 5 }),
    host("h-2", "borg.example.test"),
    host("h-3", "cortex.example.test", { cpu_model: "Intel(R) Core(TM) i5-12500T CPU @ 2.50GHz", cpu_count: 12, memory_bytes: 64 * GiB }),
    host("x-1", "elsewhere", {}, { cluster_id: "c-2" }),
  ],
  vms: [
    vm("vm-1", "h-1", "running", "Debian GNU/Linux 12 (bookworm)"), vm("vm-2", "h-1", "running", "Debian GNU/Linux 13 (trixie)"),
    vm("vm-3", "h-2", "running", "Microsoft Windows Server 2022 Datacenter"), vm("vm-4", "h-3", "running", "Ubuntu 24.04.1 LTS"), vm("vm-5", "h-3", "shut off"), vm("vm-6", "h-3", "shut off"), vm("vm-7", "h-3", "shut off"),
  ],
  // A shared store is registered once however many hosts use it; the last two must not be counted.
  storage: [
    { id: "s-1", cluster_id: "c-1", host_id: "h-1", access: { total_bytes: 4096 * GiB, available_bytes: GiB } },
    { id: "s-2", cluster_id: "c-1", host_id: "h-2", access: { total_bytes: 8192 * GiB, available_bytes: GiB }, member_access: [{ host_id: "h-1" }, { host_id: "h-3" }] },
    { id: "s-3", cluster_id: "c-1", host_id: "h-2", tombstone: true, access: { total_bytes: 8192 * GiB, available_bytes: GiB } },
    { id: "s-4", cluster_id: "c-2", host_id: "x-1", access: { total_bytes: 8192 * GiB, available_bytes: GiB } },
  ],
};
const report = { stale: false, applications: ["running", "running", "running", "running", "stopped"].map((state) => ({ state })) };
const facts = clusterCardFacts(cluster, data, false, report);
const specs = (f, names = true) => Object.fromEntries(cardSpecs(f, names));

assert.deepEqual(specs(facts), {
  Hosts: "borg, atlas, cortex",
  CPUs: "AMD Ryzen 9 7950X (2 hosts), Intel Core i5-12500T",
  Compute: "76 threads, 320 GiB memory",
  Storage: "12 TiB",
  Running: "4 VMs, 4 apps",
  Uptime: "41d 5h (atlas)",
  "Nex Core": "0.10.13",
});
assert.deepEqual(guestSpec(facts), [["Guests", "2 Debian, 1 Windows Server, 1 Ubuntu, +1 more"]]);
assert.deepEqual(facts.guests.at(-1), { name: "Other", logo: undefined, count: 3 }, "guests with no known system come last");
assert.equal(facts.hosts[0].id, "h-2", "the master is in the centre");

for (const unsure of [{ ...report, stale: true }, { ...report, unobserved: true }, { ...report, applications: [...report.applications, { state: "unknown" }] }])
  assert.equal(specs(clusterCardFacts(cluster, data, false, unsure)).Running, "4 VMs", "applications Core cannot vouch for are not counted");

// A host that stops reporting keeps its hardware, but nothing about it is claimed as current.
const down = clusterCardFacts(cluster, { ...data, hosts: data.hosts.map((h) => (h.id === "h-1" ? { ...h, connection: "stale" } : h)) }, false, undefined);
assert.deepEqual([specs(down).Compute, specs(down).Storage, specs(down).Running, specs(down).Uptime],
  ["76 threads, 320 GiB memory", "8.0 TiB", "2 VMs, 2 VMs unknown", "3d 0h (borg)"]);
assert.equal(down.healthy, false);
assert.deepEqual(down.hosts.map((h) => [h.id, h.fresh, h.running]), [["h-2", true, 1], ["h-1", false, 0], ["h-3", true, 1]]);

const lost = specs(clusterCardFacts(cluster, data, true, undefined));
assert.deepEqual([lost.Storage, lost.Running, lost.Uptime], ["Unknown", "0 VMs, 7 VMs unknown", "Unknown"], "nothing is current while the Controller is unreachable");
const bare = specs(clusterCardFacts(cluster, { hosts: [{ ...data.hosts[1], inventory: undefined }], vms: [], storage: [] }, false));
assert.deepEqual([bare.CPUs, bare.Compute, bare.Storage, bare.Uptime, bare["Nex Core"]], ["Unknown", "Unknown, unknown memory", "Unknown", "Unknown", "Unknown"]);

// A shared card may be public, so host names stay out of it until asked for.
for (const name of ["atlas", "borg", "cortex"]) {
  assert.ok(!cardText(facts, false).includes(name), `${name} is left out`);
  assert.ok(cardText(facts, true).includes(name));
}
assert.ok(!/example\.test|[ch]-\d/.test(cardText(facts, true)), "no domain or ID is ever shared");

// Core names a new cluster after its host, domain and all.
for (const name of ["borg.example.test cluster", "borg.example.test", "Borg cluster"]) {
  const unnamed = clusterCardFacts({ ...cluster, name }, data, false);
  assert.doesNotMatch(cardText(unnamed, false), /borg|example/i, `"${name}" is not shared`);
  assert.equal(shareTitle(unnamed, true), "borg cluster");
}
assert.equal(shareTitle(facts, false), "homelab", "a name the operator chose is shared");

// A revoked host is still a member: its seat is empty and the card does not say all is well.
const revoked = clusterCardFacts(cluster, { ...data, hosts: data.hosts.map((h) => (h.id === "h-2" ? { ...h, revoked: true, connection: "revoked" } : h)) }, false);
assert.deepEqual([revoked.hosts.length, revoked.hosts[0].id, revoked.hosts[0].fresh, revoked.healthy], [3, "h-2", false, false]);

for (const [model, name] of [
  ["AMD EPYC 7302P 16-Core Processor", "AMD EPYC 7302P"],
  ["12th Gen Intel(R) Core(TM) i7-12700", "Intel Core i7-12700"],
  ["Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz", "Intel Xeon E5-2680 v4"],
  ["Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz", "Intel Xeon Gold 6130"],
  ["Intel(R) N100", "Intel N100"],
  ["AMD Ryzen 7 5825U with Radeon Graphics", "AMD Ryzen 7 5825U"],
  ["AMD RYZEN AI MAX+ 395 w/ Radeon 8060S", "AMD RYZEN AI MAX+ 395"],
  ["AMD Ryzen Threadripper PRO 5975WX 32-Cores", "AMD Ryzen Threadripper PRO 5975WX"],
  ["AMD FX(tm)-8350 Eight-Core Processor", "AMD FX-8350"],
  ["QEMU Virtual CPU version 2.5+", "QEMU Virtual CPU version 2.5+"],
  ["", ""],
]) assert.equal(cpuName(model), name);
for (const [os, name] of [["Fedora Linux 41 (Server Edition)", "Fedora Linux"], ["Red Hat Enterprise Linux 9.4 (Plow)", "Red Hat Enterprise Linux"], ["SUSE Linux Enterprise Server 15 SP5", "SUSE Linux Enterprise Server"], ["Debian GNU/Linux trixie/sid", "Debian"], ["Linux Mint 22", "Linux Mint"], ["Arch Linux", "Arch Linux"], ["Alpine Linux v3.20", "Alpine Linux"], ["FreeBSD 14.1-RELEASE", "FreeBSD"], ["Pop!_OS 22.04 LTS", "Pop!_OS"]])
  assert.equal(guestName(vm("v", "h-1", "running", os)), name);
assert.equal(guestName({ spec: { guest_os: "windows" } }), "Windows");
assert.equal(guestName({}), "Other");
assert.deepEqual(wrap("one, two, three", 9), ["one, two,", "three"]);

// Test vectors: every front end must draw the same crest for the same cluster.
assert.deepEqual(["c-1", "c-2", "7f0c2f5e-1111-4222-8333-444455556666"].map((id) => PALETTES.indexOf(paletteFor(id))), [4, 5, 5]);
assert.deepEqual(hostCells(4, "c-1"), [[0, 0], [1, -1], [0, 1], [-1, 0]]);
assert.deepEqual(crestText("c-1", facts.hosts), ["  ⬡ ⬡ ⬡", " ⬡ ⬡ ⬢ ⬡", "⬡ ⬡ ⬢ ⬡ ⬡", " ⬡ ⬢ ⬡ ⬡", "  ⬡ ⬡ ⬡"]);

for (const count of [1, 2, 7, 8, 40, 120]) {
  const hosts = Array.from({ length: count }, (_, i) => ({ id: `n-${i}`, running: i, fresh: i % 5 !== 1 }));
  assert.equal(new Set(hostCells(count, "c-1").map(String)).size, count, `${count} hosts each have their own seat`);
  const points = crestLayers("c-1", hosts).flatMap((layer) => layer.shapes).flatMap((shape) => shape.points);
  assert.ok(points.every(([x, y]) => Math.abs(x) <= 100 && Math.abs(y) <= 100), `${count} hosts fit the crest`);
}
const gem = (running) => crestLayers("c-1", [{ id: "h", running, fresh: true }]).at(-1).shapes.map((shape) => shape.fill).join();
assert.notEqual(gem(0), gem(1), "a running VM lights a facet");
assert.equal(gem(24), gem(200), "a full gem stays full");

const luminance = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
  .map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)).reduce((sum, c, i) => sum + c * [0.2126, 0.7152, 0.0722][i], 0);
const contrast = (a, b) => { const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x); return (hi + 0.05) / (lo + 0.05); };
for (const { ground, raised, metal, ink, muted, gems } of PALETTES)
  for (const [text, behind] of [[ink, ground], [muted, ground], [gems[1], ground], [ink, raised], [ground, metal]])
    assert.ok(contrast(text, behind) >= 4.5, `${text} on ${behind} is readable`);

console.log("cluster card tests passed");
