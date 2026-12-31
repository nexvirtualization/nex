// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { bundleTestModule } from "./test-helpers.mjs";

const { describeImage, describeMount, parseComposePreview, shortenComposeValue } =
  await import(bundleTestModule(new URL("./compose-preview.ts", import.meta.url), "compose-preview"));

const load = (name) => readFileSync(new URL(`../tests/fixtures/compose-preview-${name}.yaml`, import.meta.url), "utf8");
const find = (rows, key) => rows.find((row) => row.key === key);
const tags = (row) => row.tags.map(({ label }) => label);
const text = (row) => row.value?.map(({ text }) => text).join("");
const mount = (source, target, label, tone = "neutral") => ({ source, target, tag: { label, tone } });

assert.deepEqual(describeMount("nex_config:/config"), mount("nex_config", "/config", "named · rw"));
assert.deepEqual(describeMount("/srv/storage/cache:/cache"), mount("cache", "/cache", "bind · rw"));
assert.deepEqual(describeMount("./nas/media:/media:ro,z"), mount("media", "/media", "bind · read-only", "success"));
assert.deepEqual(describeMount("nex_config:/config:ro"), mount("nex_config", "/config", "named · read-only", "success"));
assert.equal(describeMount("/cache"), null);
assert.equal(describeImage("jellyfin/jellyfin:latest").unpinned, true);
assert.deepEqual(describeImage("registry.example.test:5000/team/app"), {
  repository: "registry.example.test:5000/team/app", tag: "", digest: "", unpinned: true,
});
assert.equal(describeImage("registry.example.test:5000/team/app:stable").unpinned, false);
assert.equal(describeImage("team/app:latest@sha256:abcd").unpinned, false);
assert.equal(shortenComposeValue("CACHE-8fac9213f6d0dbcb"), "CACHE-8fac92…dbcb");
assert.equal(shortenComposeValue("b2838a1b-ef75-51b7-9e28-5e2e81be1d96"), "b2838a…1d96");
assert.equal(shortenComposeValue("nex-000000000000_jellyfin"), "nex-000000000000_jellyfin");

const preview = parseComposePreview(load("jellyfin"), (id) => id.startsWith("22222222-") ? "node1" : undefined);
assert.deepEqual([preview.services, preview.volumes, preview.networks], [1, 1, 3]);
const services = find(preview.rows, "services");
assert.deepEqual(tags(services), ["1 service"]);
const service = find(services.children, "nex-000000000000_jellyfin");
assert.deepEqual(tags(service), ["service"]);
const image = find(service.children, "image");
assert.deepEqual(image.value.map(({ text, chip }) => [text, chip]), [["jellyfin/jellyfin", undefined], [":latest", "warning"]]);
assert.deepEqual(tags(image), ["unpinned"]);
assert.equal(text(find(service.children, "user")), "1000:1000uid · gid");

const mounts = find(service.children, "volumes");
assert.deepEqual(tags(mounts), ["3 mounts"]);
assert.deepEqual(mounts.children.map(text), [
  "nex_config → /config", "CACHE-c2a690…ab3a → /cache", "MEDIA-5e4445…b226 → /media",
]);
assert.match(mounts.children[2].full, /^\/var\/lib\/nex\/apps\/binds\/.+:\/media:ro$/);

const deploy = find(service.children, "deploy");
assert.equal(text(find(deploy.children, "replicas")), "1");
assert.deepEqual(find(deploy.children, "restart_policy").children.map(text), ["any", "5s"]);
const placement = find(deploy.children, "placement.constraints");
assert.deepEqual(placement.tags, [{ label: "pinned · no failover", tone: "danger" }]);
assert.equal(text(placement.children[0]), "node.labels.nex.host == 222222…2222node1");
assert.equal(text(find(service.children, "dns").children[0]), "1.1.1.1");

const attachments = find(service.children, "networks");
assert.deepEqual(tags(attachments), ["3 attached"]);
assert.deepEqual(attachments.children.map((row) => [row.key, row.separator, text(row), row.children.length]), [
  ["default", "  alias  ", "jellyfin", 0],
  ["nex_apps", "  alias  ", "jellyfin", 0],
  ["nex_swarm_0", "  alias  ", "jellyfin", 0],
]);

const volumes = find(preview.rows, "volumes");
assert.equal(volumes.divider, true);
assert.deepEqual(tags(volumes), ["top-level"]);
assert.equal(volumes.children[0].separator, " → ");
assert.equal(text(volumes.children[0]), "nex-000000000000-config");
const networks = find(preview.rows, "networks");
const standard = find(networks.children, "default");
assert.deepEqual(standard.tags, [{ label: "encrypted", tone: "success" }]);
assert.equal(text(find(standard.children, "driver_opts.encrypted")), "true");
assert.deepEqual(tags(find(networks.children, "nex_apps")), ["external"]);
assert.equal(text(find(networks.children, "nex_apps")), "nex-apps");
assert.equal(text(find(networks.children, "nex_swarm_0")), "arrsuite-network");

const miniflux = parseComposePreview(load("miniflux"));
const feedService = miniflux.rows[0].children[0];
assert.equal(feedService.key, "nex-000000000000_miniflux");
const environment = find(feedService.children, "environment");
assert.equal(text(find(environment.children, "DATABASE_URL")), "********");
assert.equal(text(find(environment.children, "ADMIN_PASSWORD")), "********");
assert.equal(text(find(environment.children, "BASE_URL")), "https://feeds.example.test");

const generic = parseComposePreview(`
x-shared: &shared { image: example:stable, restart: always }
services:
  worker:
    <<: *shared
    deploy: { placement: { constraints: [node.labels.nex.host != h1] } }
    networks:
      first: { aliases: [a, b] }
      second: { aliases: [a], ipv4_address: 10.0.0.1 }
    volumes: [{ type: tmpfs, target: /scratch }]
    labels: { enabled: true, attempts: 90071992547409931 }
`);
const worker = generic.rows[0].children[0].children;
assert.equal(text(find(worker, "restart")), "always");
assert.deepEqual(tags(find(worker, "deploy.placement.constraints")), []);
assert.equal(text(find(find(worker, "networks").children, "first")), "a, b");
assert.equal(find(find(worker, "networks").children, "second").children.length, 2);
assert.equal(find(worker, "volumes").children[0].children.length, 2);
assert.equal(text(find(find(worker, "labels").children, "enabled")), "true");
assert.equal(find(find(worker, "labels").children, "attempts").full, "90071992547409931");
const unusualKeys = parseComposePreview(`x-extra: { 1: number, "1": string, "": empty }`).rows[0].children;
assert.deepEqual(unusualKeys.map((row) => [row.key, text(row)]), [["[1]", "number"], ["1", "string"], ['""', "empty"]]);
assert.equal(new Set(unusualKeys.map((row) => row.id)).size, 3);
const multiline = parseComposePreview("services: { worker: { command: \"echo one\\necho two\" } }").rows[0].children[0].children[0];
assert.equal(text(multiline), "echo one\\necho two");
assert.equal(multiline.full, "echo one\necho two");
assert.equal(parseComposePreview("services: [unfinished"), null);
assert.equal(parseComposePreview("x-cycle: &cycle { next: *cycle }"), null);
assert.equal(parseComposePreview("services: {}\n---\nservices: {}"), null);
assert.deepEqual(parseComposePreview("{}"), { rows: [], services: 0, volumes: 0, networks: 0 });

console.log("Compose preview: Core catalogue output, smart rows, generic YAML, and fallback passed");
