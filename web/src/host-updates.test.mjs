// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { bundleTestModule } from "./test-helpers.mjs";

const {
  activeImageOperationLabel,
  computeImageActions,
  formatRelease,
  resolveTargetRelease,
  summarizeClusterUpdates,
} = await import(
  bundleTestModule(
    new URL("./controller-ui/pages/hosts/host-updates.ts", import.meta.url),
    "host-updates",
    false,
  )
);

function mkImage(overrides = {}) {
  return {
    booted: { label: "0.9.8-dev.121", sequence: 121, slot: "b" },
    phase: "committed",
    rollback_floor: 100,
    state_format: 1,
    ...overrides,
  };
}

// All hosts report the same newer release.
const allReady = summarizeClusterUpdates([
  { name: "node1", online: true, image: mkImage({ available: { label: "0.9.8-dev.122", sequence: 122 } }) },
  { name: "node2", online: true, image: mkImage({ available: { label: "0.9.8-dev.122", sequence: 122 } }) },
]);
assert.deepEqual(allReady.recommended, {
  sequence: 122,
  label: "0.9.8-dev.122",
  needsUpdateCount: 2,
});
assert.equal(formatRelease(allReady.recommended, false), "0.9.8-dev.122 (seq 122)");

// A host already on the target release can omit available without blocking the rollout.
const partialUpdated = summarizeClusterUpdates([
  { name: "node1", online: true, image: mkImage({ booted: { label: "0.9.8-dev.122", sequence: 122, slot: "a" } }) },
  { name: "node2", online: true, image: mkImage({ available: { label: "0.9.8-dev.122", sequence: 122 } }) },
]);
assert.deepEqual(partialUpdated.recommended, {
  sequence: 122,
  label: "0.9.8-dev.122",
  needsUpdateCount: 1,
});

// A partial check distinguishes unchecked online hosts from offline hosts.
const partialChecked = summarizeClusterUpdates([
  { name: "node1", online: true, image: mkImage({ available: { label: "0.9.8-dev.122", sequence: 122 } }) },
  { name: "node2", online: true, image: mkImage() },
  { name: "node3", online: false, image: mkImage() },
]);
assert.equal(partialChecked.recommended, undefined);
assert.deepEqual(partialChecked.partialCandidate, {
  sequence: 122,
  label: "0.9.8-dev.122",
  missingHostNames: ["node2"],
  offlineHostNames: ["node3"],
});

// A rollout recommendation requires a reported newer release.
const noNewer = summarizeClusterUpdates([
  {
    name: "node1",
    online: true,
    image: mkImage({ previous: { label: "0.9.8-dev.120", sequence: 120, slot: "a" } }),
  },
  { name: "node2", online: true, image: mkImage() },
]);
assert.equal(noNewer.recommended, undefined);
assert.equal(noNewer.partialCandidate, undefined);
// Previous-only release labels are not indexed as rollout targets.
assert.equal(resolveTargetRelease("0.9.8-dev.120", noNewer).sequence, 0);

// Automatic and manually entered rollout targets
assert.deepEqual(resolveTargetRelease("", allReady), {
  sequence: 122,
  label: "0.9.8-dev.122",
  source: "detected",
  error: "",
});
assert.deepEqual(resolveTargetRelease("0.9.8-dev.122", allReady), {
  sequence: 122,
  label: "0.9.8-dev.122",
  source: "manual",
  error: "",
});
assert.deepEqual(resolveTargetRelease("  0.9.8-DEV.122  ", allReady), {
  sequence: 122,
  label: "0.9.8-dev.122",
  source: "manual",
  error: "",
});
assert.deepEqual(resolveTargetRelease("0.9.8-dev.122 (seq 122)", allReady), {
  sequence: 122,
  label: "0.9.8-dev.122",
  source: "manual",
  error: "",
});
assert.deepEqual(resolveTargetRelease("seq 125", allReady), {
  sequence: 125,
  label: "",
  source: "manual",
  error: "",
});
assert.deepEqual(resolveTargetRelease("122", allReady), {
  sequence: 122,
  label: "0.9.8-dev.122",
  source: "manual",
  error: "",
});
const unknownVer = resolveTargetRelease("0.9.8-dev.999", allReady);
assert.equal(unknownVer.sequence, 0);
assert.match(unknownVer.error, /Check all hosts/);
const zeroSeq = resolveTargetRelease("0", allReady);
assert.equal(zeroSeq.sequence, 0);
assert.match(zeroSeq.error, /1 or higher/);
const hugeSeq = resolveTargetRelease("99999999999999999999", allReady);
assert.equal(hugeSeq.sequence, 0);
assert.match(hugeSeq.error, /out of range/);

// Image actions and labels by operation state
const availActions = computeImageActions(
  mkImage({ available: { label: "0.9.8-dev.122", sequence: 122 } }),
  "fresh",
);
assert.equal(availActions.check.enabled, true);
assert.equal(availActions.apply.enabled, true);
assert.equal(availActions.activate.enabled, false);
assert.equal(availActions.cancel.enabled, false);

const stagedImg = mkImage({
  phase: "staged",
  staged: { label: "0.9.8-dev.122", sequence: 122, slot: "a" },
});
const stagedActions = computeImageActions(stagedImg, "fresh");
assert.equal(stagedActions.activate.enabled, true);
assert.equal(stagedActions.cancel.enabled, true);
assert.equal(activeImageOperationLabel(stagedImg), "");

const downloadingImg = mkImage({
  phase: "downloading",
  operation: {
    id: "op-1",
    kind: "apply",
    phase: "downloading",
    started_at: "2026-12-04T00:00:00Z",
  },
});
assert.equal(activeImageOperationLabel(downloadingImg), "Downloading");
const dlActions = computeImageActions(downloadingImg, "fresh");
assert.equal(dlActions.check.enabled, false);
assert.equal(dlActions.apply.enabled, false);
assert.equal(dlActions.cancel.enabled, true);

const staleActions = computeImageActions(stagedImg, "stale");
assert.equal(staleActions.check.enabled, false);
assert.equal(staleActions.activate.enabled, false);
assert.equal(staleActions.cancel.enabled, false);

// The picker must preserve unknown channels returned by the API.
{
  const { ChannelPicker, channelLabel } = await import(bundleTestModule(new URL("./channel.ts", import.meta.url), "channel"));
  const render = props => renderToStaticMarkup(createElement(ChannelPicker, { disabled: false, apply: async () => {}, ...props }));

  const fresh = render({});
  assert.match(fresh, /<input type="radio" name="[^"]+" checked="" value="stable"\/><strong>Stable<\/strong>/);
  assert.match(fresh, /<input type="radio" name="[^"]+" value="dev"\/><strong>Development <span class="kind">Pre-release<\/span><\/strong>/);
  assert.match(fresh, /<button type="button" class="sm" disabled="">Change channel<\/button>/, "nothing to change yet");

  const custom = render({ current: "testing" });
  assert.match(custom, /checked="" value="testing"\/><strong>testing<\/strong>/);
  assert.match(custom, /name="[^"]+" value="stable"\/><strong>Stable<\/strong>/);

  const away = render({ current: "dev", disabled: true });
  assert.match(away, /<fieldset disabled="">/);
  assert.match(away, /<button type="button" class="sm" disabled="">/);

  assert.equal(channelLabel("dev"), "Development");
  assert.equal(channelLabel("stable"), "Stable");
  assert.equal(channelLabel("testing"), "testing");
  assert.equal(channelLabel(undefined), "-");
}

console.log("host-updates tests passed");
