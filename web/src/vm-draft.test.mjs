// SPDX-License-Identifier: AGPL-3.0-only
// The wizard reports a name another VM already has on the placement host, and a refused creation
// can be reopened with its entries. Run with: node src/vm-draft.test.mjs
import assert from "node:assert/strict";
import { bundleTestModule } from "./test-helpers.mjs";

const { draftCluster, dropSucceededDrafts, duplicateNameIssue, pendingVMCreate, rememberDraft, reopenDraft, submitVMCreate, takeDraft } = await import(bundleTestModule(new URL("./vm-draft.ts", import.meta.url), "vm-draft"));

const vms = [{ name: "web", host_id: "h1", status: "succeeded" }, { name: "gone", host_id: "h1", status: "failed" }, { name: "other", host_id: "h2" }];
assert.match(duplicateNameIssue("web", "h1", vms), /already uses this name/);
assert.equal(duplicateNameIssue("web", "h2", vms), "", "Core checks names per placement host");
assert.equal(duplicateNameIssue("Web", "h1", vms), "", "Core compares names exactly");
assert.equal(duplicateNameIssue("gone", "h1", vms), "", "a failed creation is not a VM");
assert.equal(duplicateNameIssue("web", "", vms), "", "no host chosen yet");

// A draft is kept per creation operation, so a later creation never replaces it.
const store = new Map();
globalThis.sessionStorage = { getItem: k => store.get(k) ?? null, setItem: (k, v) => store.set(k, v), removeItem: k => store.delete(k) };
rememberDraft("op-a", { name: "a", cluster_id: "A" });
rememberDraft("op-b", { name: "b", cluster_id: "A" });
assert.deepEqual(takeDraft("A"), {}, "a plain wizard open never prefills");
assert.equal(draftCluster("op-a"), "A", "the failed operation's own cluster, not the console scope");
assert.equal(draftCluster("op-other"), "", "no draft for an operation this tab did not submit");
reopenDraft("op-a");
assert.deepEqual(takeDraft("B"), {}, "another cluster's wizard leaves the draft alone");
assert.deepEqual(takeDraft("A"), { name: "a", cluster_id: "A" }, "reopens a's entries, not b's");
assert.deepEqual(takeDraft("A"), {}, "a taken draft is spent");
assert.equal(draftCluster("op-a"), "", "reopening spends the operation's draft");
// A creation that succeeded needs no draft; a failed or running one keeps it.
rememberDraft("op-c", { cluster_id: "A" });
dropSucceededDrafts([{ id: "op-b", status: "succeeded" }, { id: "op-c", status: "failed" }]);
assert.equal(draftCluster("op-b"), "");
assert.equal(draftCluster("op-c"), "A");

const payload = { cluster_id: "A", host_id: "host-a", name: "held", cpu: { count: 4 }, disks: [{ storage_id: "storage-a" }] };
const attempt = [];
const loseReply = async (path, method, body) => {
  attempt.push({ path, method, body });
  throw new Error("reply lost");
};
await assert.rejects(submitVMCreate(loseReply, "admin", "A", undefined, payload, () => {}), /reply lost/);
const held = pendingVMCreate("admin", "A");
assert.deepEqual(JSON.parse(held.payload), payload);
assert.equal(pendingVMCreate("other", "A"), undefined);
assert.equal(pendingVMCreate("admin", "B"), undefined);

await assert.rejects(submitVMCreate(loseReply, "admin", "A", undefined, payload, request => {
  assert.deepEqual(request, held);
}), /Review the saved creation request/);
assert.equal(attempt.length, 1, "an unseen pending request cannot be sent");
for (const status of [401, 403, 404]) {
  await assert.rejects(submitVMCreate(async () => { throw Object.assign(new Error("request unavailable"), { status }); },
    "admin", "A", held, {}, () => {}), /request unavailable/);
  assert.deepEqual(pendingVMCreate("admin", "A"), held, "a replay refused before resolution preserves the original request");
}
const response = { vm_id: "vm-held", operation: { id: "op-held" } };
await submitVMCreate(async (path, method, body) => {
  attempt.push({ path, method, body });
  return response;
}, "admin", "A", pendingVMCreate("admin", "A"), { ...payload, host_id: "host-b", cpu: { count: 2 } }, () => {});
assert.deepEqual(attempt[0], attempt[1], "reopening repeats the exact body and identity even when the current form differs");
assert.equal(pendingVMCreate("admin", "A"), undefined);
assert.equal(draftCluster("op-held", "other"), "");
assert.equal(draftCluster("op-held", "admin"), "A");
reopenDraft("op-held", "admin");
assert.deepEqual(takeDraft("A", "other"), {});
assert.deepEqual(takeDraft("B", "admin"), {});
assert.deepEqual(takeDraft("A", "admin"), payload);

const conflict = Object.assign(new Error("conflict"), { status: 409 });
const refuse = async (path, _method, body) => {
  if (path === "operations") return [{ request_id: pendingVMCreate("admin", "A").id }];
  throw conflict;
};
await assert.rejects(submitVMCreate(refuse, "admin", "A", undefined, payload, () => {}), /conflict/);
assert.ok(pendingVMCreate("admin", "A"), "a known request stays frozen after a conflict");
await assert.rejects(submitVMCreate(async path => {
  if (path === "operations") return [];
  throw conflict;
}, "admin", "A", pendingVMCreate("admin", "A"), {}, () => {}), /conflict/);
assert.equal(pendingVMCreate("admin", "A"), undefined, "a definite refusal allows editing and a new request");

// Disk cache modes in Create VM and VM edit: default, cluster capability gate, labels, and legacy payload omission.
{
  const m = await import(bundleTestModule(new URL("./vm-create-model.ts", import.meta.url), "vm-create-model"));
  const d = m.blankDraft();
  assert.equal(d.disks[0].cache, "none");
  assert.equal(m.withDisk(d, [], "Alpha").disks[1].cache, "none");

  assert.deepEqual(m.cacheNames, {
    none: "No cache (recommended)",
    directsync: "Direct sync",
    writethrough: "Write through",
    writeback: "Write back",
    unsafe: "Write back (unsafe)",
  });
  assert.equal(m.legacyCacheLabel, "Write back (before cache settings)");
  assert.equal(m.cacheLabel(""), m.legacyCacheLabel);
  assert.equal(m.cacheLabel(undefined), m.legacyCacheLabel);
  assert.equal(m.cacheLabel("unsafe"), "Write back (unsafe)");
  for (const mode of Object.keys(m.cacheNames)) {
    assert.ok(m.cacheHelp[mode], `help for ${mode}`);
    assert.ok(m.cacheTips[mode], `info tip for ${mode}`);
  }

  const draft = { ...m.blankDraft(), host_id: "a" };
  assert.equal(m.createPayload(draft, "cluster-a", true).disks[0].cache, "none");
}
console.log("vm-draft ok");
