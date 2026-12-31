// SPDX-License-Identifier: AGPL-3.0-only
// The deploy wizard's request bodies, stable request identity and retry behavior after a lost answer.
// Run with: node src/local-deploy.test.mjs
import { bundleTestModule } from "./test-helpers.mjs";
import assert from "node:assert/strict";
import * as React from "react";

const { DeployView, gibToMib, mibToGib, initialDraft, buildDeployBody, nextAttempt } = await import(bundleTestModule(new URL("./local-deploy.tsx", import.meta.url), "local-deploy"));
const { createApi } = await import(bundleTestModule(new URL("./local-api.ts", import.meta.url), "local-deploy-api"));

assert.equal(gibToMib("4"), 4096);
assert.equal(gibToMib("6.5"), 6656);
assert.equal(mibToGib(4096), "4");
assert.equal(mibToGib(6656), "6.5");
assert.equal(mibToGib(gibToMib("2.25")), "2.25");

const host = { hostname: "h", host_id: "x", controller: "", bridge: "br0", storage_dir: "/var/lib/nex", defaults: { cpus: 2, memory_mib: 4096, disk_gib: 32 }, preflight: { ready: true, blockers: [], cpus: 2, memory_mib: 4096, disk_gib: 32 } };
const draft = initialDraft(host);
assert.equal(draft.bridge, "br0", "the only bridge is preselected");
assert.equal(draft.memory_gib, "4");
assert.equal(initialDraft({ ...host, bridge: "" }).bridge, "", "no bridge reported: the operator must choose");

const dhcp = buildDeployBody({ ...draft, address_cidr: "10.0.0.2/24", gateway: "10.0.0.1", dns: "10.0.0.1", admin_password: "pw", memory_gib: "6" });
assert.equal(dhcp.memory_mib, 6144);
assert.equal("memory_gib" in dhcp, false);
assert.deepEqual([dhcp.address_cidr, dhcp.gateway, dhcp.dns], ["", "", []], "DHCP drops static fields");
assert.equal(dhcp.cpus, 2);
assert.equal(dhcp.admin_password, "pw");

const fixed = buildDeployBody({ ...draft, network_mode: "static", address_cidr: "10.0.0.2/24", gateway: "10.0.0.1", dns: "10.0.0.1, 10.0.0.2  10.0.0.3" });
assert.deepEqual(fixed.dns, ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
assert.equal(fixed.address_cidr, "10.0.0.2/24");

let n = 0;
const mint = () => `id-${++n}`;
const first = nextAttempt(null, dhcp, mint);
assert.equal(nextAttempt(first, buildDeployBody({ ...draft, admin_password: "pw", memory_gib: "6" }), mint).id, first.id, "an identical body keeps its request_id");
assert.notEqual(nextAttempt(first, { ...dhcp, name: "other" }, mint).id, first.id, "a changed body gets a new request_id");

// Exercise the actual wizard and Button handlers with the repository's deterministic hook-dispatcher
// pattern. Fetch simulates an accepted deployment whose response body was truncated, not a Core refusal.
const internals = React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE;
function wizard(api, onSubmitted) {
  const slots = [], effects = [];
  let cursor = 0, currentSlots = slots, tree;
  let props = { api, host, stale: false, onCancel() {}, onSubmitted };
  const dispatcher = {
    useState(initial) {
      const i = cursor++, state = currentSlots;
      state[i] ??= { value: typeof initial === "function" ? initial() : initial };
      return [state[i].value, next => { state[i].value = typeof next === "function" ? next(state[i].value) : next; }];
    },
    useRef(initial) { const i = cursor++; return currentSlots[i] ??= { current: initial }; },
    useId() { return `deploy-test-${cursor++}`; },
    useCallback(fn) { cursor++; return fn; },
    useEffect(fn, deps) {
      const i = cursor++, state = currentSlots, previous = state[i];
      if (!previous || deps.some((value, index) => !Object.is(value, previous.deps[index]))) {
        effects.push(() => { previous?.cleanup?.(); state[i] = { deps, cleanup: fn() }; });
      }
    },
  };
  const invoke = (component, componentProps, state) => {
    cursor = 0; currentSlots = state;
    const previous = internals.H;
    internals.H = dispatcher;
    try { return component(componentProps); } finally { internals.H = previous; }
  };
  const render = () => {
    tree = invoke(DeployView, props, slots);
    effects.splice(0).forEach(fn => fn());
  };
  const nodes = value => Array.isArray(value) ? value.flatMap(nodes) : value?.props ? [value, ...nodes(value.props.children)] : [];
  const text = value => Array.isArray(value) ? value.map(text).join("") : value?.props ? text(value.props.children) : typeof value === "string" ? value : "";
  const button = label => {
    render();
    const component = nodes(tree).find(node => typeof node.type === "function" && text(node.props.children) === label);
    assert.ok(component, `${label} is visible`);
    const rendered = invoke(component.type, component.props, []);
    effects.splice(0).forEach(fn => fn());
    return nodes(rendered).find(node => node.type === "button");
  };
  render();
  return {
    button,
    update(over) { props = { ...props, ...over }; render(); },
    fill(label, value) {
      render();
      const field = nodes(tree).find(node => node.type === "label" && node.props.children[0] === label || typeof node.type === "function" && node.props.label === label);
      assert.ok(field, `${label} is visible`);
      const rendered = typeof field.type === "function" ? invoke(field.type, field.props, []) : field;
      nodes(rendered).find(node => node.type === "input").props.onChange({ target: { value, setCustomValidity() {} } });
      render();
    },
    async click(label) {
      const control = button(label);
      let prevented = false;
      control.props.onClick({ preventDefault() { prevented = true; }, currentTarget: null });
      if (!prevented && control.props.type === "submit") nodes(tree).find(node => node.type === "form").props.onSubmit({ preventDefault() {} });
      await new Promise(resolve => setImmediate(resolve));
      render();
    },
  };
}

const originalFetch = globalThis.fetch, originalWindow = globalThis.window;
globalThis.window = { setTimeout() { return 0; }, clearTimeout() {} };
const deployLabel = "Create VM & install Controller";
const accepted = { id: "accepted-deploy", vm_id: "controller-vm", kind: "deploy", status: "running", stage: "copying_disk" };
const noCapacity = { ...host, preflight: { ...host.preflight, ready: false, blockers: ["insufficient disk space"] } };
try {
  for (const edited of [false, true]) {
    const posts = [], submitted = [];
    globalThis.fetch = async (path, options) => {
      assert.equal(path, "/api/local/v1/deployments");
      assert.equal(options.method, "POST");
      posts.push(JSON.parse(options.body));
      return new Response(posts.length === 1 ? '{"id":' : JSON.stringify(accepted), { status: 202 });
    };
    const form = wizard(createApi(() => "csrf-test", () => assert.fail("unexpected sign-out")), op => submitted.push(op));
    form.update({ host: noCapacity });
    assert.equal(form.button("Review deployment").props["aria-disabled"], true, "a new deployment still needs preflight");
    form.update({ host });
    form.fill("VM name", "controller");
    form.fill("Controller administrator password", "test-password");
    await form.click("Review deployment");
    await form.click(deployLabel);
    assert.equal(posts.length, 1);
    assert.deepEqual(submitted, [], "a truncated accepted answer is not a reported success");
    form.update({ host: noCapacity });

    if (edited) {
      await form.click("Back");
      form.fill("VM name", "controller-edited");
      assert.equal(form.button("Review deployment").props["aria-disabled"], true, "edited settings need new-deployment capacity");
      await form.click("Review deployment");
      assert.equal(posts.length, 1, "editing cannot use the old attempted body's capacity exemption");
      form.update({ host });
      await form.click("Review deployment");
      form.update({ host: noCapacity });
      assert.equal(form.button(deployLabel).props["aria-disabled"], true);
      await form.click(deployLabel);
      assert.equal(posts.length, 1, "new settings stay blocked on the final step too");
      form.update({ host });
      await form.click(deployLabel);
      assert.notEqual(posts[1].request_id, posts[0].request_id, "new settings get a new request identity");
      assert.equal(posts[1].name, "controller-edited");
    } else {
      form.update({ stale: true });
      assert.equal(form.button(deployLabel).props["aria-disabled"], true, "stale observations still block an exact replay");
      await form.click(deployLabel);
      assert.equal(posts.length, 1, "stale safety prevents a second POST");
      form.update({ stale: false });
      assert.equal(form.button(deployLabel).props["aria-disabled"], undefined, "an exact attempted body bypasses only new-deployment blockers");
      await form.click(deployLabel);
      assert.deepEqual(posts[1], posts[0], "the entire request, including request_id, is replayed unchanged");
    }
    assert.equal(posts.length, 2);
    assert.deepEqual(submitted, [accepted], "the wizard follows the Core-reported operation");
  }
} finally {
  globalThis.fetch = originalFetch;
  if (originalWindow === undefined) delete globalThis.window; else globalThis.window = originalWindow;
}
console.log("local-deploy ok");
