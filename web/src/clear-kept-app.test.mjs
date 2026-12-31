// SPDX-License-Identifier: AGPL-3.0-only
import assert from "node:assert/strict";
import React from "react";
import { bundleTestModule } from "./test-helpers.mjs";
import { mountUI } from "./ui-state-test-helpers.mjs";

const { ClearKeptAppModal } = await import(
  bundleTestModule(
    new URL("./controller-ui/pages/apps/ClearKeptAppModal.tsx", import.meta.url),
    "clear-kept-app-modal",
    true,
  ),
);

const ModalUnderTest = (props) => {
  const el = ClearKeptAppModal(props);
  return el.type(el.props);
};

const findNode = (ui, pred) => ui.nodes().find(pred);
const submitButton = (ui) => findNode(ui, (n) => n.props?.type === "submit");
const checkbox = (ui) =>
  findNode(ui, (n) => n.props?.label === "Also permanently delete Nex-created application data folders");
const confirmInput = (ui) =>
  findNode(ui, (n) => typeof n.props?.["aria-label"] === "string" && n.props["aria-label"].startsWith("Type "));
const formNode = (ui) => findNode(ui, (n) => n.type === "form");
const alertNode = (ui) => findNode(ui, (n) => n.props?.role === "alert");

const target = {
  clusterID: "cluster-1",
  clusterName: "Example Cluster",
  removedAt: "2026-12-28T10:17:11.123456789Z",
  application: {
    id: "app-kept-1",
    settings: { name: "notes-app", copies: 1 },
  },
};

// Clearing the list entry keeps data by default and needs no typed confirmation.
{
  const calls = [];
  const notices = [];
  let soonCalls = 0;
  let closed = 0;
  const ctx = {
    api: async (path, method, body) => {
      calls.push({ path, method, body });
      return { operation: { id: "op-clear-1" } };
    },
    apps: { soon: () => { soonCalls++; } },
  };
  const ui = mountUI(ModalUnderTest, {
    target,
    ctx,
    onClose: () => { closed++; },
    onNotify: (msg, opts) => notices.push({ msg, opts }),
  });
  assert.equal(confirmInput(ui), undefined, "no typed confirmation input when delete_data is false");
  assert.equal(submitButton(ui).props.disabled, false, "one-click clear is enabled by default");
  assert.equal(submitButton(ui).props.children, "Clear from list");

  await formNode(ui).props.onSubmit({ preventDefault() {} });
  await ui.settle();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].path, "clusters/cluster-1/apps/app-kept-1");
  assert.equal(calls[0].method, "DELETE");
  assert.equal(calls[0].body.expected_removed_at, target.removedAt);
  assert.equal(calls[0].body.delete_data, false);
  assert.equal("confirmation" in calls[0].body, false);
  assert.ok(calls[0].body.request_id, "carries a request_id");
  assert.equal(soonCalls, 1);
  assert.equal(closed, 1);
  assert.equal(notices.length, 1);
  assert.equal(notices[0].opts.operationID, "op-clear-1");
}

// Deleting data requires the exact app name in the request, including on retry.
{
  const calls = [];
  let closed = 0;
  let failOnce = true;
  const ctx = {
    api: async (path, method, body) => {
      calls.push({ path, method, body });
      if (failOnce) {
        failOnce = false;
        throw new Error("the cluster master is not reporting now");
      }
      return { operation: { id: "op-purge-1" } };
    },
    apps: { soon: () => {} },
  };
  const ui = mountUI(ModalUnderTest, {
    target,
    ctx,
    onClose: () => { closed++; },
    onNotify: () => {},
  });

  checkbox(ui).props.onChange({ currentTarget: { checked: true } });
  ui.flush();
  assert.ok(confirmInput(ui), "typed confirmation input appears when delete_data is checked");
  assert.equal(submitButton(ui).props.children, "Clear & delete data");
  assert.equal(submitButton(ui).props.disabled, true, "disabled until app name matches");

  confirmInput(ui).props.onChange({ currentTarget: { value: "wrong-name" } });
  ui.flush();
  assert.equal(submitButton(ui).props.disabled, true, "stays disabled on wrong name");

  confirmInput(ui).props.onChange({ currentTarget: { value: "notes-app" } });
  ui.flush();
  assert.equal(submitButton(ui).props.disabled, false, "enabled when app name matches");

  // First attempt fails: error is shown, modal stays open, request_id is retained for retry.
  await formNode(ui).props.onSubmit({ preventDefault() {} });
  await ui.settle();
  assert.equal(closed, 0);
  assert.match(String(alertNode(ui)?.props.children), /not reporting/);

  // Retry succeeds and reuses the same request_id.
  await formNode(ui).props.onSubmit({ preventDefault() {} });
  await ui.settle();
  assert.equal(calls.length, 2);
  assert.equal(calls[0].body.expected_removed_at, target.removedAt);
  assert.equal(calls[0].body.delete_data, true);
  assert.equal(calls[0].body.confirmation, "notes-app");
  assert.equal(calls[1].body.request_id, calls[0].body.request_id, "retry reuses request_id");
  assert.equal(closed, 1);

  // Unchecking delete_data resets typed input and re-enables one-click clear.
  const ui2 = mountUI(ModalUnderTest, {
    target,
    ctx,
    onClose: () => {},
    onNotify: () => {},
  });
  checkbox(ui2).props.onChange({ currentTarget: { checked: true } });
  ui2.flush();
  confirmInput(ui2).props.onChange({ currentTarget: { value: "partial" } });
  ui2.flush();
  checkbox(ui2).props.onChange({ currentTarget: { checked: false } });
  ui2.flush();
  assert.equal(confirmInput(ui2), undefined);
  assert.equal(submitButton(ui2).props.disabled, false);
}

// Block duplicate submissions immediately and ignore late replies after a target change or close.
// The dialog names the cluster and keeps its title while closing.
{
  let resolveFirst;
  const calls = [];
  const notices = [];
  let closed = 0;
  let soonCalls = 0;
  const ctx = {
    api: (path, method, body) => {
      calls.push({ path, method, body });
      return new Promise((resolve) => {
        resolveFirst = resolve;
      });
    },
    apps: { soon: () => { soonCalls++; } },
  };
  let setTarget;
  const ui = mountUI(() => {
    const [cur, setCur] = React.useState(target);
    setTarget = setCur;
    return ModalUnderTest({
      target: cur,
      ctx,
      onClose: () => { closed++; },
      onNotify: (msg, opts) => notices.push({ msg, opts }),
    });
  }, {});

  // clusterName appears in description.
  assert.ok(
    ui.nodes().some((n) => typeof n.props?.children === "string" && n.props.children.includes("Example Cluster")),
    "description includes clusterName",
  );

  // Two synchronous submits only fire one API call.
  const p1 = formNode(ui).props.onSubmit({ preventDefault() {} });
  const p2 = formNode(ui).props.onSubmit({ preventDefault() {} });
  assert.equal(calls.length, 1, "concurrent double-submit only sends once");

  // Close target while request is in flight: title stays stable during close animation,
  // and stale response does not trigger onNotify/onClose/soon.
  setTarget(null);
  ui.flush();
  const modal = findNode(ui, (n) => n.props?.opened === false && typeof n.props?.title === "string");
  assert.equal(modal?.props.title, "Clear notes-app?", "title stays stable during close animation");

  resolveFirst({ operation: { id: "op-stale" } });
  await Promise.all([p1, p2]);
  await ui.settle();
  assert.equal(closed, 0, "stale response does not call onClose");
  assert.equal(notices.length, 0, "stale response does not call onNotify");
  assert.equal(soonCalls, 0, "stale response does not refresh apps");
  ui.unmount();
}

console.log("clear-kept-app tests passed");
