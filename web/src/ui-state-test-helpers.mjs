// SPDX-License-Identifier: AGPL-3.0-only
import React from "react";

export function uiNodes(value) {
  if (Array.isArray(value)) return value.flatMap(uiNodes);
  if (!value?.props) return [];
  return [value, ...uiNodes(value.props.children), ...uiNodes(value.props.actions)];
}

export function mountUI(Component, props) {
  const internals = React.__CLIENT_INTERNALS_DO_NOT_USE_OR_WARN_USERS_THEY_CANNOT_UPGRADE;
  const slots = [], effects = [];
  let cursor = 0, tree, dirty = true;
  const dispatcher = {
    useState(initial) {
      const index = cursor++;
      slots[index] ??= { value: typeof initial === "function" ? initial() : initial };
      return [slots[index].value, next => {
        const value = typeof next === "function" ? next(slots[index].value) : next;
        if (!Object.is(value, slots[index].value)) { slots[index].value = value; dirty = true; }
      }];
    },
    useRef(initial) { const index = cursor++; return slots[index] ??= { current: initial }; },
    useId() { const index = cursor++; return (slots[index] ??= `:r${index}:`); },
    useMemo(factory, deps) {
      const index = cursor++, previous = slots[index];
      if (!previous || !deps || deps.some((value, offset) => !Object.is(value, previous.deps[offset]))) {
        slots[index] = { deps, value: factory() };
      }
      return slots[index].value;
    },
    useContext: context => context._currentValue,
    useEffect(effect, deps) {
      const index = cursor++, previous = slots[index];
      if (!previous || !deps || deps.some((value, offset) => !Object.is(value, previous.deps[offset]))) {
        effects.push(() => { previous?.cleanup?.(); slots[index] = { deps, cleanup: effect() }; });
      }
    },
    useCallback(callback, deps) { return dispatcher.useMemo(() => callback, deps); },
    useLayoutEffect(effect, deps) { return dispatcher.useEffect(effect, deps); },
  };
  function flush() {
    while (dirty) {
      cursor = 0; dirty = false;
      const previous = internals.H;
      internals.H = dispatcher;
      try { tree = Component(props); } finally { internals.H = previous; }
      effects.splice(0).forEach(effect => effect());
    }
    return tree;
  }
  flush();
  return {
    flush,
    nodes: () => uiNodes(tree),
    async settle() { for (let turn = 0; turn < 8; turn++) { await Promise.resolve(); flush(); } },
    unmount() { for (const slot of slots) slot?.cleanup?.(); },
  };
}
