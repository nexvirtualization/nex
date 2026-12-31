// SPDX-License-Identifier: AGPL-3.0-only
// Renders the OpenAPI contract embedded in the page as a console-style reference.
'use strict';

const contract = JSON.parse(document.getElementById('contract').textContent);
const contractFile = document.getElementById('contract').dataset.file;
const METHODS = ['get', 'post', 'put', 'patch', 'delete'];
const SCHEME_LABELS = { AdminSession: 'Session', LocalSession: 'Session', BearerToken: 'API token', HostCertificate: 'Host certificate' };
const HIDDEN_PARAMS = new Set(['X-CSRF-Token']);

const esc = (text) => String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const LABELS = { vms: 'VMs', cpu: 'CPU', ha: 'HA', 'zfs-provision': 'ZFS provision', 'libvirt-tls': 'Libvirt TLS' };
const words = (name) => LABELS[name] || name.replace(/-/g, ' ').replace(/^./, (c) => c.toUpperCase());
const refName = (ref) => ref.split('/').pop();
const resolve = (schema) => (schema && schema.$ref ? contract.components.schemas[refName(schema.$ref)] || {} : schema || {});

// Group operations by the first path segment after the API prefix; when every
// path shares that segment (the peer API), group by the next one instead.
function segments(path) {
  return path.split('/').filter((part) => part && !['api', 'v1', 'local'].includes(part) && !part.startsWith('{'));
}
const operations = [];
for (const [path, item] of Object.entries(contract.paths)) {
  for (const method of METHODS) {
    if (item[method]) operations.push({ id: item[method].operationId, method, path, op: item[method], parts: segments(path) });
  }
}
const sharedFirst = new Set(operations.map((o) => o.parts[0])).size === 1;
const groups = new Map();
for (const o of operations) {
  // Unversioned routes (source, this reference, the contract) are one Reference group.
  o.group = (o.path.includes('/v1/') && (sharedFirst ? o.parts[1] : o.parts[0])) || 'reference';
  if (!groups.has(o.group)) groups.set(o.group, []);
  groups.get(o.group).push(o);
}
const byId = new Map(operations.map((o) => [o.id, o]));
const commands = contract['x-commands'] || {};

let expanded = new Set();
try { expanded = new Set(JSON.parse(localStorage.getItem('nex-api-tree') || '[]')); } catch { /* preference only */ }
const saveExpanded = () => { try { localStorage.setItem('nex-api-tree', JSON.stringify([...expanded])); } catch { /* preference only */ } };

const app = document.getElementById('app');
app.innerHTML = `
  <header class="top">
    <button class="menu-btn" id="menu" aria-label="Show operations" aria-expanded="false">☰</button>
    <a class="brand" href="#">Nex <span>·</span> API reference</a>
    <input id="q" type="search" placeholder="Search ${operations.length} operations" aria-label="Search operations">
    <a class="json" href="${esc(contractFile)}">OpenAPI JSON</a>
  </header>
  <div class="body">
    <nav class="tree" id="tree" aria-label="Operations"></nav>
    <main class="page" id="page"></main>
  </div>`;
app.className = 'app';
const tree = document.getElementById('tree');
const page = document.getElementById('page');
const search = document.getElementById('q');
let tab = 'overview';
let menuOpen = false;

const method = (m) => `<span class="m ${m}">${m === 'delete' ? 'DEL' : m.toUpperCase()}</span>`;
const methodLong = (m) => `<span class="m ${m}">${m.toUpperCase()}</span>`;
const pathHTML = (p) => esc(p).replace(/\{(\w+)\}/g, '<i>{$1}</i>');
const isAsync = (op) => '202' in op.responses;
const bodySchema = (op) => op.requestBody?.content?.['application/json']?.schema;
const takesRequestId = (op) => 'request_id' in (resolve(bodySchema(op)).properties || {});

function current() {
  let hash = location.hash.slice(1);
  try { hash = decodeURIComponent(hash); } catch { /* keep the raw hash */ }
  if (byId.has(hash)) return { kind: 'op', id: hash };
  if (hash.startsWith('schema-')) return { kind: 'schema', id: hash.slice(7) };
  if (hash.startsWith('command-')) return { kind: 'command', id: hash.slice(8) };
  if (hash === 'schemas' || hash === 'commands') return { kind: hash };
  if (hash.startsWith('group-')) return { kind: 'group', id: hash.slice(6) };
  return { kind: 'basics' };
}

function renderTree() {
  const q = search.value.trim().toLowerCase();
  const at = current();
  const match = (o) => !q || `${o.op.summary} ${o.path} ${o.id} ${(o.op['x-permissions'] || []).join(' ')}`.toLowerCase().includes(q);
  let html = `<button data-go="" aria-current="${at.kind === 'basics' ? 'page' : 'false'}"><span class="tw"></span>Basics</button>`;
  for (const [name, list] of groups) {
    const shown = list.filter(match);
    if (q && !shown.length) continue;
    const open = q || expanded.has(name) || (at.kind === 'op' && byId.get(at.id).group === name);
    html += `<button class="group" data-group="${esc(name)}" aria-expanded="${!!open}"><span class="tw">${open ? '▾' : '▸'}</span>${esc(words(name))}<span class="count">${list.length}</span></button>`;
    if (open) {
      html += shown.map((o) => `<button class="leaf" data-go="${esc(o.id)}" aria-current="${at.kind === 'op' && at.id === o.id ? 'page' : 'false'}">${method(o.method)}<span>${esc(o.op.summary)}</span></button>`).join('');
    }
  }
  if (q && !operations.some(match)) html += '<p class="empty">No operation matches.</p>';
  if (Object.keys(commands).length) html += `<button data-go="commands" aria-current="${at.kind === 'commands' || at.kind === 'command' ? 'page' : 'false'}"><span class="tw"></span>Core commands<span class="count">${Object.keys(commands).length}</span></button>`;
  html += `<button data-go="schemas" aria-current="${at.kind === 'schemas' || at.kind === 'schema' ? 'page' : 'false'}"><span class="tw"></span>Schemas<span class="count">${Object.keys(contract.components.schemas || {}).length}</span></button>`;
  tree.innerHTML = html;
}

function typeLabel(schema) {
  if (!schema) return '';
  if (schema.$ref) return `<a href="#schema-${esc(refName(schema.$ref))}">${esc(refName(schema.$ref))}</a>`;
  if (schema.type === 'array') return `${typeLabel(schema.items)}[]`;
  for (const key of ['oneOf', 'anyOf', 'allOf']) if (schema[key]) return schema[key].map(typeLabel).join(key === 'allOf' ? ' & ' : ' | ');
  if (schema.enum) return schema.enum.map((v) => esc(JSON.stringify(v))).join(' · ');
  return esc([].concat(schema.type || 'object').join(' | '));
}

function propertiesTable(schema) {
  const resolved = resolve(schema);
  const props = Object.entries(resolved.properties || {});
  if (!props.length) return schema?.$ref ? `<p>Body: ${typeLabel(schema)}</p>` : '';
  const required = new Set(resolved.required || []);
  return `<div class="scroll"><table><thead><tr><th>Field</th><th>Type</th><th>Description</th></tr></thead><tbody>${props.map(([name, prop]) =>
    `<tr><td class="name">${esc(name)}${required.has(name) ? '<span class="req">required</span>' : ''}</td><td class="type">${typeLabel(prop)}</td><td>${esc(prop.description || resolve(prop).description || '')}</td></tr>`).join('')}</tbody></table></div>`;
}

function sample(schema, depth = 0) {
  if (!schema || depth > 4) return null;
  if (schema.$ref) return sample(resolve(schema), depth + 1);
  if ('example' in schema) return schema.example;
  if ('const' in schema) return schema.const;
  if (schema.enum) return schema.enum[0];
  if (schema.allOf) return Object.assign({}, ...schema.allOf.map((s) => sample(s, depth + 1)));
  if (schema.oneOf || schema.anyOf) return sample((schema.oneOf || schema.anyOf)[0], depth + 1);
  const type = [].concat(schema.type || (schema.properties ? 'object' : 'string')).find((t) => t !== 'null');
  if (type === 'array') return [sample(schema.items, depth + 1)].filter((v) => v !== null);
  if (type === 'object') {
    const props = schema.properties || {};
    const keys = schema.required?.length ? schema.required : Object.keys(props);
    return Object.fromEntries(keys.filter((k) => props[k]).map((k) => [k, sample(props[k], depth + 1)]));
  }
  if (type === 'integer' || type === 'number') return schema.minimum ?? 0;
  if (type === 'boolean') return false;
  return schema.format === 'date-time' ? '2026-01-01T00:00:00Z' : 'string';
}

function jsonHTML(value, indent = 0) {
  const pad = '  '.repeat(indent);
  if (Array.isArray(value)) return value.length ? `[\n${value.map((v) => `${pad}  ${jsonHTML(v, indent + 1)}`).join(',\n')}\n${pad}]` : '[]';
  if (value && typeof value === 'object') {
    const entries = Object.entries(value);
    return entries.length ? `{\n${entries.map(([k, v]) => `${pad}  <span class="k">"${esc(k)}"</span>: ${jsonHTML(v, indent + 1)}`).join(',\n')}\n${pad}}` : '{}';
  }
  if (typeof value === 'string') return `<span class="s">${esc(JSON.stringify(value))}</span>`;
  return `<span class="n">${esc(JSON.stringify(value))}</span>`;
}

function curlText(o) {
  const origin = location.protocol.startsWith('http') ? location.origin : (contract.servers?.[0]?.url || 'https://controller.example.com').replace(/\/$/, '');
  const body = bodySchema(o.op);
  const query = (o.op.parameters || []).filter((p) => p.in === 'query' && p.required).map((p) => `${p.name}=…`).join('&');
  const lines = [`curl -X ${o.method.toUpperCase()} '${origin.startsWith('http') ? origin : ''}${o.path}${query ? `?${query}` : ''}'`];
  if ((o.op.security || []).some((s) => 'BearerToken' in s)) lines.push(`-H 'Authorization: Bearer $NEX_TOKEN'`);
  if (body) lines.push(`-H 'Content-Type: application/json'`, `-d '${JSON.stringify(sample(body)).replace(/'/g, "'\\''")}'`);
  return lines.join(' \\\n  ');
}

function codeBlock(title, html, copyKey) {
  return `<div class="codebar"><h2 class="sec">${title}</h2>${copyKey ? `<button class="copy" data-copy="${copyKey}">Copy</button>` : ''}</div><pre class="code">${html}</pre>`;
}

function renderOperation(o) {
  const op = o.op;
  const perms = op['x-permissions'] || [];
  const signIn = (op.security || []).flatMap(Object.keys).map((name) => SCHEME_LABELS[name] || words(name));
  const tabs = [['overview', 'Overview'], ['request', 'Request'], ['responses', 'Responses'], ['contract', 'Contract']];
  let body = '';
  if (tab === 'overview') {
    body = `<p class="lead">${esc(op.description)}</p>
      <dl class="facts">
        <div><dt>Runs</dt><dd>${isAsync(op) ? 'As an operation (202)' : 'Immediately'}</dd></div>
        <div><dt>Retry</dt><dd>${o.method === 'get' ? 'Always safe' : takesRequestId(op) ? 'Same request_id' : 'Check first'}</dd></div>
        <div><dt>Sign in</dt><dd>${esc(signIn.join(' or ') || 'Not required')}</dd></div>
        <div><dt>Permission</dt><dd>${perms.length ? `<span class="chips">${perms.map((p) => `<span class="chip">${esc(p)}</span>`).join('')}</span>` : '—'}</dd></div>
      </dl>
      ${codeBlock('Example request', `<span class="c"># ${esc(op.summary)}</span>\n${esc(curlText(o))}`, 'curl')}`;
  } else if (tab === 'request') {
    const params = (op.parameters || []).filter((p) => !HIDDEN_PARAMS.has(p.name));
    const body_ = bodySchema(op);
    body = params.length ? `<h2 class="sec">Parameters</h2><div class="scroll"><table><thead><tr><th>Name</th><th>In</th><th>Description</th></tr></thead><tbody>${params.map((p) =>
      `<tr><td class="name">${esc(p.name)}${p.required ? '<span class="req">required</span>' : ''}<div class="type">${typeLabel(p.schema)}</div></td><td class="type">${esc(p.in)}</td><td>${esc(p.description || '')}</td></tr>`).join('')}</tbody></table></div>` : '';
    if (body_) body += `<h2 class="sec">Body</h2>${propertiesTable(body_)}${codeBlock('Example body', jsonHTML(sample(body_)), 'body')}`;
    if (!body) body = '<p class="note">This operation takes no parameters.</p>';
  } else if (tab === 'responses') {
    const codes = Object.entries(op.responses).sort(([a], [b]) => a.localeCompare(b));
    body = `<div class="scroll"><table class="codes"><tbody>${codes.map(([code, r]) => {
      const schema = r.content && Object.values(r.content)[0]?.schema;
      return `<tr><td class="${code < '300' ? 'ok' : 'err'}">${esc(code)}</td><td>${esc(r.description || '')}${schema ? ` <span class="type">${typeLabel(schema)}</span>` : ''}</td></tr>`;
    }).join('')}</tbody></table></div>`;
    const success = codes.find(([code, r]) => code < '300' && r.content);
    if (success) {
      const schema = Object.values(success[1].content)[0].schema;
      body += codeBlock(`Example ${esc(success[0])} response`, jsonHTML(sample(schema)), 'response');
    }
  } else {
    body = codeBlock('Operation contract', jsonHTML(op), 'contract');
  }
  return `<div class="head">
      <div class="crumb">${esc(contract.info.title)} › <a href="#group-${esc(o.group)}">${esc(words(o.group))}</a></div>
      <div class="title">${methodLong(o.method)}<h1>${esc(op.summary)}</h1>
        <div class="actions"><button class="btn" id="actions" aria-haspopup="menu" aria-expanded="${menuOpen}">ACTIONS ▾</button>
          ${menuOpen ? `<div class="dropdown" role="menu"><button role="menuitem" data-copy="curl">Copy curl</button><button role="menuitem" data-copy="path">Copy path</button><button role="menuitem" data-copy="link">Copy link</button><a role="menuitem" href="${esc(contractFile)}">Open OpenAPI JSON</a></div>` : ''}
        </div>
      </div>
      <div class="path">${pathHTML(o.path)}</div>
      <div class="tabs" role="tablist">${tabs.map(([key, label]) => `<button role="tab" data-tab="${key}" aria-selected="${key === tab}">${label}</button>`).join('')}</div>
    </div>
    <div class="content">${body}</div>`;
}

function simpleHead(crumb, title) {
  return `<div class="head"><div class="crumb">${crumb}</div><div class="title"><h1>${title}</h1></div><div class="path"></div></div>`;
}

function renderBasics() {
  const schemes = Object.entries(contract.components.securitySchemes || {});
  return `${simpleHead('Basics', esc(contract.info.title))}
    <div class="content">
      <p class="lead">${esc(contract.info.description || '')}</p>
      <div class="stats"><div><b>${operations.length}</b><span>operations</span></div><div><b>${groups.size}</b><span>groups</span></div>
        <div><b>${Object.keys(contract.components.schemas || {}).length}</b><span>schemas</span></div><div><b>${esc(contract.info.version)}</b><span>contract version</span></div></div>
      <h2 class="sec">Groups</h2>
      <div class="cards">${[...groups].map(([name, list]) => `<button data-go="group-${esc(name)}"><b>${esc(words(name))}</b><span>${list.length} operation${list.length === 1 ? '' : 's'}</span></button>`).join('')}</div>
      <h2 class="sec">Sign in</h2>
      ${schemes.map(([name, s]) => `<div class="scheme"><b>${esc(SCHEME_LABELS[name] || words(name))}</b> <span class="type">${esc(name)}</span><p>${esc(s.description || '')}</p></div>`).join('')}
      <h2 class="sec">Errors</h2>
      <p>Errors return JSON <code>{"error": "…"}</code>. 401 means sign in again, 403 a missing permission, and 404 a resource that does not exist or is outside your scope.</p>
    </div>`;
}

function renderGroup(name) {
  const list = groups.get(name) || [];
  return `${simpleHead('<a href="#">Basics</a>', esc(words(name)))}
    <div class="content"><div class="scroll"><table><tbody>${list.map((o) =>
      `<tr><td>${methodLong(o.method)}</td><td><a href="#${esc(o.id)}">${esc(o.op.summary)}</a><div class="type">${pathHTML(o.path)}</div></td></tr>`).join('')}</tbody></table></div></div>`;
}

function renderSchemas() {
  return `${simpleHead('<a href="#">Basics</a>', 'Schemas')}
    <div class="content"><div class="cards">${Object.keys(contract.components.schemas || {}).sort().map((name) =>
      `<button data-go="schema-${esc(name)}"><b>${esc(name)}</b></button>`).join('')}</div></div>`;
}

function renderSchema(name) {
  const schema = contract.components.schemas?.[name];
  if (!schema) return renderSchemas();
  const usedBy = operations.filter((o) => JSON.stringify(o.op).includes(`"#/components/schemas/${name}"`));
  return `${simpleHead('<a href="#schemas">Schemas</a>', esc(name))}
    <div class="content">
      ${schema.description ? `<p class="lead">${esc(schema.description)}</p>` : ''}
      ${propertiesTable(schema) || `<p>Type: ${typeLabel(schema)}</p>`}
      ${usedBy.length ? `<h2 class="sec">Used by</h2><p>${usedBy.map((o) => `<a href="#${esc(o.id)}">${esc(o.op.summary)}</a>`).join(' · ')}</p>` : ''}
      ${codeBlock('Schema', jsonHTML(schema), '')}
    </div>`;
}

function renderCommands() {
  return `${simpleHead('<a href="#">Basics</a>', 'Core commands')}
    <div class="content"><p class="lead">Commands the Controller sends to a host's agent, and the results the agent reports.</p>
      <div class="cards">${Object.keys(commands).map((name) => `<button data-go="command-${esc(name)}"><b>${esc(name)}</b></button>`).join('')}</div></div>`;
}

function renderCommand(name) {
  const command = commands[name];
  if (!command) return renderCommands();
  return `${simpleHead('<a href="#commands">Core commands</a>', esc(name))}
    <div class="content">${command.semantics ? `<p class="lead">${esc(command.semantics)}</p>` : ''}${codeBlock('Command contract', jsonHTML(command), '')}</div>`;
}

function render() {
  const at = current();
  renderTree();
  page.innerHTML = at.kind === 'op' ? renderOperation(byId.get(at.id))
    : at.kind === 'schema' ? renderSchema(at.id)
    : at.kind === 'schemas' ? renderSchemas()
    : at.kind === 'command' ? renderCommand(at.id)
    : at.kind === 'commands' ? renderCommands()
    : at.kind === 'group' ? renderGroup(at.id)
    : renderBasics();
  document.title = `${at.kind === 'op' ? `${byId.get(at.id).op.summary} · ` : ''}${contract.info.title}`;
}

async function copy(button, key) {
  const at = current();
  const o = at.kind === 'op' ? byId.get(at.id) : null;
  const text = {
    curl: o && curlText(o),
    path: o && o.path,
    link: location.href,
    body: o && JSON.stringify(sample(bodySchema(o.op)), null, 2),
    response: button.closest('.content')?.querySelectorAll('pre.code')[0]?.textContent,
    contract: o && JSON.stringify(o.op, null, 2),
  }[key];
  if (!text) return;
  try { await navigator.clipboard.writeText(text); button.textContent = 'Copied'; } catch { button.textContent = 'Copy failed'; }
  setTimeout(() => { button.textContent = button.dataset.label || 'Copy'; }, 1400);
}

tree.addEventListener('click', (event) => {
  const group = event.target.closest('[data-group]');
  if (group) {
    const name = group.dataset.group;
    if (group.getAttribute('aria-expanded') === 'true') expanded.delete(name); else expanded.add(name);
    saveExpanded();
    if (expanded.has(name) && current().kind !== 'op') location.hash = `group-${name}`;
    renderTree();
    return;
  }
  const go = event.target.closest('[data-go]');
  if (go) { tab = 'overview'; app.classList.remove('nav-open'); if (location.hash.slice(1) === go.dataset.go) render(); else location.hash = go.dataset.go; }
});
page.addEventListener('click', (event) => {
  const go = event.target.closest('[data-go]');
  if (go) { location.hash = go.dataset.go; return; }
  const tabButton = event.target.closest('[data-tab]');
  if (tabButton) { tab = tabButton.dataset.tab; render(); page.querySelector(`[data-tab="${tab}"]`).focus(); return; }
  if (event.target.closest('#actions')) { menuOpen = !menuOpen; render(); (page.querySelector('.dropdown [role="menuitem"]') || page.querySelector('#actions')).focus(); return; }
  const copyButton = event.target.closest('[data-copy]');
  if (copyButton) {
    copyButton.dataset.label ||= copyButton.textContent;
    copy(copyButton, copyButton.dataset.copy);
    if (copyButton.closest('.dropdown')) setTimeout(() => { menuOpen = false; render(); }, 600);
    return;
  }
  if (menuOpen && !event.target.closest('.dropdown')) { menuOpen = false; render(); }
});
document.addEventListener('keydown', (event) => {
  if (event.key === 'Escape' && menuOpen) { menuOpen = false; render(); page.querySelector('#actions')?.focus(); }
  if (event.key === '/' && document.activeElement !== search) { event.preventDefault(); search.focus(); }
});
document.getElementById('menu').addEventListener('click', (event) => {
  const open = app.classList.toggle('nav-open');
  event.currentTarget.setAttribute('aria-expanded', String(open));
});
search.addEventListener('input', () => { if (search.value) app.classList.add('nav-open'); renderTree(); });
addEventListener('hashchange', () => { menuOpen = false; tab = 'overview'; render(); page.scrollTop = 0; });
render();
