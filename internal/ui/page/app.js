"use strict";

// The link leaves the tab's token in the address. It moves to this tab's own
// storage, which other ports on this computer cannot read.
if (location.hash.length > 1) {
  sessionStorage.setItem("token", location.hash.slice(1));
  history.replaceState(null, "", "/");
}

const $ = (id) => document.getElementById(id);
const words = { none: "No access", read: "Reader", write: "Writer" };
let hub = null; // the last overview
let place = { address: "" };

// h builds an element. Text always goes in as text, never as markup.
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k in el && k !== "list") el[k] = v;
    else el.setAttribute(k, v);
  }
  el.append(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}

async function api(action, body = {}) {
  let res;
  try {
    res = await fetch("/api/" + action, {
      method: "POST",
      headers: { "Content-Type": "application/json", "Hub-Page-Token": sessionStorage.getItem("token") || "" },
      body: JSON.stringify(body),
    });
  } catch {
    const e = new Error("No answer. Reload the page. If that fails too, it has closed: run hubctl ui again.");
    e.unsure = action === "do";
    throw e;
  }
  const data = await res.json().catch(() => ({ error: "The answer does not parse." }));
  if (!res.ok || data.error) {
    const e = new Error(data.error || "The hub refused.");
    e.unsure = data.unsure;
    throw e;
  }
  return data;
}

function notice(text, bad) {
  $("notice").textContent = text;
  $("notice").classList.toggle("bad", Boolean(bad));
  $("notice").hidden = !text;
}

const when = (t) => new Date(t).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
const sentence = (s) => { const t = s.charAt(0).toUpperCase() + s.slice(1); return /[.?!]$/.test(t) ? t : t + "."; };
const entryName = (c) => c.alias + (c.device ? " on " + c.device : "");

async function load(done) {
  $("main").setAttribute("aria-busy", "true");
  $("reload").disabled = true;
  try {
    const data = await api("overview");
    hub = data.result;
    place = data;
    document.title = data.instance + ", context hub";
    $("instance").textContent = data.instance;
    $("where").textContent = "Context hub, " + data.where;
    $("add").disabled = false;
    draw();
    notice(done || (hub.status.paused ? "The hub is paused. Agents can read and cannot write." : ""));
  } catch (e) {
    notice((done ? done + " The page could not reload: " : "") + e.message, true);
    if (!hub) $("main").replaceChildren();
  } finally {
    $("main").removeAttribute("aria-busy");
    $("reload").disabled = false;
  }
}

function draw() {
  const live = hub.credentials.filter((c) => c.state === "live");
  const ended = hub.credentials.filter((c) => c.state !== "live");
  const agents = group(live);
  const names = [...agents.keys()].sort();
  $("main").replaceChildren(
    h("h2", {}, "Agents"),
    ...(names.length ? names.map((n) => agent(n, agents.get(n))) : [h("p", { className: "quiet" }, "No agent yet. Make a new entry to connect the first one.")]),
    h("div", { className: "head part" }, h("div", {}, h("h2", {}, "Spaces"), h("p", { className: "quiet small" }, sparesLeft())),
      h("button", { type: "button", disabled: !hub.spares, onclick: addSpace }, "New space")),
    h("ul", { className: "rows spaces" }, hub.spaces.map(space)),
    (hub.closed || []).length
      ? h("details", { open: true }, h("summary", {}, "Closed spaces (" + hub.closed.length + ")"), h("ul", { className: "rows" }, hub.closed.map(closedSpace)))
      : "",
    ended.length
      ? h("details", {}, h("summary", {}, "Ended entries (" + ended.length + ")"),
          h("ul", { className: "rows" }, ended.map((c) => h("li", {}, h("span", {}, entryName(c)), h("span", { className: "quiet small" }, c.state + ", ", h("code", {}, c.id))))))
      : "",
  );
}

function group(list) {
  const out = new Map();
  for (const c of list) out.set(c.alias, [...(out.get(c.alias) || []), c]);
  return out;
}

function agent(name, entries) {
  const former = [...new Set(entries.flatMap((c) => c.former || []))].filter((f) => f !== name);
  return h("section", { className: "agent", "aria-label": name },
    h("div", { className: "head" },
      h("div", {}, h("h3", {}, name), former.length ? h("p", { className: "quiet small" }, "Earlier: " + former.join(", ")) : null),
      h("button", { type: "button", onclick: () => rename(name, name, "Rename " + name) }, "Rename")),
    entries.map((c) => entry(c, entries.length > 1)));
}

function entry(c, several) {
  const seen = hub.connections.filter((x) => x.credential === c.id).sort((a, b) => (a.last_seen < b.last_seen ? 1 : -1))[0];
  const apps = hub.apps.filter((a) => a.credential === c.id);
  const meta = [c.sign_in ? "Signs in" : "Uses a token", seen ? "last used " + when(seen.last_seen) + (seen.client_name ? " by " + seen.client_name : "") : "never used"];
  return h("div", { className: "entry" },
    h("div", { className: "head" },
      h("div", {}, h("h4", {}, c.device || "No device"), h("p", { className: "quiet small" }, meta.join(", ") + ", ", h("code", {}, c.id))),
      h("div", { className: "actions" },
        h("button", { type: "button", onclick: () => check(c) }, "Check a path"),
        h("button", { type: "button", onclick: () => device(c) }, "Change device"),
        several ? h("button", { type: "button", onclick: () => rename(c.id, c.alias, "Rename only " + entryName(c)) }, "Rename this entry") : null,
        h("button", { type: "button", className: "stop", onclick: () => confirm("Revoke " + entryName(c), "revoke", { credential: c.id }, "Revoke", "Revoked " + entryName(c) + ".") }, "Revoke"))),
    c.curator ? h("ul", { className: "rows" }, h("li", {}, "Curator, with full access to every space. Only hubctl creates one.")) : access(c),
    apps.length ? [h("p", { className: "quiet small" }, "Connected apps"), h("ul", { className: "rows apps" }, apps.map((a) => app(a)))] : c.sign_in ? h("p", { className: "quiet small" }, "No app is connected.") : null);
}

function access(c) {
  const known = new Set(hub.spaces.map((s) => s.name));
  const rows = [];
  for (const s of hub.spaces) {
    const whole = c.grants.find((g) => g.space === s.name && !g.path);
    const now = whole ? whole.access : "none";
    const pick = h("select", { "aria-label": "Access of " + entryName(c) + " to " + s.name },
      Object.entries(words).map(([v, label]) => h("option", { value: v, selected: v === now }, label)));
    pick.addEventListener("change", () => {
      const want = pick.value;
      pick.value = now; // it changes once the hub has changed it
      grant(c, { space: s.name, path: "", access: want }, words[now], words[want]);
    });
    rows.push(h("li", {}, h("span", {}, s.name), h("span", { className: "actions" }, pick,
      h("button", { type: "button", "aria-label": "Add an exception in " + s.name, onclick: () => exception(c, s.name) }, "Add exception"))));
    for (const g of c.grants.filter((x) => x.space === s.name && x.path)) {
      rows.push(h("li", { className: "under" }, h("span", {}, h("code", {}, g.path)), h("span", { className: "actions" }, h("span", {}, words[g.access]),
        h("button", { type: "button", "aria-label": "Remove the exception for " + g.path, onclick: () => grant(c, g, words[g.access], words[without(c, g)], true) }, "Remove"))));
    }
  }
  for (const g of c.grants.filter((x) => !known.has(x.space))) {
    rows.push(h("li", {}, h("span", {}, g.space + (g.path ? ":" + g.path : "")), h("span", { className: "quiet small" }, words[g.access] + ", and the hub does not serve this space")));
  }
  return h("ul", { className: "rows" }, rows);
}

// without says what a path falls back to when its own rule goes.
function without(c, g) {
  const above = c.grants.filter((x) => x.space === g.space && x.path !== g.path && (x.path === "" || (x.path.endsWith("/") && g.path.startsWith(x.path))));
  above.sort((a, b) => b.path.length - a.path.length);
  return above.length ? above[0].access : "none";
}

function app(a) {
  const name = a.name || "An app with no name";
  return h("li", {},
    h("span", {}, name, h("span", { className: "quiet small" }, " connected " + when(a.since) + ", last renewed " + when(a.refreshed))),
    h("button", { type: "button", "aria-label": "Disconnect " + name, onclick: () => confirm("Disconnect " + name, "disconnect", { app: a.id }, "Disconnect", "Disconnected " + name + ".") }, "Disconnect"));
}

function space(s) {
  return h("li", {},
    h("span", {}, s.name, h("br"), h("span", { className: "quiet small" }, s.description || "No description")),
    h("span", { className: "actions" },
      h("button", { type: "button", "aria-label": "Edit the description of " + s.name, onclick: () => describe(s) }, "Edit description"),
      hub.spaces.length > 1 && hub.closed ? h("button", { type: "button", className: "stop", "aria-label": "Close " + s.name, onclick: () => closeSpace(s) }, "Close") : null));
}

function sparesLeft() {
  if (hub.spares === undefined) return "This hub is an earlier version. Update it to add or close spaces here.";
  if (!hub.spares) return "No spare bucket is left. Make more with hubctl space spares, then restart or redeploy the hub.";
  return hub.spares === 1 ? "You can add 1 more." : "You can add " + hub.spares + " more.";
}

function closedSpace(s) {
  return h("li", {},
    h("span", {}, s.name, h("br"), h("span", { className: "quiet small" }, (s.description ? sentence(s.description) + " " : "") + "Closed " + when(s.closed) + ". Its files are kept" + (s.container ? " in the bucket " + s.container : "") + ".")),
    h("button", { type: "button", "aria-label": "Reopen " + s.name, onclick: () => confirm("Reopen " + s.name, "space-reopen", { space: s.name }, "Reopen", "Reopened " + s.name + ". No agent can use it until you grant access.") }, "Reopen"),
    s.container ? deletion(s) : null);
}

// The page never deletes files. It says how to do it in Cloudflare.
function deletion(s) {
  const bucket = h("code", {}, s.container);
  // hubctl names a key after the hub and the key's name in hub.json.
  const token = h("code", {}, "context-hub " + hub.status.instance + " " + (s.spare ? s.container.match(/spare-\d+$/) : "space-" + s.name));
  return h("details", { className: "steps small" }, h("summary", { "aria-label": "How to delete " + s.name + " for good" }, "How to delete it for good"),
    h("p", {}, "This cannot be undone. It deletes every file in the space, its earlier versions and its audit log. Do not reopen the space once you have begun."),
    h("ol", {},
      h("li", {}, "In the Cloudflare dashboard, open R2 object storage and select the bucket ", bucket, ". Check the name with care."),
      h("li", {}, "On its Settings tab, under Bucket lock rules, delete every rule. The bucket cannot be emptied before that."),
      h("li", {}, "Under Empty Bucket, select Empty and confirm. A large bucket takes a while."),
      h("li", {}, "Under Delete Bucket, select Delete and confirm."),
      h("li", {}, "Back on the R2 overview, select Manage next to API Tokens, and delete the token ", token, ". It is the hub's key to this bucket."),
      h("li", {}, "In hub.json, take out the entry with this bucket, under " + (s.spare ? "spares" : "spaces") + ". Then restart the hub, or for a hosted one run hubctl cloudflare and deploy again. The space then leaves this list."
        + (s.spare ? "" : " Keep at least one entry under spaces, because the hub does not start without one."))));
}

function addSpace() {
  form("New space", [
    text("Name, such as garden. It cannot be changed later", "name", { required: true, pattern: "[a-z0-9][a-z0-9\\-]{0,62}", title: "small letters, digits and hyphens" }),
    text("One line on what it is for, if you want one. Agents that can use it see it", "text", { maxLength: 200 }),
  ], "Review", (v) => {
    const name = v.get("name");
    confirm("New space " + name, "space-use", { space: name, description: v.get("text").trim() }, "Add space", "Added " + name + ". No agent can use it until you grant access.");
  });
}

function closeSpace(s) {
  const title = "Close " + s.name;
  form(title, [
    h("p", {}, "Agents lose this space at once. Its files are kept, and you can reopen it here."),
    text("Type " + s.name + " to go on", "name", { required: true }),
    h("p", { className: "bad small", role: "alert" }),
  ], "Review", (v, f) => {
    if (v.get("name").trim() !== s.name) {
      f.querySelector("[role=alert]").textContent = "That is not the name of this space.";
      return;
    }
    confirm(title, "space-close", { space: s.name }, "Close space", "Closed " + s.name + ". Its files are kept.");
  });
}

// show opens the dialog. The button that opened it gets the focus back.
let held = false; // Escape does not close the dialog
function show(...content) {
  const d = $("dialog");
  held = false;
  d.replaceChildren(...content.filter(Boolean));
  if (!d.open) d.showModal();
}
const close = () => { $("dialog").close(); $("dialog").replaceChildren(); };
// The event comes late, so the dialog may be open again with something new.
$("dialog").addEventListener("close", () => { if (!$("dialog").open) $("dialog").replaceChildren(); });
$("dialog").addEventListener("cancel", (e) => { if (held) e.preventDefault(); });
const cancel = (text = "Cancel") => h("button", { type: "button", onclick: close }, text);

// confirm asks the hub what a change would do, shows that, and makes it only
// on a yes.
async function confirm(title, command, request, yes, done, facts, after) {
  show(h("h2", {}, title), h("p", { className: "quiet" }, "Asking the hub what this changes."), h("div", { className: "actions" }, cancel()));
  const mine = $("dialog").firstChild;
  let steps;
  try {
    steps = (await api("plan", { command, request })).plan.steps;
  } catch (e) {
    if ($("dialog").firstChild === mine) failed(title, e);
    return;
  }
  if ($("dialog").firstChild !== mine) return; // it was cancelled
  if (!steps.length) {
    show(h("h2", {}, title), h("p", {}, "Nothing would change."), h("div", { className: "actions" }, cancel("Close")));
    return;
  }
  const permanent = steps.some((s) => s.permanent);
  const go = h("button", { type: "button", className: permanent ? "stop" : "primary" }, yes);
  const stop = cancel();
  go.addEventListener("click", async () => {
    go.disabled = stop.disabled = true;
    go.textContent = "Working";
    held = true;
    try {
      const data = await api("do", { command, request });
      if (after) after(data.result);
      else close();
      await load(done);
    } catch (e) {
      failed(title, e);
      if (e.unsure) load();
    }
  });
  show(h("h2", {}, title),
    facts || h("ul", { className: "steps" }, steps.map((s) => h("li", {}, sentence(s.do + ": " + s.target), s.note ? h("p", { className: "quiet small" }, sentence(s.note)) : null))),
    permanent ? h("p", { className: "bad" }, "This cannot be undone.") : null,
    h("div", { className: "actions" }, stop, go));
  (permanent ? stop : go).focus();
}

function failed(title, e) {
  show(h("h2", {}, title), h("p", { className: "bad", role: "alert" }, e.message),
    e.unsure ? h("p", {}, "The change may have been made all the same. Check the list before you try again.") : null,
    h("div", { className: "actions" }, cancel("Close")));
}

function grant(c, g, before, after, remove) {
  const where = g.path ? g.space + ":" + g.path : g.space;
  const request = { credential: c.id, grants: [{ space: g.space, path: g.path, access: g.access }] };
  if (remove) request.remove = true;
  confirm("Change access of " + entryName(c), "grant", request, "Change access", "Changed the access of " + entryName(c) + ".",
    h("div", {}, h("p", {}, where + ": ", h("strong", {}, before), " now, ", h("strong", {}, after), " after."),
      h("p", { className: "quiet small" }, (g.path.endsWith(".md") ? "" : "Exceptions below it stay as they are. ") + "The change applies to the next request.")));
}

// form shows fields and passes their values on.
function form(title, fields, yes, submit) {
  const f = h("form", { method: "dialog" }, h("h2", {}, title), fields,
    h("div", { className: "actions" }, cancel(), h("button", { className: "primary" }, yes)));
  f.addEventListener("submit", (e) => { e.preventDefault(); submit(new FormData(f), f); });
  show(f);
  const first = f.querySelector("input, select");
  if (first) first.focus();
}

const text = (label, name, props) => h("label", {}, label, h("input", { name, autocomplete: "off", spellcheck: false, ...props }));
const alias = { required: true, pattern: "[a-z][a-z0-9\\-]{1,31}", title: "2 to 32 small letters, digits and hyphens, starting with a letter" };

function rename(who, now, title) {
  form(title, text("New name", "name", { ...alias, value: now }), "Review", (v) => {
    const to = v.get("name");
    confirm(title, "rename", { credential: who, alias: to }, "Rename", "Renamed " + now + " to " + to + ".");
  });
}

function device(c) {
  const title = "Change the device of " + entryName(c);
  form(title, text("Device, or empty for none", "device", { maxLength: 60, value: c.device || "" }), "Review", (v) =>
    confirm(title, "device", { credential: c.id, device: v.get("device").trim() }, "Change device", "Changed the device."));
}

function describe(s) {
  const title = "Describe " + s.name;
  form(title, text("One line on what the space is for. Agents that can use it see it", "text", { maxLength: 200, value: s.description || "" }), "Review", (v) =>
    confirm(title, "describe", { space: s.name, description: v.get("text").trim() }, "Save", "Saved the description of " + s.name + "."));
}

const choose = (name, label, now) => h("label", {}, label + " ", h("select", { name }, Object.entries(words).map(([v, w]) => h("option", { value: v, selected: v === now }, w))));

function exception(c, space) {
  const title = "Add an exception for " + entryName(c);
  form(title, [
    text("Folder or file in " + space + ", such as projects/tax/", "path", { required: true }),
    choose("access", "Access there", "none"),
    h("p", { className: "quiet small" }, "A path that ends in .md is one file. Anything else is a folder with all that is in it. The most specific rule wins."),
  ], "Review", (v) => {
    const g = { space, path: v.get("path").trim(), access: v.get("access") };
    api("access", { request: { credential: c.id, space, path: g.path } }).then(
      (now) => grant(c, { ...g, path: now.result.path || "" }, words[now.result.access], words[g.access]),
      (e) => failed(title, e));
  });
}

function check(c) {
  const title = "Check what " + entryName(c) + " may do";
  const out = h("p", { role: "status" });
  form(title, [
    h("label", {}, "Space ", h("select", { name: "space" }, hub.spaces.map((s) => h("option", { value: s.name }, s.name)))),
    text("Folder or file, or empty for the whole space", "path"), out,
  ], "Check", async (v) => {
    out.textContent = "Asking the hub.";
    try {
      const a = (await api("access", { request: { credential: c.id, space: v.get("space"), path: v.get("path").trim() } })).result;
      out.textContent = words[a.access] + " on " + a.space + (a.path ? ":" + a.path : "") + "." + (a.mixed ? " Something below it has other access." : "");
    } catch (e) {
      out.textContent = e.message;
    }
  });
}

function create() {
  form("New entry", [
    text("Agent name. A name in use adds an entry to that agent", "alias", { ...alias }),
    text("Device, if you want one, such as laptop", "device", { maxLength: 60 }),
    h("fieldset", {}, h("legend", {}, "How it connects"),
      h("label", {}, h("input", { type: "radio", name: "how", value: "sign-in", checked: true }), "It signs in, and I allow it in the browser"),
      h("label", {}, h("input", { type: "radio", name: "how", value: "token" }), "It uses a token, shown once")),
    h("fieldset", {}, h("legend", {}, "Access"), hub.spaces.map((s) => choose("space:" + s.name, s.name, "none"))),
  ], "Review", (v) => {
    const name = v.get("alias");
    const request = {
      alias: name, device: v.get("device").trim(), sign_in: v.get("how") === "sign-in",
      grants: hub.spaces.map((s) => ({ space: s.name, path: "", access: v.get("space:" + s.name) })).filter((g) => g.access !== "none"),
    };
    confirm("New entry for " + name, "enrol", request, "Create", "Created an entry for " + name + ".", null, created);
  });
}

function created(result) {
  const address = place.address + result.endpoint;
  if (!result.token) {
    show(h("h2", {}, "Created " + entryName(result.credential)),
      h("p", {}, "Connect the app to this address and sign in. Then pick this entry."),
      h("code", { className: "token" }, address), h("div", { className: "actions" }, cancel("Done")));
    return;
  }
  const said = h("p", { role: "status", className: "quiet small" }, "It is shown this once. The hub keeps only its hash.");
  const copy = h("button", { type: "button", className: "primary" }, "Copy token");
  copy.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(result.token);
      said.textContent = "Copied.";
    } catch {
      said.textContent = "The browser did not allow a copy. Select the token and copy it yourself.";
    }
  });
  show(h("h2", {}, "Token for " + entryName(result.credential)), h("p", {}, "Address"), h("code", { className: "token" }, address),
    h("p", {}, "Token"), h("code", { className: "token" }, result.token), said, h("div", { className: "actions" }, copy, cancel("Done")));
  held = true;
}

$("reload").addEventListener("click", () => load());
$("add").addEventListener("click", create);
load();
