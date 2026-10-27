"use strict";

const $ = (id) => document.getElementById(id);

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (e) { /* empty or non-JSON body */ }
  return { ok: res.ok, status: res.status, data };
}

// --- formatting ---

function ago(iso) {
  if (!iso) return "never";
  const s = Math.round((Date.now() - new Date(iso)) / 1000);
  if (s < 0) return "in " + span(-s);
  if (s < 10) return "just now";
  return span(s) + " ago";
}

function span(s) {
  if (s < 60) return s + " s";
  if (s < 3600) return Math.round(s / 60) + " min";
  if (s < 172800) return Math.round(s / 3600) + " h";
  return Math.round(s / 86400) + " days";
}

function when(iso) {
  if (!iso) return "–";
  return new Date(iso).toLocaleString() + " (" + ago(iso) + ")";
}

function clock(iso) {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function setMsg(el, kind, text) {
  el.className = "msg " + (kind || "");
  el.textContent = text || "";
}

// --- status ---

let lastStatus = null;

const SOURCES = {
  lists: { label: "Downloaded lists", ref: "the downloaded lists" },
  block: { label: "Your blocked domains", ref: "your blocked list" },
  allow: { label: "Allowed domains", ref: "your allowed list" },
};

// sourceState returns "on", "paused" or "off" for a source.
function sourceState(s, name) {
  const src = s.sources[name];
  if (!src.enabled) return "off";
  return src.paused_until ? "paused" : "on";
}

// reloadText says when CoreDNS picks up changed files. The countdown is
// left out of messages that are not refreshed.
function reloadText(s, countdown = true) {
  if (!s || !s.reload) return "CoreDNS only reads changes at startup; add “reload” to the Corefile to pick them up sooner.";
  const every = "CoreDNS picks up changes every " + span(Math.round(s.reload.every_seconds));
  if (!countdown) return every + ".";
  const left = Math.max(0, Math.round((new Date(s.reload.next_check) - Date.now()) / 1000));
  return every + (left > 0 ? " (next check in " + span(left) + ")." : " (next check due now).");
}

function renderSources(s) {
  for (const row of document.querySelectorAll(".source")) {
    const name = row.dataset.source;
    const st = sourceState(s, name);
    const pill = row.querySelector(".pill");
    pill.className = "pill " + { on: "ok", paused: "warn", off: "bad" }[st];
    pill.textContent = st === "paused" ? "Paused until " + clock(s.sources[name].paused_until) : st === "on" ? "On" : "Off";
    row.querySelector('[data-act="pause"]').hidden = st !== "on";
    row.querySelector('[data-act="resume"]').hidden = st !== "paused";
    row.querySelector('[data-act="toggle"]').textContent = s.sources[name].enabled ? "Turn off" : "Turn on";
    const n = s.sources[name].entries;
    row.querySelector(".count").textContent = "· " + n.toLocaleString() + (name === "allow" ? " allowed" : n === 1 ? " entry" : " entries");
  }

  // Header: what is not running, if anything.
  const state = $("state");
  const inactive = Object.keys(SOURCES).filter((n) => sourceState(s, n) !== "on");
  if (inactive.length === 0) {
    state.className = "pill ok";
    state.textContent = "Blocking";
  } else if (inactive.includes("lists") && inactive.includes("block")) {
    state.className = "pill warn";
    state.textContent = "Not blocking";
  } else {
    state.className = "pill warn";
    state.textContent = inactive.map((n) => SOURCES[n].label + " " + sourceState(s, n)).join(", ");
  }
  $("resume-all").disabled = !Object.keys(SOURCES).some((n) => sourceState(s, n) === "paused");

  for (const el of document.querySelectorAll(".reload-note")) el.textContent = reloadText(s);
}

async function refreshStatus() {
  const { ok, data } = await api("GET", "/api/status").catch(() => ({ ok: false }));
  if (!ok) {
    $("state").className = "pill bad";
    $("state").textContent = "Cannot reach CoreDNS";
    return null;
  }
  lastStatus = data;
  renderSources(data);
  updateBlResults(data);

  const bl = data.blocklist;
  $("built").textContent = when(bl.built_at);
  $("loaded").textContent = when(bl.loaded_at);
  $("nodes").textContent = bl.nodes ? bl.nodes.toLocaleString() + " trie nodes" : "–";

  const lb = data.last_build;
  const lbEl = $("lastbuild");
  lbEl.textContent = "";
  if (!lb) {
    lbEl.textContent = "No build status yet";
  } else if (lb.ok) {
    lbEl.textContent = "Succeeded " + ago(lb.finished);
  } else {
    const b = document.createElement("span");
    b.style.color = "var(--bad)";
    b.textContent = "Failed " + ago(lb.finished) + ": " + lb.error;
    lbEl.append(b);
    lbEl.append(document.createTextNode(" (CoreDNS keeps using the previous list)"));
  }

  // A request newer than the last build start is still waiting or running.
  const req = data.rebuild_requested_at;
  const msg = $("rebuild-msg");
  const pending = req && (!lb || new Date(req) > new Date(lb.started));
  if (pending) {
    const waited = (Date.now() - new Date(req)) / 1000;
    msg.textContent = waited > 180
      ? "Requested " + ago(req) + " and nothing has happened. Is noads-builder.path enabled?"
      : "Rebuild requested " + ago(req) + ", waiting for the builder…";
  } else if (lb && lb.ok && bl.loaded_at && new Date(bl.loaded_at) < new Date(lb.finished)) {
    msg.textContent = "Built, waiting for CoreDNS to load it. " + reloadText(data);
  } else {
    msg.textContent = "";
  }
  return data;
}

$("rebuild").addEventListener("click", async () => {
  const { ok, data } = await api("POST", "/api/rebuild");
  if (!ok) $("rebuild-msg").textContent = "Failed: " + (data && data.error);
  refreshStatus();
});

// --- sources ---

async function pause(source, minutes) {
  const { ok, data } = await api("POST", "/api/pause", { source, minutes });
  if (!ok) alert("Failed: " + (data && data.error));
  refreshStatus();
}

$("pause-all").addEventListener("click", () => pause("", Number($("pause-for").value)));
$("resume-all").addEventListener("click", () => pause("", 0));

for (const row of document.querySelectorAll(".source")) {
  const name = row.dataset.source;
  row.querySelector('[data-act="pause"]').addEventListener("click", () => pause(name, Number($("pause-for").value)));
  row.querySelector('[data-act="resume"]').addEventListener("click", () => pause(name, 0));
  row.querySelector('[data-act="toggle"]').addEventListener("click", async () => {
    const on = lastStatus && !lastStatus.sources[name].enabled;
    const { ok, data } = await api("POST", "/api/sources/" + name, { enabled: on });
    if (!ok) alert("Failed: " + (data && data.error));
    refreshStatus();
  });
}

// --- check (dialog) ---

const checkDialog = $("check-dialog");

function openCheck() {
  if (!checkDialog.open) checkDialog.showModal();
  $("check-domain").select();
}

$("check-open").addEventListener("click", openCheck);
$("check-close").addEventListener("click", () => checkDialog.close());
// Clicking the backdrop (outside the box) closes it too.
checkDialog.addEventListener("click", (ev) => { if (ev.target === checkDialog) checkDialog.close(); });
// "/" opens it, unless the user is typing somewhere.
document.addEventListener("keydown", (ev) => {
  const t = ev.target.tagName;
  if (ev.key === "/" && t !== "INPUT" && t !== "TEXTAREA" && t !== "SELECT" && !ev.ctrlKey && !ev.metaKey) {
    ev.preventDefault();
    openCheck();
  }
});

$("check-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const el = $("check-msg");
  const domain = $("check-domain").value.trim();
  if (!domain) return;
  const [{ ok, data: r }, s] = await Promise.all([
    api("GET", "/api/check?domain=" + encodeURIComponent(domain)),
    refreshStatus(),
  ]);
  if (!ok) return setMsg(el, "bad", r && r.error);
  if (!s) return setMsg(el, r.blocked ? "warn" : "ok", r.domain + (r.blocked ? " is blocked." : " is not blocked."));

  const inactive = (n) => sourceState(s, n) !== "on";
  const has = (n) => SOURCES[n].ref.charAt(0).toUpperCase() + SOURCES[n].ref.slice(1)
    + (n === "lists" ? " have it, but they are " : " has it, but it is ") + sourceState(s, n) + ".";
  const out = [];
  if (r.blocked) {
    out.push(r.domain + " is blocked by " + SOURCES[r.by].ref + ".");
    if (r.loaded.allow && inactive("allow")) out.push(has("allow"));
  } else {
    const wouldBlock = ["lists", "block"].some((n) => r.loaded[n] && !inactive(n));
    out.push(r.domain + (wouldBlock && r.loaded.allow ? " is not blocked: your allowed list exempts it." : " is not blocked."));
    for (const n of ["lists", "block"]) if (r.loaded[n] && inactive(n)) out.push(has(n));
  }
  // Saved list files that CoreDNS has not loaded yet.
  const unsaved = [];
  for (const n of ["block", "allow"]) {
    if (r.saved[n] && !r.loaded[n]) unsaved.push("You added it to " + SOURCES[n].ref + ".");
    if (!r.saved[n] && r.loaded[n]) unsaved.push("You removed it from " + SOURCES[n].ref + ".");
  }
  if (unsaved.length) out.push(...unsaved, reloadText(s));
  setMsg(el, r.blocked ? "warn" : "ok", out.join(" "));
});

// --- list editors (allow.domains and extra.domains) ---

const editors = {};

for (const sec of document.querySelectorAll(".list")) {
  const name = sec.dataset.list;
  const ed = {
    name,
    area: sec.querySelector("textarea"),
    msg: sec.querySelector(".msg"),
    version: "",
    saved: "",
    dirty: document.querySelector('.tab[data-tab="' + name + '"] .dirty'),
  };
  editors[name] = ed;
  ed.area.addEventListener("input", () => markDirty(ed));
  sec.querySelector('[data-act="save"]').addEventListener("click", () => saveList(ed));
  sec.querySelector('[data-act="revert"]').addEventListener("click", () => { loadList(ed); setMsg(ed.msg, "", ""); });
}

async function loadList(ed) {
  const { ok, data } = await api("GET", "/api/lists/" + ed.name);
  if (!ok) return setMsg(ed.msg, "bad", "Could not load: " + (data && data.error));
  ed.version = data.version;
  ed.saved = data.content;
  ed.area.value = data.content;
  markDirty(ed);
}

// markDirty shows a dot on the tab of a list with unsaved changes.
function markDirty(ed) {
  ed.dirty.hidden = ed.area.value === ed.saved;
}

// --- tabs ---

function showTab(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.setAttribute("aria-selected", String(tab.dataset.tab === name));
  }
  for (const panel of document.querySelectorAll(".panel")) panel.hidden = panel.dataset.list !== name;
  try { localStorage.setItem("noads-tab", name); } catch (e) { /* storage unavailable */ }
}

for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => showTab(tab.dataset.tab));
}

let firstTab = "block";
try {
  const saved = localStorage.getItem("noads-tab");
  if (document.querySelector('.tab[data-tab="' + saved + '"]')) firstTab = saved;
} catch (e) { /* storage unavailable */ }
showTab(firstTab);

async function saveList(ed) {
  const { ok, status, data } = await api("PUT", "/api/lists/" + ed.name, {
    content: ed.area.value, version: ed.version,
  });
  if (ok) {
    ed.version = data.version;
    ed.saved = data.content;
    ed.area.value = data.content;
    markDirty(ed);
    const text = "Saved. " + reloadText(lastStatus, false);
    setMsg(ed.msg, "ok", text);
    // Clear the confirmation after a few seconds, unless it was replaced.
    clearTimeout(ed.clearTimer);
    ed.clearTimer = setTimeout(() => { if (ed.msg.textContent === text) setMsg(ed.msg, "", ""); }, 4000);
    refreshStatus();
    return;
  }
  setMsg(ed.msg, "bad", (data && data.error) || "Save failed (HTTP " + status + ")");
  if (data && data.lines) {
    const ul = document.createElement("ul");
    for (const l of data.lines) {
      const li = document.createElement("li");
      li.textContent = "Line " + l.line + ": " + l.text.trim() + " — " + l.error;
      ul.append(li);
    }
    ed.msg.append(ul);
  }
}

// addToList appends a domain to an editor without saving, so the user can
// review it (or make it a wildcard) first.
function addToList(ed, domain) {
  const lines = ed.area.value.split("\n").map((l) => l.trim());
  if (!lines.includes(domain)) {
    const v = ed.area.value;
    ed.area.value = v + (v && !v.endsWith("\n") ? "\n" : "") + domain + "\n";
  }
  markDirty(ed);
  showTab(ed.name);
  setMsg(ed.msg, "warn", "Added " + domain + ". Save to keep it.");
  ed.area.scrollTop = ed.area.scrollHeight;
  ed.area.closest("section").scrollIntoView({ behavior: "smooth", block: "center" });
}

window.addEventListener("beforeunload", (ev) => {
  if (Object.values(editors).some((ed) => ed.area.value !== ed.saved) || blDirty()) ev.preventDefault();
});

// --- downloaded lists (blocklists.json) ---

const bl = { lists: [], saved: "[]", version: "", source: "" };

function blDirty() { return JSON.stringify(bl.lists) !== bl.saved; }

function blMarkDirty() {
  document.querySelector('.tab[data-tab="blocklists"] .dirty').hidden = !blDirty();
}

async function loadBlocklists() {
  const { ok, data } = await api("GET", "/api/blocklists");
  if (!ok) return setMsg($("bl-msg"), "bad", "Could not load: " + (data && data.error));
  bl.lists = data.lists;
  bl.saved = JSON.stringify(data.lists);
  bl.version = data.version;
  bl.source = data.source;
  renderBlocklists();
}

function hostOf(url) {
  try { return new URL(url).host; } catch (e) { return url; }
}

function renderBlocklists() {
  $("bl-source").textContent = {
    defaults: "Showing the built-in defaults; saving stores them in blocklists.json.",
    flags: "Showing the lists from the builder's -url flags; once saved here, blocklists.json replaces them.",
  }[bl.source] || "";
  const body = $("bl-rows");
  body.textContent = "";
  if (bl.lists.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "small muted";
    td.textContent = "No lists: the builder will not download anything.";
    tr.append(td);
    body.append(tr);
  }
  bl.lists.forEach((l, i) => {
    const tr = document.createElement("tr");
    tr.dataset.url = l.url;

    const on = document.createElement("td");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = !l.disabled;
    box.setAttribute("aria-label", "Download " + (l.name || l.url));
    box.addEventListener("change", () => {
      if (box.checked) delete l.disabled; else l.disabled = true;
      blMarkDirty();
    });
    on.append(box);

    const name = document.createElement("td");
    name.className = "list-url";
    const title = document.createElement("span");
    title.textContent = l.name || hostOf(l.url);
    const url = document.createElement("span");
    url.className = "small muted";
    url.textContent = l.url;
    name.append(title, url);

    const result = document.createElement("td");
    result.className = "hide-sm small result";

    const act = document.createElement("td");
    const rm = document.createElement("button");
    rm.textContent = "Remove";
    rm.addEventListener("click", () => {
      bl.lists.splice(i, 1);
      renderBlocklists();
      blMarkDirty();
    });
    act.append(rm);

    tr.append(on, name, result, act);
    body.append(tr);
  });
  blMarkDirty();
  if (lastStatus) updateBlResults(lastStatus);
}

// updateBlResults fills the "Last build" column from last-build.json.
function updateBlResults(s) {
  const results = {};
  for (const r of (s.last_build && s.last_build.lists) || []) results[r.url] = r;
  for (const tr of $("bl-rows").rows) {
    const cell = tr.querySelector(".result");
    if (!cell) continue;
    const r = results[tr.dataset.url];
    let text = "Not built yet", cls = "muted";
    if (r) {
      const n = r.entries.toLocaleString() + " domains";
      ({ text, cls } = {
        ok: { text: n, cls: "ok-text" },
        not_modified: { text: n + " (unchanged)", cls: "ok-text" },
        stale: { text: n + " from cache: " + r.error, cls: "warn-text" },
        error: { text: "Failed: " + r.error, cls: "bad-text" },
      }[r.status] || { text: r.status, cls: "" });
    }
    cell.textContent = text;
    cell.className = "hide-sm small result " + cls;
  }
}

$("bl-add").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const el = $("bl-check-msg");
  const url = $("bl-url").value.trim();
  const name = $("bl-name").value.trim();
  if (!url) return;
  if (bl.lists.some((l) => l.url === url)) return setMsg(el, "warn", "That list is already in the table.");
  $("bl-check").disabled = true;
  setMsg(el, "", "Downloading and checking the list…");
  const { ok, data } = await api("POST", "/api/blocklists/check", { url }).catch(() => ({ ok: false, data: null }));
  $("bl-check").disabled = false;
  if (!ok) return setMsg(el, "bad", "Not added: " + ((data && data.error) || "the check failed"));

  const size = data.bytes >= 1 << 20 ? (data.bytes / (1 << 20)).toFixed(1) + " MB" : Math.ceil(data.bytes / 1024) + " KB";
  let text = data.domains.toLocaleString() + " domains in " + size;
  if (data.rejected) text += "; " + data.rejected.toLocaleString() + (data.rejected === 1 ? " line" : " lines")
    + " skipped (e.g. " + data.samples.slice(0, 2).join(", ") + ")";
  text += ".";
  if (data.domains === 0) {
    return setMsg(el, "bad", "Not added: no domains found" + (data.looks_like_html ? "; it looks like a web page, not a list." : "."));
  }
  setMsg(el, data.looks_like_html || data.rejected > data.domains ? "warn" : "ok", text
    + (data.looks_like_html ? " It looks like a web page; check the URL." : ""));
  const add = document.createElement("button");
  add.textContent = "Add";
  add.style.marginLeft = "8px";
  add.addEventListener("click", () => {
    const l = { url };
    if (name) l.name = name;
    bl.lists.push(l);
    renderBlocklists();
    $("bl-url").value = "";
    $("bl-name").value = "";
    setMsg(el, "warn", "Added. Save to keep it.");
  });
  el.append(add);
});

async function saveBlocklists(rebuild) {
  const el = $("bl-msg");
  const { ok, status, data } = await api("PUT", "/api/blocklists", { lists: bl.lists, version: bl.version, rebuild });
  if (!ok) return setMsg(el, "bad", (data && data.error) || "Save failed (HTTP " + status + ")");
  bl.lists = data.lists;
  bl.saved = JSON.stringify(data.lists);
  bl.version = data.version;
  bl.source = data.source;
  renderBlocklists();
  const text = rebuild ? "Saved. Rebuild requested." : "Saved. Changes apply after a rebuild.";
  setMsg(el, "ok", text);
  setTimeout(() => { if (el.textContent === text) setMsg(el, "", ""); }, 4000);
  refreshStatus();
}

$("bl-save").addEventListener("click", () => saveBlocklists(false));
$("bl-save-rebuild").addEventListener("click", () => saveBlocklists(true));
$("bl-revert").addEventListener("click", () => { loadBlocklists(); setMsg($("bl-msg"), "", ""); setMsg($("bl-check-msg"), "", ""); });

// --- recently blocked ---

// recentLast is the id of the newest row shown, or -1 before the first load.
let recentLast = -1;

function recentRow(e) {
  const tr = document.createElement("tr");
  const cells = [
    [new Date(e.time).toLocaleTimeString(), ""],
    [e.name.replace(/\.$/, ""), "name"],
    [e.type, "hide-sm"],
    [e.client, "hide-sm"],
    [e.source === "block" ? "Your list" : "Lists", "hide-sm"],
  ];
  for (const [text, cls] of cells) {
    const td = document.createElement("td");
    td.textContent = text;
    if (cls) td.className = cls;
    tr.append(td);
  }
  const td = document.createElement("td");
  const btn = document.createElement("button");
  btn.textContent = "Allow";
  btn.addEventListener("click", () => addToList(editors.allow, e.name.replace(/\.$/, "")));
  td.append(btn);
  tr.append(td);
  return tr;
}

// refreshRecent adds rows blocked since the last call at the top, so the
// table keeps its scroll position and buttons while it updates.
async function refreshRecent() {
  const { ok, data } = await api("GET", "/api/recent?after=" + Math.max(recentLast, 0)).catch(() => ({ ok: false }));
  if (!ok) return;
  const body = $("recent");
  if (data.last_id < recentLast) {
    // CoreDNS restarted and its ids started over.
    recentLast = -1;
    body.textContent = "";
    return refreshRecent();
  }
  const first = recentLast < 0;
  recentLast = data.last_id;
  if (data.entries.length) {
    const rows = document.createDocumentFragment();
    for (const e of data.entries) {
      const tr = recentRow(e);
      if (!first) tr.className = "new";
      rows.append(tr);
    }
    // Keep what the user is looking at in place if they scrolled down.
    const box = body.closest(".scroll");
    const before = box.scrollHeight;
    body.prepend(rows);
    if (box.scrollTop > 0) box.scrollTop += box.scrollHeight - before;
    while (body.rows.length > data.size) body.lastElementChild.remove();
  }
  $("recent-empty").hidden = body.rows.length > 0;
}

function tick() {
  if (document.hidden) return; // nothing to update while the tab is in the background
  refreshStatus();
  refreshRecent();
}

document.addEventListener("visibilitychange", tick);

refreshStatus();
Object.values(editors).forEach(loadList);
loadBlocklists();
refreshRecent();
setInterval(tick, 5000);
