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

// reloadText says when CoreDNS will load a newly built blocklist.
function reloadText(s) {
  if (!s.reload) return "CoreDNS only loads it at startup; add “reload” to the Corefile to pick it up sooner.";
  const left = Math.max(0, Math.round((new Date(s.reload.next_check) - Date.now()) / 1000));
  return "CoreDNS checks for a new list every " + span(Math.round(s.reload.every_seconds))
    + (left > 0 ? " (next check in " + span(left) + ")." : " (next check due now).");
}

// pendingText explains why a list edit is not in effect yet, or returns ""
// if the loaded blocklist already includes the latest saved list.
function pendingText(s, list) {
  const lb = s.last_build;
  const mod = s.lists_modified && s.lists_modified[list];
  const req = s.rebuild_requested_at;
  if (mod && (!lb || new Date(mod) > new Date(lb.started))) {
    if (req && new Date(req) >= new Date(mod)) return "A rebuild is pending. When it finishes, " + reloadText(s);
    return "Your list changed since the last build; rebuild to apply it.";
  }
  if (lb && !lb.ok) return "The last build failed, so CoreDNS still uses the previous list.";
  const loaded = s.blocklist.loaded_at;
  if (lb && (!loaded || new Date(loaded) < new Date(lb.finished))) return "The new list is built. " + reloadText(s);
  return "";
}

async function refreshStatus() {
  const { ok, data } = await api("GET", "/api/status").catch(() => ({ ok: false }));
  const state = $("state");
  if (!ok) {
    state.className = "pill bad";
    state.textContent = "Cannot reach CoreDNS";
    return null;
  }
  lastStatus = data;
  if (data.paused_until) {
    state.className = "pill warn";
    state.textContent = "Paused until " + clock(data.paused_until);
  } else {
    state.className = "pill ok";
    state.textContent = "Blocking";
  }
  $("resume").disabled = !data.paused_until;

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
    lbEl.textContent = "Succeeded " + ago(lb.finished) + ", " + lb.entries.toLocaleString() + " entries"
      + (lb.allowed ? ", " + lb.allowed.toLocaleString() + " allowed" : "");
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

document.querySelectorAll("[data-pause]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    await api("POST", "/api/pause", { minutes: Number(btn.dataset.pause) });
    refreshStatus();
  });
});

// --- check ---

$("check-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const el = $("check-msg");
  const domain = $("check-domain").value.trim();
  if (!domain) return;
  const [{ ok, data }, s] = await Promise.all([
    api("GET", "/api/check?domain=" + encodeURIComponent(domain)),
    refreshStatus(),
  ]);
  if (!ok) return setMsg(el, "bad", data && data.error);
  // The answer comes from the blocklist CoreDNS has loaded, which may not
  // include the latest list edits yet.
  let text, list = "";
  if (data.blocked) {
    text = data.domain + " is blocked" + (data.in_block ? " by your list." : " by the downloaded lists.");
    if (data.in_allow) { text += " It is in your allowed list, but that is not in effect yet."; list = "allow"; }
  } else {
    text = data.domain + " is not blocked" + (data.in_allow ? " (it is in your allowed list)." : ".");
    if (data.in_block && !data.in_allow) { text += " It is in your blocked list, but that is not in effect yet."; list = "block"; }
  }
  if (list && s) {
    const why = pendingText(s, list);
    text += " " + (why || "If you just saved it, rebuild to apply it.");
  }
  setMsg(el, data.blocked ? "warn" : "ok", text);
});

// --- list editors (allow.domains and extra.domains) ---

const editors = {};

for (const sec of document.querySelectorAll("section.list")) {
  const name = sec.dataset.list;
  const ed = {
    name,
    area: sec.querySelector("textarea"),
    msg: sec.querySelector(".msg"),
    version: "",
    saved: "",
  };
  editors[name] = ed;
  sec.querySelector('[data-act="save"]').addEventListener("click", () => saveList(ed, false));
  sec.querySelector('[data-act="save-rebuild"]').addEventListener("click", () => saveList(ed, true));
  sec.querySelector('[data-act="revert"]').addEventListener("click", () => { loadList(ed); setMsg(ed.msg, "", ""); });
}

async function loadList(ed) {
  const { ok, data } = await api("GET", "/api/lists/" + ed.name);
  if (!ok) return setMsg(ed.msg, "bad", "Could not load: " + (data && data.error));
  ed.version = data.version;
  ed.saved = data.content;
  ed.area.value = data.content;
}

async function saveList(ed, rebuild) {
  const { ok, status, data } = await api("PUT", "/api/lists/" + ed.name, {
    content: ed.area.value, version: ed.version, rebuild,
  });
  if (ok) {
    ed.version = data.version;
    ed.saved = data.content;
    ed.area.value = data.content;
    setMsg(ed.msg, "ok", rebuild ? "Saved. Rebuild requested." : "Saved. Rebuild to apply.");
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
  setMsg(ed.msg, "warn", "Added " + domain + ". Save to keep it.");
  ed.area.scrollTop = ed.area.scrollHeight;
  ed.area.closest("section").scrollIntoView({ behavior: "smooth", block: "center" });
}

window.addEventListener("beforeunload", (ev) => {
  if (Object.values(editors).some((ed) => ed.area.value !== ed.saved)) ev.preventDefault();
});

// --- recently blocked ---

async function refreshRecent() {
  const { ok, data } = await api("GET", "/api/recent");
  if (!ok) return;
  const body = $("recent");
  body.textContent = "";
  for (const e of data) {
    const tr = document.createElement("tr");
    const cells = [
      [new Date(e.time).toLocaleTimeString(), ""],
      [e.name.replace(/\.$/, ""), "name"],
      [e.type, "hide-sm"],
      [e.client, "hide-sm"],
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
    body.append(tr);
  }
  $("recent-empty").hidden = data.length > 0;
}

$("recent-refresh").addEventListener("click", refreshRecent);

refreshStatus();
Object.values(editors).forEach(loadList);
refreshRecent();
setInterval(refreshStatus, 5000);
