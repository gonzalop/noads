"use strict";

const $ = (id) => document.getElementById(id);
let extraVersion = "";
let extraSaved = "";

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

async function refreshStatus() {
  const { ok, data } = await api("GET", "/api/status").catch(() => ({ ok: false }));
  const state = $("state");
  if (!ok) {
    state.className = "pill bad";
    state.textContent = "Cannot reach CoreDNS";
    return;
  }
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
    lbEl.textContent = "Succeeded " + ago(lb.finished) + ", " + lb.entries.toLocaleString() + " entries";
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
    msg.textContent = "Built, waiting for CoreDNS to load it (needs “reload” in the Corefile).";
  } else {
    msg.textContent = "";
  }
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
  const { ok, data } = await api("GET", "/api/check?domain=" + encodeURIComponent(domain));
  if (!ok) return setMsg(el, "bad", data && data.error);
  if (!data.blocked) return setMsg(el, "ok", data.domain + " is not blocked.");
  let text = data.domain + " is blocked";
  text += data.in_extra ? " by your list below." : " by the downloaded lists.";
  setMsg(el, "warn", text);
});

// --- extra.domains ---

async function loadExtra() {
  const { ok, data } = await api("GET", "/api/extra");
  if (!ok) return setMsg($("extra-msg"), "bad", "Could not load: " + (data && data.error));
  extraVersion = data.version;
  extraSaved = data.content;
  $("extra").value = data.content;
}

async function saveExtra(rebuild) {
  const el = $("extra-msg");
  const { ok, status, data } = await api("PUT", "/api/extra", {
    content: $("extra").value, version: extraVersion, rebuild,
  });
  if (ok) {
    extraVersion = data.version;
    extraSaved = data.content;
    $("extra").value = data.content;
    setMsg(el, "ok", rebuild ? "Saved. Rebuild requested." : "Saved. Rebuild to apply.");
    refreshStatus();
    return;
  }
  setMsg(el, "bad", (data && data.error) || "Save failed (HTTP " + status + ")");
  if (data && data.lines) {
    const ul = document.createElement("ul");
    for (const l of data.lines) {
      const li = document.createElement("li");
      li.textContent = "Line " + l.line + ": " + l.text.trim() + " — " + l.error;
      ul.append(li);
    }
    el.append(ul);
  }
}

$("save").addEventListener("click", () => saveExtra(false));
$("save-rebuild").addEventListener("click", () => saveExtra(true));
$("revert").addEventListener("click", () => { loadExtra(); setMsg($("extra-msg"), "", ""); });

window.addEventListener("beforeunload", (ev) => {
  if ($("extra").value !== extraSaved) ev.preventDefault();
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
    body.append(tr);
  }
  $("recent-empty").hidden = data.length > 0;
}

$("recent-refresh").addEventListener("click", refreshRecent);

refreshStatus();
loadExtra();
refreshRecent();
setInterval(refreshStatus, 5000);
