"use strict";

const $ = (id) => document.getElementById(id);

let hostSet = false;
function setHost(h) {
  if (!h || hostSet) return;
  hostSet = true;
  const el = $("hostname");
  if (el) el.textContent = "@" + h;
  if (!document.title.startsWith("RESULT:")) {
    document.title = "noads@" + h;
  }
}

// api calls the server. It never throws: when CoreDNS cannot be reached it
// returns ok false, status 0 and an error message, like a failed request.
async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, opts);
  } catch (e) {
    setDisconnected(true);
    return { ok: false, status: 0, data: { error: "Could not reach CoreDNS. Is it running?" } };
  }
  if (res.status === 401 && path !== "/api/login" && path !== "/api/auth") {
    showLogin();
  } else if (res.ok && path !== "/api/status" && $("log-section")?.classList.contains("disconnected")) {
    refreshStatus();
  }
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
  // 24-hour, like the schedules.
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
}

function setMsg(el, kind, text) {
  clearTimeout(el._clearTimer);
  el.className = "msg " + (kind || "");
  el.textContent = text || "";
}

function flashMsg(el, kind, text, ms = 4000) {
  setMsg(el, kind, text);
  if (kind === "ok") {
    el._clearTimer = setTimeout(() => {
      if (el.textContent === text) setMsg(el, "", "");
    }, ms);
  }
}

// --- status ---

let lastStatus = null;

// srcById finds a source in a status response.
function srcById(s, id) {
  return s && s.sources.find((x) => x.id === id);
}

// srcRef names a source inside a sentence.
function srcRef(src) {
  if (!src) return "a list that no longer exists";
  if (src.kind === "downloaded") return "the downloaded lists";
  if (src.kind === "allow") return "your allowed list";
  return "the “" + src.name + "” list";
}

function capitalize(t) { return t.charAt(0).toUpperCase() + t.slice(1); }

// srcState returns "on", "paused", "scheduled" (outside its schedule) or
// "off", in that order of precedence from last to first.
function srcState(src) {
  if (!src.enabled) return "off";
  if (src.paused_until) return "paused";
  return src.scheduled_off ? "scheduled" : "on";
}

// stateText describes a source's state inside a sentence.
function stateText(src) {
  const st = srcState(src);
  if (st === "scheduled") return "scheduled off" + (src.next_change_clock ? " until " + src.next_change_clock : "");
  return st === "off" ? "paused" : st; // "pause until I resume"
}

// --- schedules ---

const DAY_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const DAY_ORDER = [1, 2, 3, 4, 5, 6, 0]; // weeks start on Monday

function daysText(days) {
  const key = [...days].sort().join("");
  if (key === "0123456") return "Daily";
  if (key === "12345") return "Weekdays";
  if (key === "06") return "Weekends";
  return DAY_ORDER.filter((d) => days.includes(d)).map((d) => DAY_NAMES[d]).join(", ");
}

function scheduleText(ws) {
  return ws.map((w) => daysText(w.days) + " " + (w.from === w.to ? "all day" : w.from + "–" + w.to)).join("; ");
}

// --- client scopes ---

// clientList shows "192.168.1.40 # tablet" lines as "192.168.1.40 (tablet)",
// the first few only.
function clientList(c) {
  const shown = c.clients.slice(0, 3).map((x) => {
    const [addr, note] = x.split(" # ");
    return note ? addr + " (" + note + ")" : addr;
  });
  const more = c.clients.length - shown.length;
  return shown.join(", ") + (more > 0 ? " and " + more + " more" : "");
}

function clientsText(c) {
  if (!c) return "";
  return (c.except ? "Not for " : "Only for ") + clientList(c);
}

function wireClientsEditor(row, id) {
  const ed = row.querySelector(".clients-editor");
  const area = ed.querySelector("textarea");
  const msg = ed.querySelector(".msg");
  const radios = [...ed.querySelectorAll('input[type="radio"]')];
  for (const r of radios) r.name = "scope-" + id;
  const mode = () => radios.find((r) => r.checked).value;
  const sync = () => { area.disabled = mode() === "all"; };
  for (const r of radios) r.addEventListener("change", sync);
  const open = () => {
    const c = (srcById(lastStatus, id) || {}).clients;
    const cur = !c ? "all" : c.except ? "except" : "only";
    for (const r of radios) r.checked = r.value === cur;
    area.value = c ? c.clients.join("\n") : "";
    sync();
    setMsg(msg, "", "");
    ed.hidden = false;
    if (!area.disabled) area.focus();
  };
  row.querySelector('[data-act="clients"]').addEventListener("click", () => (ed.hidden ? open() : (ed.hidden = true)));
  ed.querySelector('[data-act="cancel-clients"]').addEventListener("click", () => { ed.hidden = true; });
  ed.querySelector('[data-act="save-clients"]').addEventListener("click", async () => {
    const m = mode();
    const clients = m === "all" ? [] : area.value.split("\n");
    if (m !== "all" && !clients.some((x) => x.trim())) return setMsg(msg, "bad", "Add at least one client, or choose Everyone.");
    const { ok, data } = await api("PUT", "/api/sources/" + id + "/clients", { except: m === "except", clients });
    if (!ok) return setMsg(msg, "bad", "Not saved: " + (data && data.error));
    ed.hidden = true;
    refreshStatus();
  });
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

// sourceRows builds one row per source; rows are rebuilt only when the
// set of sources or their names change.
let rowsKey = "";

function sourceRow(src) {
  const row = $("source-tpl").content.firstElementChild.cloneNode(true);
  row.dataset.source = src.id;
  row.querySelector(".src-name").textContent = src.name;
  const btn = (act) => row.querySelector('[data-act="' + act + '"]');
  // "Until I resume" is the on/off switch; the rest are timed pauses.
  for (const item of row.querySelectorAll(".pause-menu [data-min]")) {
    item.addEventListener("click", async () => {
      if (item.dataset.min === "forever") {
        const { ok, data } = await api("POST", "/api/sources/" + src.id, { enabled: false });
        if (!ok) setMsg($("sources-msg"), "bad", "Failed: " + (data && data.error));
        refreshStatus();
      } else {
        pause(src.id, Number(item.dataset.min));
      }
    });
  }
  btn("resume").addEventListener("click", async () => {
    const cur = srcById(lastStatus, src.id);
    if (cur && !cur.enabled) {
      const { ok, data } = await api("POST", "/api/sources/" + src.id, { enabled: true });
      if (!ok) setMsg($("sources-msg"), "bad", "Failed: " + (data && data.error));
    }
    if (cur && cur.paused_until) await pause(src.id, 0);
    refreshStatus();
  });
  if (src.kind === "list") {
    btn("rename").hidden = false;
    btn("delete").hidden = false;
    btn("rename").addEventListener("click", () => {
      const cur = srcById(lastStatus, src.id);
      ask({
        title: "Rename list",
        text: "New name for “" + cur.name + "”:",
        input: cur.name,
        ok: "Rename",
        // Kept open with the error if the server refuses the name.
        action: async (name) => {
          if (name.trim() === cur.name) return null;
          const { ok, data } = await api("POST", "/api/sources/" + src.id, { name });
          if (ok) refreshStatus();
          return ok ? null : (data && data.error) || "rename failed";
        },
      });
    });
    btn("delete").addEventListener("click", () => {
      const cur = srcById(lastStatus, src.id);
      ask({
        title: "Delete list",
        text: "Delete the list “" + cur.name + "” and all its domains (" + cur.entries.toLocaleString()
          + (cur.entries === 1 ? " entry" : " entries") + ")? This cannot be undone.",
        ok: "Delete",
        danger: true,
        action: async () => {
          const { ok, data } = await api("DELETE", "/api/sources/" + src.id);
          if (ok) refreshStatus();
          return ok ? null : (data && data.error) || "delete failed";
        },
      });
    });
  }
  wireScheduleEditor(row, src.id);
  wireClientsEditor(row, src.id);
  return row;
}

// windowRow builds one editable time window.
function windowRow(w) {
  const el = $("window-tpl").content.firstElementChild.cloneNode(true);
  const days = el.querySelector(".days");
  for (const d of DAY_ORDER) {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "day";
    b.dataset.day = d;
    b.textContent = DAY_NAMES[d].slice(0, 2);
    b.setAttribute("aria-pressed", String(w.days.includes(d)));
    b.addEventListener("click", () => b.setAttribute("aria-pressed", String(b.getAttribute("aria-pressed") !== "true")));
    days.append(b);
  }
  el.querySelector(".from").value = w.from;
  el.querySelector(".to").value = w.to;
  el.querySelector('[data-act="remove-window"]').addEventListener("click", () => el.remove());
  return el;
}

function wireScheduleEditor(row, id) {
  const ed = row.querySelector(".sched-editor");
  const list = ed.querySelector(".windows");
  const msg = ed.querySelector(".msg");
  const open = () => {
    const src = srcById(lastStatus, id);
    list.replaceChildren(...(src ? src.schedule : []).map(windowRow));
    if (!list.children.length) list.append(windowRow({ days: [1, 2, 3, 4, 5], from: "09:00", to: "17:00" }));
    setMsg(msg, "", "");
    ed.hidden = false;
  };
  row.querySelector('[data-act="schedule"]').addEventListener("click", () => (ed.hidden ? open() : (ed.hidden = true)));
  ed.querySelector('[data-act="cancel-schedule"]').addEventListener("click", () => { ed.hidden = true; });
  ed.querySelector('[data-act="add-window"]').addEventListener("click", () => {
    list.append(windowRow({ days: [0, 1, 2, 3, 4, 5, 6], from: "21:00", to: "07:00" }));
  });
  ed.querySelector('[data-act="save-schedule"]').addEventListener("click", async () => {
    const windows = [...list.children].map((w) => ({
      days: [...w.querySelectorAll('.day[aria-pressed="true"]')].map((b) => Number(b.dataset.day)),
      from: w.querySelector(".from").value,
      to: w.querySelector(".to").value,
    }));
    const { ok, data } = await api("PUT", "/api/sources/" + id + "/schedule", { windows });
    if (!ok) return setMsg(msg, "bad", "Not saved: " + (data && data.error));
    ed.hidden = true;
    refreshStatus();
  });
}

function renderSources(s) {
  const key = s.sources.map((x) => x.id + "=" + x.name).join("|");
  if (key !== rowsKey) {
    rowsKey = key;
    // The sources that always exist first, then the user's lists.
    const heading = document.createElement("h3");
    heading.className = "group";
    heading.textContent = "Your lists";
    $("source-rows").replaceChildren(
      ...s.sources.filter((x) => x.kind !== "list").map(sourceRow),
      heading,
      ...s.sources.filter((x) => x.kind === "list").map(sourceRow),
    );
  }
  for (const src of s.sources) {
    const row = document.querySelector('.source[data-source="' + src.id + '"]');
    const st = srcState(src);
    const pill = row.querySelector(".pill");
    // Green and red follow the schedule, amber is a pause (timed, or
    // until resumed).
    const until = src.next_change_clock ? " until " + src.next_change_clock : "";
    pill.className = "pill " + { on: "ok", paused: "warn", scheduled: "bad", off: "warn" }[st];
    pill.textContent = {
      on: "On" + (src.schedule.length ? until : ""),
      paused: "Paused until " + (src.paused_until && clock(src.paused_until)),
      scheduled: "Off" + until,
      off: "Paused",
    }[st];
    // Only schedules and client scopes get a description line.
    row.querySelector(".src-desc").textContent = [src.schedule.length ? scheduleText(src.schedule) : "", clientsText(src.clients)]
      .filter(Boolean).join(" · ");
    row.querySelector(".server-clock").textContent = s.clock + " " + s.zone;
    const paused = st === "paused" || st === "off";
    row.querySelector(".pause-menu").hidden = paused;
    row.querySelector('[data-act="resume"]').hidden = !paused;
    const n = src.entries;
    let count = "· " + n.toLocaleString() + (src.kind === "allow" ? " allowed" : n === 1 ? " entry" : " entries");
    if (src.kind !== "allow") {
      const b = src.blocked || 0;
      count += " · " + b.toLocaleString() + " blocked";
    }
    row.querySelector(".count").textContent = count;
  }

  // Header: what is not running, if anything.
  const state = $("state");
  const blockers = s.sources.filter((x) => x.kind !== "allow");
  // Being outside a schedule is normal, so the header does not flag it.
  const inactive = s.sources.filter((x) => srcState(x) === "off" || srcState(x) === "paused");
  if (inactive.length === 0) {
    state.className = "pill ok";
    state.textContent = "Blocking";
  } else if (blockers.every((x) => srcState(x) !== "on")) {
    state.className = "pill warn";
    state.textContent = "Not blocking";
  } else {
    state.className = "pill warn";
    state.textContent = inactive.length > 2
      ? inactive.length + " sources paused"
      : inactive.map((x) => x.name + " " + stateText(x)).join(", ");
  }
  // "Resume all" replaces the pause menu once every blocking source is
  // paused; it also resumes the allowlist and sources paused until resumed.
  const allPaused = blockers.every((x) => srcState(x) === "paused" || srcState(x) === "off");
  $("pause-all-menu").hidden = allPaused;
  $("header-resume").hidden = !allPaused;

  syncEditors(s);
  for (const el of document.querySelectorAll(".reload-note")) el.textContent = reloadText(s);
}

// Status requests can finish out of order (a tick started before a delete
// may return after the refresh that follows it). Each response is applied
// only if no newer request's response has been applied yet.
let statusSeq = 0;
let statusApplied = 0;

function setDisconnected(disconnected) {
  if (disconnected) {
    $("state").className = "pill bad";
    $("state").textContent = "Cannot reach CoreDNS";
  }
  $("log-section")?.classList.toggle("disconnected", disconnected);
  const badge = $("log-disconnected");
  if (badge) badge.hidden = !disconnected;
}

async function refreshStatus() {
  const seq = ++statusSeq;
  const { ok, status, data } = await api("GET", "/api/status");
  if (seq < statusApplied) return lastStatus;
  statusApplied = seq;
  if (!ok) {
    if (status !== 401) setDisconnected(true);
    return null;
  }
  setDisconnected(false);
  lastStatus = data;
  renderRecentTab(data.query_log);
  if (data.hostname) setHost(data.hostname);
  renderSources(data);
  updateBlResults(data);
  renderTempAllows(data);
  $("safesearch-toggle")?.setAttribute("aria-checked", String(!!data.safesearch));
  $("rebind-toggle")?.setAttribute("aria-checked", String(!!data.rebind_protect));
  if ($("block-mode-select") && data.block_mode) {
    $("block-mode-select").value = data.block_mode;
  }

  const bl = data.blocklist;
  $("built").textContent = when(bl.built_at);
  $("loaded").textContent = when(bl.loaded_at);
  $("nodes").textContent = bl.nodes ? bl.nodes.toLocaleString() + " trie nodes" : "–";
  if (data.total_blocked != null && $("recent-total")) {
    $("recent-total").textContent = data.total_blocked.toLocaleString() + " blocked ·";
  }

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
  const pending = req && (!lb || new Date(req) > new Date(lb.started))
    && (!bl.built_at || new Date(req) > new Date(bl.built_at));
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
  if (!ok) setMsg($("sources-msg"), "bad", "Failed: " + (data && data.error));
  refreshStatus();
}

for (const item of document.querySelectorAll("#pause-all-menu [data-min]")) {
  item.addEventListener("click", () => pause("", Number(item.dataset.min)));
}
$("header-resume").addEventListener("click", () => pause("", 0));

// --- menus (Pause ▾, ⋯) ---

function closeMenus(except) {
  for (const list of document.querySelectorAll(".menu-list")) if (list !== except) list.hidden = true;
}

document.addEventListener("click", (ev) => {
  const btn = ev.target.closest(".menu-btn");
  if (btn) {
    const list = btn.nextElementSibling;
    closeMenus(list);
    list.hidden = !list.hidden;
    return;
  }
  closeMenus(); // a click on an item, or anywhere else, closes menus
});
document.addEventListener("keydown", (ev) => { if (ev.key === "Escape") closeMenus(); });

$("new-list").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const name = $("new-list-name").value.trim();
  if (!name) return;
  const { ok, data } = await api("POST", "/api/sources", { name });
  if (!ok) return setMsg($("sources-msg"), "bad", "Not created: " + (data && data.error));
  $("new-list-name").value = "";
  setMsg($("sources-msg"), "", "");
  await refreshStatus();
  showTab(data.id); // straight to its editor
});

// --- ask (dialog for confirmations and names) ---

// ask shows a dialog styled like the page. With input set it asks for a
// text. action(value) runs on confirm and returns null to close, or an
// error message to show while keeping the dialog open.
function ask({ title, text, input = null, ok, danger = false, action }) {
  const dlg = $("ask-dialog");
  $("ask-title").textContent = title;
  $("ask-text").textContent = text;
  const field = $("ask-input");
  field.hidden = input === null;
  field.value = input || "";
  $("ask-ok").textContent = ok;
  $("ask-ok").className = danger ? "danger" : "primary";
  setMsg($("ask-msg"), "", "");
  dlg.onsubmit = async (ev) => {
    ev.preventDefault();
    $("ask-ok").disabled = true;
    const err = await action(field.value).catch((e) => String(e));
    $("ask-ok").disabled = false;
    if (err) return setMsg($("ask-msg"), "bad", err);
    dlg.close();
  };
  dlg.showModal();
  if (input !== null) field.select(); else $("ask-cancel").focus(); // the safe choice for deletes
}

// Light-dismiss fallback for browsers without <dialog closedby="any"> (Safari).
// Tests pointer coordinates on press+release so clicking dialog padding or
// finishing a text-selection drag on the backdrop does not dismiss.
if (!("closedBy" in HTMLDialogElement.prototype)) {
  const outside = (e, dlg) => {
    const r = dlg.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };
  for (const dlg of document.querySelectorAll('dialog[closedby="any"]')) {
    let pressedOutside = false;
    dlg.addEventListener("pointerdown", (e) => { pressedOutside = outside(e, dlg); });
    dlg.addEventListener("pointerup", (e) => { if (pressedOutside && outside(e, dlg)) dlg.close(); });
  }
}

$("ask-cancel").addEventListener("click", () => $("ask-dialog").close());

// --- help (dialog) ---

const helpDialog = $("help-dialog");

function openHelp() {
  if (helpDialog && !helpDialog.open) helpDialog.showModal();
}

$("help-open")?.addEventListener("click", openHelp);
$("login-help-open")?.addEventListener("click", openHelp);
$("help-close")?.addEventListener("click", () => helpDialog?.close());

// --- backup (dialog) ---

const backupDialog = $("backup-dialog");

function openBackup() {
  if (backupDialog && !backupDialog.open) {
    setMsg($("backup-msg"), "", "");
    $("backup-import").disabled = true;
    $("backup-file").value = "";
    backupDialog.showModal();
  }
}

$("backup-open")?.addEventListener("click", openBackup);
$("backup-close")?.addEventListener("click", () => backupDialog?.close());

$("backup-export")?.addEventListener("click", () => {
  window.location.href = "/api/backup";
});

const backupFileInput = $("backup-file");
backupFileInput?.addEventListener("change", () => {
  $("backup-import").disabled = !backupFileInput.files.length;
});

$("backup-import")?.addEventListener("click", async () => {
  const file = backupFileInput.files[0];
  if (!file) return;
  const msg = $("backup-msg");
  setMsg(msg, "", "Restoring backup…");
  $("backup-import").disabled = true;
  try {
    const text = await file.text();
    const parsed = JSON.parse(text);
    const { ok, data } = await api("POST", "/api/backup", parsed);
    if (!ok) {
      setMsg(msg, "bad", "Restore failed: " + ((data && data.error) || "unknown error"));
      $("backup-import").disabled = false;
      return;
    }
    setMsg(msg, "ok", "Backup restored successfully! Reloading…");
    const prevEditors = new Set(Object.keys(editors));
    await refreshStatus();
    for (const [id, ed] of Object.entries(editors)) {
      if (prevEditors.has(id)) loadList(ed);
    }
    loadBlocklists();
    if (currentPage === "queries" || currentPage === "config") refreshStats();
    setTimeout(() => {
      backupDialog.close();
    }, 1000);
  } catch (err) {
    setMsg(msg, "bad", "Invalid file: " + err.message);
    $("backup-import").disabled = false;
  }
});

// --- theme (light / dark) ---

const sunIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
const moonIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function isDark() {
  const t = document.documentElement.getAttribute("data-theme");
  if (t === "dark") return true;
  if (t === "light") return false;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches;
}

function updateTheme() {
  const btn = $("theme-btn");
  if (!btn) return;
  const dark = isDark();
  const override = document.documentElement.getAttribute("data-theme");
  btn.innerHTML = dark ? sunIcon : moonIcon;
  btn.title = (dark ? "Switch to light theme" : "Switch to dark theme") +
    (override ? " · Shift-click for system theme" : "");
  btn.setAttribute("aria-label", dark ? "Switch to light theme" : "Switch to dark theme");
}

$("theme-btn")?.addEventListener("click", (e) => {
  if (e.shiftKey) {
    document.documentElement.removeAttribute("data-theme");
    try { localStorage.removeItem("noads-theme"); } catch (err) {}
    updateTheme();
    return;
  }
  const next = isDark() ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", next);
  try { localStorage.setItem("noads-theme", next); } catch (err) {}
  updateTheme();
});

window.matchMedia?.("(prefers-color-scheme: dark)")?.addEventListener?.("change", () => {
  if (!document.documentElement.getAttribute("data-theme")) updateTheme();
});

updateTheme();

// --- check (dialog) ---

const checkDialog = $("check-dialog");

function openCheck() {
  if (!checkDialog.open) checkDialog.showModal();
  $("check-domain").select();
}

// checkDomain opens the dialog with a name, and optionally the client
// that asked for it, filled in and checks it.
function checkDomain(name, client = "") {
  openCheck();
  $("check-domain").value = name;
  $("check-client").value = client;
  $("check-form").requestSubmit();
}

$("check-open").addEventListener("click", openCheck);
$("check-close").addEventListener("click", () => checkDialog.close());
// "/" opens check, "?" opens help, unless the user is typing somewhere.
document.addEventListener("keydown", (ev) => {
  if (authRequired && !authenticated) return;
  const t = ev.target.tagName;
  if (t === "INPUT" || t === "TEXTAREA" || t === "SELECT" || ev.ctrlKey || ev.metaKey) return;
  if (ev.key === "/") {
    ev.preventDefault();
    openCheck();
  } else if (ev.key === "?") {
    ev.preventDefault();
    openHelp();
  }
});

$("check-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const el = $("check-msg");
  const domain = $("check-domain").value.trim();
  if (!domain) return;
  const client = $("check-client").value.trim();
  const [{ ok, data: r }, s] = await Promise.all([
    api("GET", "/api/check?domain=" + encodeURIComponent(domain) + (client ? "&client=" + encodeURIComponent(client) : "")),
    refreshStatus(),
  ]);
  if (!ok) return setMsg(el, "bad", r && r.error);
  if (!s) return setMsg(el, r.blocked ? "warn" : "ok", r.domain + (r.blocked ? " is blocked." : " is not blocked."));

  const allow = s.sources.find((x) => x.kind === "allow");
  const blockers = s.sources.filter((x) => x.kind !== "allow");
  // "Your allowed list has it, but it is paused." and the like.
  const hasBut = (src) => capitalize(srcRef(src)) + (src.kind === "downloaded" ? " have it, but " : " has it, but ");
  const has = (src) => hasBut(src) + (src.kind === "downloaded" ? "they are " : "it is ") + stateText(src) + ".";
  // A source that is on but whose client scope leaves this client out.
  const scoped = (src) => hasBut(src) + (src.clients.except ? "not for " + (r.client || "this client") : "only for " + clientList(src.clients)) + ".";
  const applies = (src) => r.applies[src.id] !== false;
  const forClient = r.client ? " for " + r.client : "";
  const out = [];
  if (r.blocked) {
    out.push(r.domain + " is blocked" + forClient + " by " + srcRef(srcById(s, r.by)) + ".");
    if (r.loaded.allow && srcState(allow) !== "on") out.push(has(allow));
    else if (r.loaded.allow && !applies(allow)) out.push(scoped(allow));
  } else {
    const wouldBlock = blockers.some((x) => r.loaded[x.id] && srcState(x) === "on" && applies(x));
    out.push(r.domain + " is not blocked" + forClient + (wouldBlock && r.loaded.allow ? ": your allowed list exempts it." : "."));
    for (const x of blockers) {
      if (!r.loaded[x.id]) continue;
      if (srcState(x) !== "on") out.push(has(x));
      else if (!applies(x)) out.push(scoped(x));
    }
  }
  // Saved list files that CoreDNS has not loaded yet.
  const unsaved = [];
  for (const x of s.sources) {
    if (!(x.id in r.saved)) continue;
    if (r.saved[x.id] && !r.loaded[x.id]) unsaved.push("You added it to " + srcRef(x) + ".");
    if (!r.saved[x.id] && r.loaded[x.id]) unsaved.push("You removed it from " + srcRef(x) + ".");
  }
  if (unsaved.length) out.push(...unsaved, reloadText(s));
  setMsg(el, r.blocked ? "warn" : "ok", out.join(" "));
  const actDiv = document.createElement("div");
  actDiv.style.marginTop = "8px";
  const quickBtn = document.createElement("button");
  quickBtn.style.padding = "4px 10px";
  quickBtn.style.fontSize = "13px";
  if (r.blocked) {
    quickBtn.textContent = "Allow domain";
    quickBtn.className = "primary";
    quickBtn.addEventListener("click", async () => {
      quickBtn.disabled = true;
      const { ok, data } = await appendDomain("allow", r.domain);
      if (ok) {
        quickBtn.textContent = data && data.already_present ? "Already allowed" : "Allowed!";
        setTimeout(() => $("check-form").requestSubmit(), 800);
      } else {
        quickBtn.disabled = false;
        alert("Could not allow: " + (data && data.error || "error"));
      }
    });

    const snoozeBtn = document.createElement("button");
    snoozeBtn.style.padding = "4px 10px";
    snoozeBtn.style.fontSize = "13px";
    snoozeBtn.style.marginLeft = "8px";
    snoozeBtn.textContent = "Snooze 15m";
    snoozeBtn.title = "Unblock temporarily for 15 minutes";
    snoozeBtn.addEventListener("click", async () => {
      snoozeBtn.disabled = true;
      const { ok, data } = await api("POST", "/api/tempallow", { domain: r.domain, minutes: 15 });
      if (ok) {
        snoozeBtn.textContent = "Snoozed 15m!";
        setTimeout(() => $("check-form").requestSubmit(), 800);
      } else {
        snoozeBtn.disabled = false;
        alert("Could not snooze: " + (data && data.error || "error"));
      }
    });
    actDiv.append(snoozeBtn);
  } else {
    quickBtn.textContent = "Block domain";
    quickBtn.addEventListener("click", async () => {
      quickBtn.disabled = true;
      const { ok, data } = await appendDomain(targetBlockList(), r.domain);
      if (ok) {
        quickBtn.textContent = data && data.already_present ? "Already blocked" : "Blocked!";
        setTimeout(() => $("check-form").requestSubmit(), 800);
      } else {
        quickBtn.disabled = false;
        alert("Could not block: " + (data && data.error || "error"));
      }
    });
  }
  actDiv.append(quickBtn);
  el.append(actDiv);
});

// --- list editors (named lists and allow.domains) ---

const editors = {};

// makeEditor wires up a list panel; its tab must exist.
function makeEditor(panel, id) {
  const ed = {
    name: id,
    panel,
    area: panel.querySelector("textarea"),
    msg: panel.querySelector(".msg"),
    version: "",
    saved: "",
    dirty: document.querySelector('.tab[data-tab="' + id + '"] .dirty'),
    saving: false,
    save: panel.querySelector('[data-act="save"]'),
    revert: panel.querySelector('[data-act="revert"]'),
    sort: panel.querySelector('[data-act="sort"]'),
    filter: panel.querySelector(".list-filter"),
  };
  editors[id] = ed;
  ed.area.addEventListener("input", () => markDirty(ed));
  ed.save.addEventListener("click", () => saveList(ed));
  ed.revert.addEventListener("click", () => { loadList(ed); setMsg(ed.msg, "", ""); });
  if (ed.sort) {
    ed.sort.addEventListener("click", () => {
      const text = ed.area.value;
      const lines = text.split("\n");
      const head = [];
      const rules = [];
      let inHead = true;
      for (const line of lines) {
        const trimmed = line.trim();
        if (inHead && (trimmed === "" || trimmed.startsWith("#") || trimmed.startsWith("!"))) {
          head.push(line);
        } else {
          inHead = false;
          if (trimmed !== "") rules.push(trimmed);
        }
      }
      const seen = new Set();
      const unique = [];
      let dupes = 0;
      for (const r of rules) {
        const key = r.toLowerCase();
        if (seen.has(key)) {
          dupes++;
        } else {
          seen.add(key);
          unique.push(r);
        }
      }
      unique.sort((a, b) => a.localeCompare(b));
      const sortedText = (head.length ? head.join("\n") + "\n" : "") + unique.join("\n") + (unique.length ? "\n" : "");
      if (sortedText !== text) {
        ed.area.value = sortedText;
        markDirty(ed);
        setMsg(ed.msg, "ok", `Sorted ${unique.length} domains${dupes > 0 ? ` (removed ${dupes} duplicate${dupes === 1 ? "" : "s"})` : ""}. Click Save to apply.`);
      } else {
        setMsg(ed.msg, "", "List is already sorted and deduplicated.");
      }
    });
  }
  if (ed.filter) {
    ed.filter.addEventListener("input", () => {
      const query = ed.filter.value.trim().toLowerCase();
      if (!query) return;
      const val = ed.area.value;
      const idx = val.toLowerCase().indexOf(query);
      if (idx !== -1) {
        ed.area.focus();
        ed.area.setSelectionRange(idx, idx + query.length);
        const lineNum = val.slice(0, idx).split("\n").length;
        const totalLines = val.split("\n").length;
        ed.area.scrollTop = (ed.area.scrollHeight * (lineNum - 1)) / Math.max(1, totalLines);
      }
    });
  }
  return ed;
}

makeEditor(document.querySelector('.panel[data-list="allow"]'), "allow");
makeEditor(document.querySelector('.panel[data-list="custom"]'), "custom");

// syncEditors adds a tab and editor for each named list after the fixed
// tabs, in the order of the Sources rows, renames tabs and removes those
// of deleted lists.
function syncEditors(s) {
  const named = s.sources.filter((x) => x.kind === "list");
  const tabBar = document.querySelector('.tab[data-tab="allow"]').parentElement;
  const allowPanel = editors.allow.panel;
  for (const src of named) {
    let tab = document.querySelector('.tab[data-tab="' + src.id + '"]');
    if (!tab) {
      tab = $("list-tab-tpl").content.firstElementChild.cloneNode(true);
      tab.dataset.tab = src.id;
      tab.addEventListener("click", () => showTab(src.id));
      const panel = $("list-panel-tpl").content.firstElementChild.cloneNode(true);
      panel.dataset.list = src.id;
      panel.hidden = true;
      tabBar.append(tab); // before makeEditor, which looks up the tab
      allowPanel.after(panel);
      loadList(makeEditor(panel, src.id));
    }
    tabBar.append(tab); // appending again keeps the tabs in source order
    if (pendingTab === src.id) showTab(src.id);
    tab.querySelector(".tab-name").textContent = src.name;
  }
  for (const id of Object.keys(editors)) {
    if (id === "allow" || id === "custom" || named.some((x) => x.id === id)) continue;
    const wasShown = !editors[id].panel.hidden;
    document.querySelector('.tab[data-tab="' + id + '"]').remove();
    editors[id].panel.remove();
    delete editors[id];
    if (wasShown) showTab(firstListTab());
  }
}

async function loadList(ed) {
  const { ok, data } = await api("GET", "/api/lists/" + ed.name);
  if (!ok) return setMsg(ed.msg, "bad", "Could not load: " + (data && data.error));
  setMsg(ed.msg, "", "");
  ed.version = data.version;
  ed.saved = data.content;
  ed.area.value = data.content;
  markDirty(ed);
}

// markDirty shows a dot on the tab of a list with unsaved changes, and
// enables Save and Discard only then, and not while a save is running: a
// second save would send the old version and be refused as a conflict.
function markDirty(ed) {
  const clean = ed.area.value === ed.saved;
  ed.dirty.hidden = clean;
  ed.save.disabled = clean || ed.saving;
  ed.revert.disabled = clean || ed.saving;
}

// --- tabs ---

// pendingTab is a tab to show once it exists (named lists' tabs appear
// with the first status).
let pendingTab = "";

function showTab(name) {
  if (!document.querySelector('.tab[data-tab="' + name + '"]')) {
    pendingTab = name;
    return;
  }
  pendingTab = "";
  for (const tab of document.querySelectorAll(".tab")) {
    tab.setAttribute("aria-selected", String(tab.dataset.tab === name));
  }
  for (const panel of document.querySelectorAll(".panel")) panel.hidden = panel.dataset.list !== name;
}

function firstListTab() {
  const t = document.querySelector(".tab");
  return t ? t.dataset.tab : "allow";
}

for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => showTab(tab.dataset.tab));
}

// The page always opens on the first tab.
showTab(firstListTab());

async function saveList(ed) {
  if (ed.saving) return;
  const sent = ed.area.value;
  ed.saving = true;
  markDirty(ed);
  const { ok, status, data } = await api("PUT", "/api/lists/" + ed.name, {
    content: sent, version: ed.version,
  });
  ed.saving = false;
  markDirty(ed);
  if (ok) {
    ed.version = data.version;
    ed.saved = data.content;
    // Show the saved text (the server may add a final newline), unless the
    // user typed more while it was saving.
    if (ed.area.value === sent) ed.area.value = data.content;
    markDirty(ed);
    const text = "Saved. " + reloadText(lastStatus, false);
    flashMsg(ed.msg, "ok", text);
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

window.addEventListener("beforeunload", (ev) => {
  if (Object.values(editors).some((ed) => ed.area.value !== ed.saved) || blDirty()) ev.preventDefault();
});

// --- downloaded lists (blocklists.json) ---

const bl = { lists: [], saved: "[]", version: "", source: "", saving: false };

function blDirty() { return JSON.stringify(bl.lists) !== bl.saved; }

function blMarkDirty() {
  const dirty = blDirty();
  document.querySelector('.tab[data-tab="blocklists"] .dirty').hidden = !dirty;
  // Not while a save is running; see markDirty.
  for (const id of ["bl-save-rebuild", "bl-save", "bl-revert"]) $(id).disabled = !dirty || bl.saving;
}

async function loadBlocklists() {
  const { ok, data } = await api("GET", "/api/blocklists");
  if (!ok) return setMsg($("bl-msg"), "bad", "Could not load: " + (data && data.error));
  setMsg($("bl-msg"), "", "");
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
    const url = document.createElement("a");
    url.className = "small muted list-link";
    url.href = l.url;
    url.target = "_blank";
    url.rel = "noopener noreferrer";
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
    let text = "Not built yet", cls = "muted", title = "", second = "";
    if (r) {
      const n = r.entries.toLocaleString() + " domains";
      // changed is when the list's content last changed (older builders
      // don't report it).
      ({ text, cls } = {
        ok: { text: n, cls: "ok-text" },
        not_modified: { text: n + (r.changed ? "" : " (unchanged)"), cls: "ok-text" },
        stale: { text: n + " from cache: " + r.error, cls: "warn-text" },
        error: { text: "Failed: " + r.error, cls: "bad-text" },
      }[r.status] || { text: r.status, cls: "" });
      if (r.changed) {
        title = "Content last changed " + new Date(r.changed).toLocaleString();
        if (r.status === "ok" || r.status === "not_modified") second = "Changed " + ago(r.changed);
      }
    }
    cell.textContent = text;
    if (second) {
      const line = document.createElement("div");
      line.className = "muted";
      line.textContent = second;
      cell.append(line);
    }
    cell.title = title;
    cell.className = "hide-sm small result " + cls;
  }
}

function renderTempAllows(data) {
  const el = $("temp-allow-banner");
  if (!el) return;
  const entries = data && data.temp_allow ? Object.entries(data.temp_allow) : [];
  if (entries.length === 0) {
    el.hidden = true;
    el.replaceChildren();
    return;
  }
  el.hidden = false;
  el.replaceChildren();
  const title = document.createElement("b");
  title.textContent = "Temporarily unblocked: ";
  el.append(title);
  const now = Date.now();
  for (const [dom, untilStr] of entries) {
    const until = new Date(untilStr).getTime();
    const mins = Math.max(1, Math.round((until - now) / 60000));
    const span = document.createElement("span");
    span.style.display = "inline-flex";
    span.style.alignItems = "center";
    span.style.gap = "4px";
    span.style.marginRight = "12px";
    span.textContent = dom + " (" + mins + "m left)";
    const rm = document.createElement("button");
    rm.style.padding = "1px 6px";
    rm.style.fontSize = "11px";
    rm.textContent = "✕";
    rm.title = "Resume blocking " + dom;
    rm.setAttribute("aria-label", "Resume blocking " + dom);
    rm.addEventListener("click", async () => {
      rm.disabled = true;
      await api("POST", "/api/tempallow", { domain: dom, minutes: 0 });
      refreshStatus();
    });
    span.append(rm);
    el.append(span);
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
  const { ok, data } = await api("POST", "/api/blocklists/check", { url });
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
  if (!blDirty() || bl.saving) return;
  const el = $("bl-msg");
  bl.saving = true;
  blMarkDirty();
  const sent = JSON.stringify(bl.lists);
  const { ok, status, data } = await api("PUT", "/api/blocklists", { lists: bl.lists, version: bl.version, rebuild });
  bl.saving = false;
  blMarkDirty();
  if (!ok) return setMsg(el, "bad", (data && data.error) || "Save failed (HTTP " + status + ")");
  // Keep edits made while the save was running; they stay unsaved.
  const editedMeanwhile = JSON.stringify(bl.lists) !== sent;
  if (!editedMeanwhile) bl.lists = data.lists;
  bl.saved = JSON.stringify(data.lists);
  bl.version = data.version;
  bl.source = data.source;
  renderBlocklists();
  const text = editedMeanwhile ? "Saved, but changes made during the save are not saved yet."
    : rebuild ? "Saved. Rebuild requested." : "Saved. Changes apply after a rebuild.";
  flashMsg(el, "ok", text);
  refreshStatus();
}

$("bl-save").addEventListener("click", () => saveBlocklists(false));
$("bl-save-rebuild").addEventListener("click", () => saveBlocklists(true));
$("bl-revert").addEventListener("click", () => { loadBlocklists(); setMsg($("bl-msg"), "", ""); setMsg($("bl-check-msg"), "", ""); });

// --- suggested blocklists dialog ---

const suggestedDialog = $("suggested-dialog");
let suggestedLists = null;

async function loadSuggestedLists() {
  if (suggestedLists) return suggestedLists;
  const { ok, data } = await api("GET", "/api/blocklists/suggested");
  if (ok && Array.isArray(data)) {
    suggestedLists = data;
    return suggestedLists;
  }
  return [];
}

function renderSuggestedLists() {
  const container = $("suggested-list");
  container.textContent = "";
  if (!suggestedLists || suggestedLists.length === 0) {
    container.textContent = "No suggestions available.";
    return;
  }

  const categories = {};
  for (const item of suggestedLists) {
    if (!categories[item.category]) categories[item.category] = [];
    categories[item.category].push(item);
  }

  for (const [catName, items] of Object.entries(categories)) {
    const catDiv = document.createElement("div");
    catDiv.className = "suggested-category";
    const title = document.createElement("h3");
    title.textContent = catName;
    catDiv.append(title);

    for (const item of items) {
      const row = document.createElement("div");
      row.className = "suggested-item";

      const details = document.createElement("div");
      details.className = "suggested-details";

      const name = document.createElement("div");
      name.style.fontWeight = "600";
      name.textContent = item.name;

      const desc = document.createElement("div");
      desc.className = "small muted";
      desc.style.margin = "2px 0 4px";
      desc.textContent = item.description;

      const url = document.createElement("a");
      url.className = "small muted list-link";
      url.href = item.url;
      url.target = "_blank";
      url.rel = "noopener noreferrer";
      url.style.display = "inline-block";
      url.style.overflowWrap = "anywhere";
      url.style.fontFamily = 'ui-monospace, "SF Mono", Menlo, monospace';
      url.style.fontSize = "12px";
      url.textContent = item.url;

      details.append(name, desc, url);

      const isAdded = bl.lists.some((l) => l.url === item.url);
      const btn = document.createElement("button");
      if (isAdded) {
        btn.textContent = "Added";
        btn.disabled = true;
      } else {
        btn.className = "primary";
        btn.textContent = "Add";
        btn.addEventListener("click", () => {
          bl.lists.push({ url: item.url, name: item.name });
          renderBlocklists();
          btn.className = "";
          btn.disabled = true;
          btn.textContent = "Added";
        });
      }

      row.append(details, btn);
      catDiv.append(row);
    }
    container.append(catDiv);
  }
}

$("bl-suggested").addEventListener("click", async () => {
  await loadSuggestedLists();
  renderSuggestedLists();
  suggestedDialog.showModal();
});

$("suggested-close").addEventListener("click", () => suggestedDialog.close());

// --- recently blocked ---

// recentLast is the id of the newest row shown, or -1 before the first load.
let recentLast = -1;
let recentCleared = 0; // clear_id when the rows were loaded
let recentInstance = ""; // instance when the rows were loaded

// sourceLabel is a short name for the source column.
function sourceLabel(id) {
  if (id === "lists") return "Lists";
  const src = srcById(lastStatus, id);
  return src ? src.name : id;
}

const copyIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/></svg>';
const checkIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12l5 5L20 7"/></svg>';
const allowIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M9 12l2 2 4-4"/></svg>';
const blockIcon = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="4.93" y1="4.93" x2="19.07" y2="19.07"/></svg>';

async function appendDomain(listId, domain) {
  const { ok, data } = await api("POST", "/api/lists/" + encodeURIComponent(listId) + "/append", { domain });
  if (ok && editors[listId] && editors[listId].area.value === editors[listId].saved) {
    loadList(editors[listId]);
  }
  return { ok, data };
}

function targetBlockList() {
  if (lastStatus && lastStatus.sources) {
    const named = lastStatus.sources.filter((s) => s.kind === "list");
    if (named.length > 0) return named[0].id;
  }
  return "blocked";
}

function recentRow(e) {
  const tr = document.createElement("tr");
  const name = e.name.replace(/\.$/, "");
  const when = new Date(e.time);
  tr.dataset.key = recentKey(e);
  tr.dataset.first = tr.dataset.last = String(when.getTime());
  tr.dataset.hits = "1";
  tr.dataset.types = e.type;
  const cell = (cls, text) => {
    const td = document.createElement("td");
    td.className = cls;
    if (text !== undefined) td.textContent = text;
    tr.append(td);
    return td;
  };

  const time = cell("time");
  time.append(document.createElement("span"));
  const hits = document.createElement("span");
  hits.className = "hits";
  time.append(hits);

  // A link rather than a button, so its text can be selected. A name
  // blocked through its CNAME is not on a list itself, so check the target.
  const via = e.via ? e.via.replace(/\.$/, "") : "";
  const listed = via || name;
  const link = document.createElement("a");
  link.href = "#check";
  link.className = "link";
  link.title = "Check " + listed;
  link.textContent = name;
  link.addEventListener("click", (ev) => { ev.preventDefault(); checkDomain(listed, e.client); });
  const nameCell = cell("name");
  nameCell.append(link);
  if (via) {
    const note = document.createElement("span");
    note.className = "muted small";
    note.textContent = " via CNAME " + via;
    nameCell.append(note);
  }

  cell("type hide-sm", e.type);
  const clientCell = cell("client hide-sm");
  if (e.alias) {
    clientCell.textContent = e.alias;
    clientCell.title = e.client;
  } else {
    clientCell.textContent = e.client;
    if (e.note) {
      const n = document.createElement("span");
      n.className = "muted";
      n.textContent = " " + e.note;
      clientCell.append(n);
    }
  }

  const src = document.createElement("span");
  src.className = e.source === "lists" ? "src" : "src custom";
  src.textContent = sourceLabel(e.source);
  cell("hide-sm").append(src);

  const actCell = cell("act");
  const allowBtn = document.createElement("button");
  allowBtn.className = "icon-btn";
  allowBtn.title = "Allow " + listed;
  allowBtn.setAttribute("aria-label", "Allow " + listed);
  allowBtn.innerHTML = allowIcon;
  allowBtn.addEventListener("click", async () => {
    allowBtn.disabled = true;
    const { ok, data } = await appendDomain("allow", listed);
    if (ok) {
      allowBtn.innerHTML = checkIcon;
      allowBtn.title = data && data.already_present ? "Already allowed" : "Allowed";
      allowBtn.classList.add("done");
      setTimeout(() => { allowBtn.innerHTML = allowIcon; allowBtn.classList.remove("done"); allowBtn.disabled = false; }, 2000);
    } else {
      allowBtn.disabled = false;
      alert("Could not allow: " + (data && data.error || "error"));
    }
  });
  actCell.append(allowBtn);

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "icon-btn";
  btn.title = "Copy " + name;
  btn.setAttribute("aria-label", "Copy " + name);
  btn.innerHTML = copyIcon;
  btn.addEventListener("click", async () => {
    const ok = await copyText(name);
    if (ok) {
      btn.innerHTML = checkIcon;
    } else {
      // Leave the name selected so the user can copy it by hand.
      const range = document.createRange();
      range.selectNodeContents(link);
      getSelection().removeAllRanges();
      getSelection().addRange(range);
      btn.textContent = "Ctrl+C to copy";
    }
    finishCopyFeedback(btn, ok);
  });
  cell("act").append(btn);
  return tr;
}

// Repeats of the row just above within this long join it instead of
// adding a row, so a client retrying one name does not fill the list.
const recentMergeMs = 5 * 60 * 1000;

function recentKey(e) {
  return [e.name.replace(/\.$/, ""), e.via || "", e.client, e.source].join("|");
}

// mergeRow counts e as one more hit of row tr when it has the row's key
// (recentKey or logKey: any record type) and comes within recentMergeMs of
// the row's hits, and reports whether it did. Recently blocked and the
// query log both group repeats this way.
function mergeRow(tr, e, key) {
  if (!tr || tr.dataset.key !== key) return false;
  const t = new Date(e.time).getTime();
  const first = Number(tr.dataset.first), last = Number(tr.dataset.last);
  if (t > last + recentMergeMs || t < first - recentMergeMs) return false;
  tr.dataset.first = String(Math.min(first, t));
  tr.dataset.last = String(Math.max(last, t));
  tr.dataset.hits = String(Number(tr.dataset.hits) + 1);
  if (tr.dataset.ms) tr.dataset.ms = String(Number(tr.dataset.ms) + e.ms);
  addType(tr, e.type);
  showHits(tr);
  return true;
}

// showHits fills tr's time cell, and its ms cell if it has one, from the
// queries it groups.
function showHits(tr) {
  const first = Number(tr.dataset.first), last = Number(tr.dataset.last), hits = Number(tr.dataset.hits);
  const td = tr.querySelector("td.time");
  td.firstChild.textContent = logTime(last);
  td.lastChild.textContent = hits > 1 ? "×" + hits : "";
  td.title = hits > 1 ? `${hits} times, ${new Date(first).toLocaleString()} to ${new Date(last).toLocaleString()}` : new Date(last).toLocaleString();
  const ms = tr.querySelector("td.ms");
  if (ms) ms.textContent = (Number(tr.dataset.ms) / hits).toFixed(1);
}

// addType adds a record type to the types a grouped row shows.
function addType(tr, type) {
  const types = tr.dataset.types.split(", ");
  if (types.includes(type)) return;
  types.push(type);
  types.sort();
  tr.dataset.types = types.join(", ");
  tr.querySelector("td.type").textContent = tr.dataset.types;
}

// flash replays the highlight a new row gets.
function flash(tr) {
  tr.classList.remove("new");
  void tr.offsetWidth; // restart the animation
  tr.classList.add("new");
}

// refreshRecent runs loadRecent, one call at a time: two at once would ask
// for the same rows and add them twice. A call made while one runs makes it
// run once more afterwards.
let recentBusy = null;
let recentAgain = false;
function refreshRecent() {
  if (recentBusy) {
    recentAgain = true;
    return recentBusy;
  }
  recentBusy = (async () => {
    do {
      recentAgain = false;
      await loadRecent();
    } while (recentAgain);
  })().finally(() => { recentBusy = null; });
  return recentBusy;
}

// loadRecent adds rows blocked since the last call at the top, so the
// table keeps its scroll position and buttons while it updates.
async function loadRecent() {
  const { ok, data } = await api("GET", "/api/recent?after=" + Math.max(recentLast, 0));
  if (!ok) return;
  const body = $("recent");
  if (recentLast >= 0 && (data.instance !== recentInstance || data.clear_id !== recentCleared)) {
    // CoreDNS restarted (its ids started over) or the list was cleared.
    recentLast = -1;
    body.textContent = "";
    return loadRecent();
  }
  const first = recentLast < 0;
  recentLast = data.last_id;
  recentCleared = data.clear_id;
  recentInstance = data.instance;
  if (data.total_blocked != null && $("recent-total")) {
    $("recent-total").textContent = data.total_blocked.toLocaleString() + " blocked ·";
  }
  if (data.entries.length) {
    // Entries come newest first; walk them oldest first so each one can
    // join the row just above it, starting with the current top row.
    const added = [];
    let top = body.firstElementChild;
    for (const e of [...data.entries].reverse()) {
      if (mergeRow(top, e, recentKey(e))) {
        if (!first && !added.includes(top)) flash(top);
        continue;
      }
      top = recentRow(e);
      showHits(top);
      if (!first) top.className = "new";
      added.push(top);
    }
    const rows = document.createDocumentFragment();
    rows.append(...added.reverse());
    // Keep what the user is looking at in place if they scrolled down.
    const box = body.closest(".scroll");
    const before = box.scrollHeight;
    body.prepend(rows);
    if (box.scrollTop > 0) box.scrollTop += box.scrollHeight - before;
    while (body.rows.length > data.size) body.lastElementChild.remove();
  }
  $("recent-empty").hidden = body.rows.length > 0;
  $("recent-empty").textContent = recentCleared ? "Nothing blocked since the list was cleared." : "Nothing blocked since CoreDNS started.";
}

// copyText copies to the clipboard. The Clipboard API needs a secure page
// (https, localhost or 127.0.0.1), so over plain http on a LAN address it
// falls back to selecting the text and copying it.
async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    // writeText can wait forever (e.g. for a permission); give it a second.
    const timeout = new Promise((_, reject) => setTimeout(() => reject(new Error("timeout")), 1000));
    try { await Promise.race([navigator.clipboard.writeText(text), timeout]); return true; } catch (e) { /* fall back */ }
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.append(ta);
  ta.select();
  let ok = false;
  try { ok = document.execCommand("copy"); } catch (e) { /* not supported */ }
  ta.remove();
  return ok;
}

const copyTimers = new WeakMap();
let srStatusTimer = 0;

function finishCopyFeedback(btn, ok) {
  clearTimeout(copyTimers.get(btn));
  btn.classList.add("done");
  copyTimers.set(btn, setTimeout(() => {
    btn.innerHTML = copyIcon;
    btn.classList.remove("done");
  }, 2000));
  const status = $("sr-status");
  if (status) {
    clearTimeout(srStatusTimer);
    status.textContent = "";
    requestAnimationFrame(() => { status.textContent = ok ? "Copied" : "Copy failed"; });
    srStatusTimer = setTimeout(() => { status.textContent = ""; }, 2000);
  }
}

// --- queries ---

let statsRange = "";
try {
  const saved = localStorage.getItem("noads-range");
  if (saved && /^\d+[hd]$/.test(saved)) statsRange = saved;
} catch (e) { /* storage unavailable */ }
let statsRangeKey = "";
let statsData = null;
let statsJSON = ""; // statsData as received, to skip redraws that change nothing
let statsSeq = 0;

const fmt = (n) => n.toLocaleString();

async function refreshStats() {
  const seq = ++statsSeq;
  const path = statsRange ? "/api/stats?range=" + encodeURIComponent(statsRange) : "/api/stats";
  let { ok, status, data } = await api("GET", path);
  if (seq !== statsSeq) return;
  if (!ok && status === 400 && statsRange) {
    statsRange = "";
    try { localStorage.removeItem("noads-range"); } catch (e) { /* storage unavailable */ }
    ({ ok, data } = await api("GET", "/api/stats"));
    if (seq !== statsSeq) return;
  }
  if (!ok || !data) return; // keep what is shown
  if (data.range) statsRange = data.range;
  renderRanges(data.enabled ? data.ranges : null, data.range || statsRange);
  // Redrawing would remove the tooltip being read, so only redraw changes.
  const json = JSON.stringify(data);
  if (json === statsJSON) return;
  statsJSON = json;
  statsData = data;
  renderStats();
}

function setRange(r) {
  statsRange = r;
  try { localStorage.setItem("noads-range", r); } catch (e) { /* storage unavailable */ }
  for (const b of document.querySelectorAll("#stats-range button")) b.setAttribute("aria-pressed", String(b.dataset.range === r));
  refreshStats();
}

function renderLogSwitch(d) {
  const stopped = d.enabled && (d.off || !!d.paused_until);
  $("log-pause-menu").hidden = !d.enabled || stopped;
  $("log-resume").hidden = !stopped;
  const state = $("log-state");
  state.hidden = !stopped;
  const tail = " Queries meanwhile are not recorded or counted. Resume it in Logging below.";
  if (d.off) state.textContent = "Logging is off until you resume it." + tail;
  else if (d.paused_until) state.textContent = "Logging is paused until " + clock(d.paused_until) + "." + tail;
}

// Errors go to their own line: #log-state shows the switch's state and
// is redrawn, which would hide an "applied, but not saved".
async function setLogging(body) {
  const { ok, data } = await api("POST", "/api/querylog", body);
  setMsg($("log-switch-msg"), ok ? "" : "bad", ok ? "" : "Failed: " + ((data && data.error) || "could not change logging"));
  refreshStats();
}

for (const item of document.querySelectorAll("#log-pause-menu [data-min]")) {
  item.addEventListener("click", () => setLogging(item.dataset.min === "forever" ? { off: true } : { minutes: Number(item.dataset.min) }));
}
$("log-resume").addEventListener("click", () => setLogging({}));

// --- logging settings ---

let excludeDirty = false, aliasesDirty = false;
const excludeArea = $("log-exclude"), aliasesArea = $("log-aliases");

// The pause stays on Queries, by the log; the rest is on Config. Both come
// with the stats, which Config loads too.
function renderLogSettings(d) {
  $("log-settings").hidden = !d.enabled;
  $("log-config").hidden = !d.enabled;
  if (!excludeDirty) excludeArea.value = (d.exclude || []).join("\n");
  if (!aliasesDirty) aliasesArea.value = (d.aliases || []).join("\n");
}

excludeArea.addEventListener("input", () => {
  excludeDirty = true;
  $("log-exclude-save").disabled = false;
  setMsg($("log-exclude-msg"), "", "");
});

$("log-exclude-save").addEventListener("click", async () => {
  const { ok, data } = await api("PUT", "/api/querylog/exclude", { clients: excludeArea.value.split("\n") });
  if (!ok) return setMsg($("log-exclude-msg"), "bad", "Not saved: " + ((data && data.error) || "unknown error"));
  excludeDirty = false;
  $("log-exclude-save").disabled = true;
  flashMsg($("log-exclude-msg"), "ok", "Saved.");
  statsJSON = ""; // show the list as the server keeps it
  refreshStats();
});

aliasesArea.addEventListener("input", () => {
  aliasesDirty = true;
  $("log-aliases-save").disabled = false;
  setMsg($("log-aliases-msg"), "", "");
});

$("log-aliases-save").addEventListener("click", async () => {
  const { ok, data } = await api("PUT", "/api/querylog/aliases", { aliases: aliasesArea.value.split("\n") });
  if (!ok) return setMsg($("log-aliases-msg"), "bad", "Not saved: " + ((data && data.error) || "unknown error"));
  aliasesDirty = false;
  $("log-aliases-save").disabled = true;
  flashMsg($("log-aliases-msg"), "ok", "Saved.");
  statsJSON = "";
  refreshStats();
  searchLog();
});

$("log-delete").addEventListener("click", () => {
  setMsg($("log-delete-msg"), "", "");
  ask({
    title: "Delete the query history?",
    text: "Every logged query, the counts behind the charts and the Recently blocked list are deleted. This cannot be undone.",
    ok: "Delete history",
    danger: true,
    action: async () => {
      const { ok, data } = await api("POST", "/api/querylog/delete");
      statsJSON = "";
      refreshStats();
      searchLog();
      if (!ok) return "Failed: " + ((data && data.error) || "unknown error");
      flashMsg($("log-delete-msg"), "ok", "History deleted.");
    },
  });
});

function rangeLabel(s) {
  if (s >= 48 * 3600 && s % 86400 === 0) return (s / 86400) + " days";
  return Math.round(s / 3600) + " h";
}

// rangeTitle says how often each range updates, as the server caches it,
// so nobody waits for a long chart to move every 5 seconds.
function rangeTitle(r) {
  const base = r.span === 3600
    ? "Last hour"
    : r.span >= 48 * 3600 && r.span % 86400 === 0
      ? "Last " + (r.span / 86400) + " days"
      : "Last " + Math.round(r.span / 3600) + " hours";
  return base + (r.refresh ? ". Updates every " + span(r.refresh) : "");
}

function renderRanges(ranges, active) {
  const box = $("stats-range");
  box.hidden = !ranges || !ranges.length;
  if (!ranges || !ranges.length) {
    statsRangeKey = "";
    box.replaceChildren();
    return;
  }
  const key = ranges.map((r) => `${r.name}:${r.span}:${r.refresh}`).join(",");
  if (key !== statsRangeKey) {
    statsRangeKey = key;
    box.replaceChildren();
    for (const r of ranges) {
      const b = document.createElement("button");
      b.dataset.range = r.name;
      b.textContent = rangeLabel(r.span);
      b.title = rangeTitle(r);
      b.addEventListener("click", () => setRange(r.name));
      box.append(b);
    }
  }
  for (const b of box.querySelectorAll("button")) {
    b.setAttribute("aria-pressed", String(b.dataset.range === active));
  }
}

// fmtMs shows a response time in ms with two significant digits or so.
function fmtMs(ms) {
  return ms.toFixed(ms < 1 ? 2 : ms < 10 ? 1 : 0) + " ms";
}

function renderStats() {
  const d = statsData;
  renderLogSwitch(d);
  renderLogSettings(d);
  $("stats-off").hidden = d.enabled;
  $("stats-body").hidden = !d.enabled;
  $("log-section").hidden = !d.enabled;
  if (!d.enabled) return;
  $("st-total").textContent = fmt(d.total);
  $("st-blocked").textContent = fmt(d.total_blocked);
  $("st-share").textContent = d.total ? (100 * d.total_blocked / d.total).toFixed(1) + " %" : "–";
  $("st-latency").textContent = d.median_ms ? fmtMs(d.median_ms) : "–";
  $("st-p95").textContent = d.p95_ms ? "p95 " + fmtMs(d.p95_ms) : "";
  renderTop($("st-domains"), d.top_domains, true);
  renderTop($("st-top-blocked"), d.top_blocked, true);
  renderTop($("st-clients"), d.top_clients, false, true);
  if ($("st-types")) renderTop($("st-types"), d.types, false);
  if ($("st-sources")) {
    const srcRows = (d.sources || []).map((r) => {
      const src = srcById(lastStatus, r.name);
      return { name: src ? src.name : (r.name === "lists" ? "Downloaded lists" : r.name), count: r.count };
    });
    renderTop($("st-sources"), srcRows, false);
  }
  let note = "Top lists count whole hours. History is kept for " + span(d.keep) + ".";
  if (d.dropped) note += " " + fmt(d.dropped) + " queries were left out of the log since CoreDNS started, because its writer fell behind.";
  $("st-note").textContent = note;
  renderChart();
}

function renderTop(tbody, rows, check, clients = false) {
  tbody.replaceChildren();
  if (!rows || !rows.length) {
    const td = document.createElement("td");
    td.className = "muted";
    td.textContent = "None yet";
    tbody.append(document.createElement("tr"));
    tbody.lastChild.append(td);
    return;
  }
  for (const r of rows) {
    const tr = document.createElement("tr");
    const name = document.createElement("td");
    name.className = "name";
    name.title = r.name;
    if (check) {
      const a = document.createElement("span");
      a.className = "link";
      a.textContent = r.name;
      a.addEventListener("click", () => checkDomain(r.name));
      name.append(a);
    } else if (clients) {
      const a = document.createElement("span");
      a.className = "link";
      a.textContent = r.alias || r.name;
      a.addEventListener("click", () => showClientLog(r.name));
      name.append(a);
      if (r.alias) {
        name.title = r.name;
      } else if (r.note) {
        const n = document.createElement("span");
        n.className = "muted";
        n.textContent = " " + r.note;
        name.append(n);
        name.title += " " + r.note;
      }
    } else {
      name.textContent = r.name;
    }
    const n = document.createElement("td");
    n.className = "n";
    n.textContent = fmt(r.count);
    tr.append(name, n);
    if (clients) {
      const pct = document.createElement("td");
      pct.className = "pct";
      pct.textContent = (r.count ? (100 * (r.blocked || 0) / r.count).toFixed(0) : 0) + " %";
      pct.title = fmt(r.blocked || 0) + " of its queries were blocked";
      tr.append(pct);
    }
    tbody.append(tr);
  }
}

const SVG = "http://www.w3.org/2000/svg";
function svgEl(tag, attrs) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  return el;
}

// niceMax rounds up to 1, 2 or 5 times a power of ten.
function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 5, 10]) if (m * p >= v) return m * p;
  return 10 * p;
}

function bucketLabel(t, spanSec) {
  if (spanSec > 7 * 86400) return t.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + clock(t);
  if (spanSec > 86400) return t.toLocaleDateString([], { weekday: "short", day: "numeric" }) + " " + clock(t);
  return clock(t);
}

// renderChart draws queries per bucket as stacked bars, blocked at the
// bottom so its share is easy to compare.
function renderChart() {
  const box = $("st-chart");
  const d = statsData;
  const W = box.clientWidth, H = box.clientHeight;
  if (!W || !d || !d.enabled) return;
  const left = 44, bottom = 20, top = 6;
  const n = d.queries.length;
  const spanSec = n * d.step;
  const plotW = W - left, plotH = H - bottom - top;
  const max = niceMax(Math.max(...d.queries));
  const slot = plotW / n;
  const barW = Math.max(1, slot * 0.72);
  const y = (v) => top + plotH - (v / max) * plotH;
  const start = new Date(d.start).getTime();
  const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}` });

  for (const f of [0, 0.5, 1]) {
    const v = max * f;
    svg.append(svgEl("line", { class: "grid", x1: left, x2: W, y1: y(v), y2: y(v) }));
    const t = svgEl("text", { class: "axis", x: left - 6, y: y(v) + 4, "text-anchor": "end" });
    t.textContent = fmt(v);
    svg.append(t);
  }
  for (const i of [0, Math.floor(n / 2), n - 1]) {
    const t = svgEl("text", { class: "axis", x: left + slot * (i + 0.5), y: H - 4, "text-anchor": i === 0 ? "start" : i === n - 1 ? "end" : "middle" });
    t.textContent = bucketLabel(new Date(start + i * d.step * 1000), spanSec);
    svg.append(t);
  }
  const hover = svgEl("rect", { class: "hover", y: top, height: plotH, width: slot, visibility: "hidden" });
  svg.append(hover);
  for (let i = 0; i < n; i++) {
    const q = d.queries[i], b = d.blocked[i];
    if (!q) continue;
    const x = left + slot * i + (slot - barW) / 2;
    const yb = y(b), yq = y(q);
    // A 2px gap between the segments when there is room for it.
    const gap = b && q > b && yb - yq > 3 ? 2 : 0;
    if (b) svg.append(svgEl("rect", { x, y: yb, width: barW, height: top + plotH - yb, fill: "var(--series-2)" }));
    if (q > b) svg.append(svgEl("rect", { x, y: yq, width: barW, height: Math.max(0, yb - yq - gap), fill: "var(--series-1)" }));
  }
  const tip = document.createElement("div");
  tip.className = "tip";
  tip.hidden = true;
  svg.addEventListener("mousemove", (e) => {
    const r = svg.getBoundingClientRect();
    const i = Math.floor((e.clientX - r.left - left) / slot);
    if (i < 0 || i >= n) { hover.setAttribute("visibility", "hidden"); tip.hidden = true; return; }
    hover.setAttribute("x", left + slot * i);
    hover.setAttribute("visibility", "visible");
    const from = new Date(start + i * d.step * 1000), to = new Date(from.getTime() + d.step * 1000);
    const q = d.queries[i], b = d.blocked[i];
    tip.textContent = `${bucketLabel(from, spanSec)}–${clock(to)} · ${fmt(q)} queries · ${fmt(b)} blocked` + (q ? ` (${(100 * b / q).toFixed(1)} %)` : "");
    tip.hidden = false;
    const x = left + slot * (i + 0.5);
    tip.style.left = Math.min(Math.max(0, x - tip.offsetWidth / 2), W - tip.offsetWidth) + "px";
  });
  svg.addEventListener("mouseleave", () => { hover.setAttribute("visibility", "hidden"); tip.hidden = true; });
  box.setAttribute("aria-label", `Queries per ${span(d.step)}: ${fmt(d.total)} in total, ${fmt(d.total_blocked)} blocked`);
  box.replaceChildren(svg, tip);
}

window.addEventListener("resize", () => { if (currentPage === "queries" && statsData) renderChart(); });

// --- query log search ---

// query is the last search's, so Older goes on with it even if the
// filters were edited since.
// seen holds the queries of the newest page, so Live can tell new ones.
// count is how many queries the rows hold; trimmed is set once Live
// dropped old rows, which leaves Older's cursor pointing past a gap.
const logState = { next: "", query: "", seq: 0, loaded: false, seen: new Set(), count: 0, through: null, trimmed: false };

// Live keeps at most this many rows, dropping the oldest.
const logMaxRows = 1000;

// queryKey identifies one logged query.
function queryKey(e) {
  return [e.time, e.name, e.type, e.client].join("|");
}

// logKey is what repeats share to be grouped into one row.
function logKey(e) {
  return [e.name, e.via || "", e.client, e.result, e.source || "", e.rcode].join("|");
}

function logQuery() {
  const p = new URLSearchParams();
  const name = $("log-name").value.trim(), client = $("log-client").value.trim(), result = $("log-result").value;
  if (name) p.set("name", name);
  if (client) p.set("client", client);
  if (result) p.set("result", result);
  return p.toString();
}

// searchLog loads the newest matching queries, or with more the next
// older page. A newer search wins over one still running.
async function searchLog(more = false) {
  const seq = ++logState.seq;
  const btn = $("log-more");
  btn.disabled = true;
  const query = more ? logState.query : logQuery();
  const before = more ? "&before=" + encodeURIComponent(logState.next) : "";
  const { ok, data } = await api("GET", "/api/queries?" + query + before);
  if (seq !== logState.seq) return;
  ++logState.seq;
  btn.disabled = false;
  const msg = $("log-msg");
  if (!ok || !data) {
    setMsg(msg, "bad", (data && data.error) || "Search failed");
    return;
  }
  logState.loaded = true;
  logState.query = query;
  const rows = $("log-rows");
  if (!more) {
    rows.replaceChildren();
    logState.seen = new Set(data.entries.map(queryKey));
    logState.count = 0;
    logState.trimmed = false;
  }
  // Entries come newest first, so a repeat joins the row above it.
  for (const e of data.entries) {
    if (!mergeRow(rows.lastElementChild, e, logKey(e))) rows.append(logRow(e));
  }
  logState.count += data.entries.length;
  logState.next = data.next;
  logState.through = data.through;
  showLogMsg();
}

function showLogMsg() {
  const n = logState.count;
  $("log-more").hidden = !logState.next || logState.trimmed;
  let text = n ? fmt(n) + (n === 1 ? " query" : " queries") : "No queries match";
  if (logState.trimmed) text += ", the newest ones. Search again to see older ones.";
  else if (logState.through) text += ", searched back to " + new Date(logState.through).toLocaleString() + ". Older searches further back.";
  else if (logState.next) text += ". Older shows more.";
  else text += n ? ", all there are." : " in the kept history.";
  setMsg($("log-msg"), "", text);
}

// liveLog adds the queries logged since the last look at the top, so the
// table keeps its scroll position, older pages and buttons while it updates.
let liveBusy = false;
async function liveLog() {
  if (liveBusy || !logState.loaded || (authRequired && !authenticated)) return;
  liveBusy = true;
  try {
    const seq = logState.seq;
    const query = logState.query;
    const { ok, data } = await api("GET", "/api/queries?" + query);
    if (!ok || !data || seq !== logState.seq || query !== logState.query) return;
    // Newest first: the new ones are those before the first one seen.
    const fresh = [];
    for (const e of data.entries) {
      if (logState.seen.has(queryKey(e))) break;
      fresh.push(e);
    }
    if (logState.seen.size && fresh.length === data.entries.length) {
      // None was seen: more than a page arrived, and adding it above the
      // rows shown would hide the queries in between. Start over instead.
      await searchLog();
      return;
    }
    logState.seen = new Set(data.entries.map(queryKey));
    if (!fresh.length) return;
    const rows = $("log-rows");
    const box = rows.closest(".scroll");
    const before = box.scrollHeight;
    const added = [];
    let top = rows.firstElementChild;
    for (const e of fresh.reverse()) {
      if (mergeRow(top, e, logKey(e))) {
        if (!added.includes(top)) flash(top);
        continue;
      }
      top = logRow(e);
      top.className = "new";
      added.push(top);
    }
    rows.prepend(...added.reverse());
    if (box.scrollTop > 0) box.scrollTop += box.scrollHeight - before;
    logState.count += fresh.length;
    while (rows.rows.length > logMaxRows) {
      logState.count -= Number(rows.lastElementChild.dataset.hits);
      rows.lastElementChild.remove();
      logState.trimmed = true;
    }
    showLogMsg();
  } finally {
    liveBusy = false;
  }
}

function logTime(when) {
  const t = new Date(when);
  const time = t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" });
  if (t.toDateString() === new Date().toDateString()) return time;
  return t.toLocaleDateString([], { month: "short", day: "numeric" }) + " " + time;
}

function resultText(e) {
  switch (e.result) {
    case "blocked": return ["blocked", "Blocked · " + sourceLabel(e.source)];
    case "cname": return ["blocked", "Blocked (CNAME) · " + sourceLabel(e.source)];
    case "allowed": return ["allowed", "Allowed"];
    case "safesearch": return ["allowed", "SafeSearch"];
    case "signal": return ["", "NXDOMAIN (signal)"];
  }
  return ["", e.rcode === "NOERROR" ? "Resolved" : String(e.rcode)];
}

function logRow(e) {
  const tr = document.createElement("tr");
  const td = (cls, text) => {
    const c = document.createElement("td");
    c.className = cls;
    if (text !== undefined) c.textContent = text;
    tr.append(c);
    return c;
  };
  tr.dataset.key = logKey(e);
  tr.dataset.first = tr.dataset.last = String(new Date(e.time).getTime());
  tr.dataset.hits = "1";
  tr.dataset.types = e.type;
  tr.dataset.ms = String(e.ms);
  const time = td("time");
  time.append(document.createElement("span"));
  const hits = document.createElement("span");
  hits.className = "hits";
  time.append(hits);
  const name = td("name");
  name.title = e.name + (e.via ? " via CNAME " + e.via : "");
  const a = document.createElement("span");
  a.className = "link";
  a.textContent = e.name;
  a.addEventListener("click", () => checkDomain(e.name, e.client));
  name.append(a);
  if (e.via) {
    const v = document.createElement("span");
    v.className = "small muted";
    v.textContent = " via " + e.via;
    name.append(v);
  }
  td("type hide-sm", e.type);
  const client = td("client hide-sm");
  if (e.client) {
    const c = document.createElement("span");
    c.className = "link";
    if (e.alias) {
      c.textContent = e.alias;
      c.title = e.client;
      c.addEventListener("click", () => showClientLog(e.client));
      client.append(c);
    } else {
      c.textContent = e.client;
      c.title = "Show only this client's queries";
      c.addEventListener("click", () => showClientLog(e.client));
      client.append(c);
      if (e.note) {
        const n = document.createElement("span");
        n.className = "muted";
        n.textContent = " " + e.note;
        client.append(n);
      }
    }
  }
  const [cls, text] = resultText(e);
  const res = document.createElement("span");
  res.className = "res " + cls;
  res.textContent = text;
  td("result").append(res);
  td("ms hide-sm");
  showHits(tr);
  const act = td("act");
  const isBlocked = e.result === "blocked" || e.result === "cname";
  const btnAction = document.createElement("button");
  btnAction.className = "icon-btn";
  const domainName = e.name.replace(/\.$/, "");
  if (isBlocked) {
    btnAction.title = "Allow " + domainName;
    btnAction.setAttribute("aria-label", "Allow " + domainName);
    btnAction.innerHTML = allowIcon;
    btnAction.addEventListener("click", async () => {
      btnAction.disabled = true;
      const { ok, data } = await appendDomain("allow", domainName);
      if (ok) {
        btnAction.innerHTML = checkIcon;
        btnAction.title = data && data.already_present ? "Already allowed" : "Allowed";
        btnAction.classList.add("done");
        setTimeout(() => { btnAction.innerHTML = allowIcon; btnAction.classList.remove("done"); btnAction.disabled = false; }, 2000);
      } else {
        btnAction.disabled = false;
        alert("Could not allow: " + (data && data.error || "error"));
      }
    });
  } else {
    btnAction.title = "Block " + domainName;
    btnAction.setAttribute("aria-label", "Block " + domainName);
    btnAction.innerHTML = blockIcon;
    btnAction.addEventListener("click", async () => {
      btnAction.disabled = true;
      const listId = targetBlockList();
      const { ok, data } = await appendDomain(listId, domainName);
      if (ok) {
        btnAction.innerHTML = checkIcon;
        btnAction.title = data && data.already_present ? "Already blocked" : "Blocked";
        btnAction.classList.add("done");
        setTimeout(() => { btnAction.innerHTML = blockIcon; btnAction.classList.remove("done"); btnAction.disabled = false; }, 2000);
      } else {
        btnAction.disabled = false;
        alert("Could not block: " + (data && data.error || "error"));
      }
    });
  }
  act.append(btnAction);

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "icon-btn";
  copyBtn.title = "Copy " + domainName;
  copyBtn.setAttribute("aria-label", "Copy " + domainName);
  copyBtn.innerHTML = copyIcon;
  copyBtn.addEventListener("click", async () => {
    const ok = await copyText(domainName);
    if (ok) copyBtn.innerHTML = checkIcon;
    finishCopyFeedback(copyBtn, ok);
  });
  act.append(copyBtn);
  return tr;
}

function showClientLog(client) {
  $("log-client").value = client;
  $("log-name").value = "";
  $("log-result").value = "";
  searchLog();
  $("log-section").scrollIntoView({ behavior: "smooth", block: "start" });
}

$("log-form").addEventListener("submit", (e) => { e.preventDefault(); searchLog(); });
$("log-result").addEventListener("change", () => searchLog());
$("log-more").addEventListener("click", () => searchLog(true));
$("log-export")?.addEventListener("click", () => {
  window.location.href = "/api/queries?" + logQuery() + "&format=csv";
});

$("safesearch-toggle")?.addEventListener("click", async () => {
  const next = $("safesearch-toggle").getAttribute("aria-checked") !== "true";
  const { ok, data } = await api("POST", "/api/safesearch", { enabled: next });
  if (ok) {
    if (lastStatus) lastStatus.safesearch = next;
    $("safesearch-toggle").setAttribute("aria-checked", String(next));
    flashMsg($("safesearch-msg"), "ok", "SafeSearch is now " + (next ? "enabled" : "disabled") + ".");
  } else {
    setMsg($("safesearch-msg"), "bad", "Failed to update SafeSearch: " + (data && data.error));
  }
});

$("rebind-toggle")?.addEventListener("click", async () => {
  const next = $("rebind-toggle").getAttribute("aria-checked") !== "true";
  const { ok, data } = await api("POST", "/api/rebind", { enabled: next });
  if (ok) {
    if (lastStatus) lastStatus.rebind_protect = next;
    $("rebind-toggle").setAttribute("aria-checked", String(next));
    flashMsg($("rebind-msg"), "ok", "DNS rebinding protection is now " + (next ? "enabled" : "disabled") + ".");
  } else {
    setMsg($("rebind-msg"), "bad", "Failed to update rebinding protection: " + (data && data.error));
  }
});

$("block-mode-select")?.addEventListener("change", async () => {
  const mode = $("block-mode-select").value;
  const { ok, data } = await api("POST", "/api/blockmode", { mode });
  if (ok) {
    if (lastStatus) lastStatus.block_mode = mode;
    flashMsg($("block-mode-msg"), "ok", "Block response mode set to " + mode + ".");
  } else {
    setMsg($("block-mode-msg"), "bad", "Failed to update block mode: " + (data && data.error));
  }
});

let logLiveInterval = null;
let logTableHovered = false;

function toggleLiveLog(enable) {
  const btn = $("log-live");
  if (!btn) return;
  const on = enable !== undefined ? enable : btn.getAttribute("aria-checked") !== "true";
  btn.setAttribute("aria-checked", String(on));
  if (on) {
    if (!logLiveInterval) {
      logLiveInterval = setInterval(() => {
        if (currentPage === "queries" && !logTableHovered && !document.hidden) {
          liveLog();
        }
      }, 5000);
    }
    searchLog();
  } else {
    if (logLiveInterval) {
      clearInterval(logLiveInterval);
      logLiveInterval = null;
    }
  }
}

if ($("log-live")) $("log-live").addEventListener("click", () => toggleLiveLog());
// Blocked live shows blocked queries as they come, as Recently blocked does
// when there is no query log.
$("log-blocked-live")?.addEventListener("click", () => {
  $("log-result").value = "blocked";
  toggleLiveLog(true);
});
if ($("log-table")) {
  $("log-table").addEventListener("mouseenter", () => { logTableHovered = true; });
  $("log-table").addEventListener("mouseleave", () => { logTableHovered = false; });
}

// --- pages (Config | Recently blocked | Queries) ---

const PAGES = ["config", "recent", "queries"];
let appStarted = false;
let currentPage = "config";

// renderRecentTab shows Recently blocked only while queries are not being
// logged: otherwise Blocked live on the Queries tab shows the same.
function renderRecentTab(logging) {
  const tab = document.querySelector('.ptab[data-page="recent"]');
  tab.hidden = !!logging;
  if (logging && currentPage === "recent") location.hash = "queries";
}

// recentShown reports whether Recently blocked is in use, so it is polled.
function recentShown() {
  return !(lastStatus && lastStatus.query_log);
}

function showPage(name) {
  if (!PAGES.includes(name)) name = "config";
  currentPage = name;
  for (const t of document.querySelectorAll(".ptab")) t.setAttribute("aria-selected", String(t.dataset.page === name));
  for (const p of document.querySelectorAll(".page")) p.hidden = p.dataset.page !== name;
  if (name === "queries" && appStarted) {
    if (statsData) renderChart();
    refreshStats();
    if (!logState.loaded) searchLog();
  }
  if (name === "config" && appStarted) refreshStats(); // for the Query log settings
  try { localStorage.setItem("noads-page", name); } catch (e) { /* storage unavailable */ }
}

for (const t of document.querySelectorAll(".ptab")) {
  // Changing the hash adds a history entry, so Back returns to the other page.
  t.addEventListener("click", () => { location.hash = t.dataset.page; });
}
window.addEventListener("hashchange", () => showPage(location.hash.slice(1)));

{
  let first = location.hash.slice(1);
  if (!PAGES.includes(first)) {
    try { first = localStorage.getItem("noads-page"); } catch (e) { /* storage unavailable */ }
  }
  showPage(first);
}

$("recent-clear").addEventListener("click", async () => {
  const { ok, data } = await api("POST", "/api/recent/clear");
  if (!ok) {
    const b = $("recent-clear");
    b.textContent = "Clear failed";
    b.title = (data && data.error) || "";
    setTimeout(() => { b.textContent = "Clear"; b.title = "Clear the list for everyone viewing it"; }, 3000);
    return;
  }
  refreshRecent(); // sees the new clear_id and empties the table
});

let authRequired = false;
let authenticated = true;
const loginDialog = $("login-dialog");

if (loginDialog) {
  loginDialog.addEventListener("cancel", (e) => {
    if (authRequired && !authenticated) {
      e.preventDefault();
    }
  });
}

function showLogin() {
  authRequired = true;
  authenticated = false;
  $("logout-btn").hidden = true;
  $("app-view").hidden = true;
  $("header-controls").hidden = true;
  setDisconnected(false);
  toggleLiveLog(false);
  if (loginDialog && !loginDialog.open) {
    $("login-password").value = "";
    $("login-msg").textContent = "";
    loginDialog.showModal();
    $("login-password").focus();
  }
}

async function checkAuth() {
  const { ok, data } = await api("GET", "/api/auth");
  if (ok && data) {
    if (data.hostname) setHost(data.hostname);
    authRequired = data.auth_required;
    authenticated = data.authenticated;
    if (authRequired) {
      if (!authenticated) {
        showLogin();
        return false;
      }
      $("logout-btn").hidden = false;
    } else {
      $("logout-btn").hidden = true;
    }
  }
  return true;
}

$("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const password = $("login-password").value;
  const msg = $("login-msg");
  msg.textContent = "";
  const { ok, data } = await api("POST", "/api/login", { password });
  if (ok) {
    authenticated = true;
    if (loginDialog && loginDialog.open) loginDialog.close();
    $("logout-btn").hidden = false;
    startApp();
  } else {
    msg.textContent = (data && data.error) || "Invalid password";
    $("login-password").focus();
  }
});

$("logout-btn").addEventListener("click", async () => {
  await api("POST", "/api/logout");
  $("log-rows")?.replaceChildren();
  $("recent").replaceChildren();
  recentLast = -1;
  logState.loaded = false;
  showLogin();
});

function tick() {
  if (document.hidden || (authRequired && !authenticated)) return;
  refreshStatus();
  if (recentShown()) refreshRecent();
  if (currentPage === "queries") refreshStats();
}

document.addEventListener("visibilitychange", tick);

function startApp() {
  $("app-view").hidden = false;
  $("header-controls").hidden = false;
  $("logout-btn").hidden = !authRequired;
  for (const ed of Object.values(editors)) if (!ed.version) loadList(ed);
  if (!bl.version) loadBlocklists();
  // Status first, so recent rows can show source names.
  refreshStatus().finally(() => { if (recentShown()) refreshRecent(); });
  if (currentPage === "queries") {
    if (statsData) renderChart();
    refreshStats();
    if (!logState.loaded) searchLog();
  }
  if (currentPage === "config") refreshStats(); // for the Query log settings
  if (!appStarted) {
    appStarted = true;
    setInterval(tick, 5000);
  }
}

checkAuth().then((authed) => {
  if (authed) {
    startApp();
  }
});
