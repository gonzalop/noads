//go:build browser

// Browser tests for the web UI. They run headless Chrome (or Chromium)
// against a real UI server: make test-browser, or
// go test -tags browser -run Browser . Set NOADS_CHROME to the browser's
// path if it is not on PATH; without one the tests are skipped.
//
// Each test serves the page with a script added after app.js. The script
// drives the page and stores what it saw in `out`, which ends up as JSON
// in the page title; Chrome's --dump-dom hands it back. --virtual-time-budget
// makes the script's sleeps instant while waiting for network requests.
package noads

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gonzalop/noads/internal/blocklists"
	"github.com/miekg/dns"
)

func findChrome(t *testing.T) string {
	if p := os.Getenv("NOADS_CHROME"); p != "" {
		return p
	}
	for _, name := range []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("no Chrome or Chromium found; set NOADS_CHROME")
	return ""
}

type browserEnv struct {
	t      *testing.T
	chrome string
	dir    string
	na     *NoAds
	base   string
	script string     // added to the page by /test.html
	logw   *logWriter // writes the queries /test/log adds, if set
}

// newBrowserEnv starts the UI with the downloaded lists blocking
// ads.example.com and *.wild.example. setup, if not nil, runs before the
// lists are loaded.
func newBrowserEnv(t *testing.T, setup func(e *browserEnv)) *browserEnv {
	t.Helper()
	e := &browserEnv{t: t, chrome: findChrome(t), dir: t.TempDir()}
	os.WriteFile(filepath.Join(e.dir, "lists.txt"), []byte("ads.example.com\n*.wild.example\n"), 0644)
	e.na = &NoAds{reloadEvery: time.Minute, recent: newRecentLog(50)}
	e.na.loadSettings(e.dir)
	if setup != nil {
		setup(e)
	}
	e.na.FromDir(e.dir)
	e.na.lastCheck.Store(time.Now().UnixNano())
	u := newWebUI(e.na, e.dir)

	page, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("/", u.handler())
	mux.HandleFunc("/test.html", func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(strings.Replace(string(page), `<script src="app.js"></script>`, harness(e.script), 1)))
	})
	// Test hooks the scripts call: reload the lists, add a blocked query.
	mux.HandleFunc("/test/reload", func(_ http.ResponseWriter, _ *http.Request) { e.na.FromDir(e.dir) })
	mux.HandleFunc("/test/block", func(_ http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if s := e.na.reg().get(q.Get("source")); s != nil {
			s.blocked.Add(1)
		}
		e.na.reg().totalBlocked.Add(1)
		via := q.Get("via")
		if via != "" {
			via = dns.Fqdn(via)
		}
		e.na.recent.add(dns.Fqdn(q.Get("name")), via, dns.TypeA, &net.UDPAddr{IP: net.ParseIP("192.0.2.7")}, q.Get("source"))
	})
	// Logs n blocked queries for name, a millisecond apart, ending now.
	mux.HandleFunc("/test/log", func(_ http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n, _ := strconv.Atoi(q.Get("n"))
		now := time.Now()
		for i := range n {
			e.logw.record(queryEntry{
				at: now.Add(time.Duration(i-n) * time.Millisecond).UnixNano(), name: dns.Fqdn(q.Get("name")),
				qtype: dns.TypeA, client: netip.MustParseAddr("192.0.2.7"), result: resBlocked, by: "lists",
			})
		}
		e.logw.flush()
	})
	mux.HandleFunc("/fixture/list.txt", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "# a list\n0.0.0.0 a.example b.example\n||c.example^\njunk line\n")
	})
	mux.HandleFunc("/fixture/page", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<html><body>not a list</body></html>")
	})

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	e.base = "http://" + ln.Addr().String()
	return e
}

// harness wraps a test script. Before app.js it records JavaScript errors
// and any use of the browser's own dialogs; after it, it runs the script
// and reports out (plus those) in the title.
func harness(script string) string {
	return `<script>
const __errors = [];
window.addEventListener("error", (e) => __errors.push(String(e.message)));
window.addEventListener("unhandledrejection", (e) => __errors.push("unhandled: " + String(e.reason)));
for (const f of ["alert", "confirm", "prompt"]) window[f] = () => { __errors.push("browser " + f + " used"); return null; };
</script>
<script src="app.js"></script>
<script>
const out = {};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const $$ = (sel) => [...document.querySelectorAll(sel)];
const text = (sel) => (document.querySelector(sel) || {}).textContent || "";
const click = (sel) => document.querySelector(sel).click();
const row = (id) => '.source[data-source="' + id + '"] ';
// visible reports whether an element is rendered (not hidden by itself or
// an ancestor); clicking from a script works either way, so tests check it.
const visible = (sel) => { const el = document.querySelector(sel); return !!el && el.offsetParent !== null; };
// menuItems opens a menu and lists its visible items; the menu stays open.
function menuItems(sel) {
  click(sel + " .menu-btn");
  return $$(sel + " .menu-list button").filter((b) => b.offsetParent !== null).map((b) => b.textContent).join("/");
}
async function check(domain) {
  document.getElementById("check-domain").value = domain;
  document.getElementById("check-form").requestSubmit();
  await sleep(300);
  const t = text("#check-msg");
  document.getElementById("check-dialog").close();
  return t;
}
(async () => {
  try {
    await sleep(800); // first status, lists and tabs
` + script + `
  } catch (e) {
    __errors.push("test script: " + e);
  }
  out.errors = __errors;
  document.title = "RESULT:" + JSON.stringify(out);
})();
</script>`
}

var titleRE = regexp.MustCompile(`<title>RESULT:(.*?)</title>`)

// run loads /test.html with script (and hash, e.g. "#recent") and returns
// out. It fails the test on JavaScript errors or browser dialogs.
func (e *browserEnv) run(script, hash string, budget time.Duration) map[string]any {
	e.t.Helper()
	e.script = script
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.chrome, "--headless=new", "--disable-gpu", "--no-sandbox",
		"--user-data-dir="+e.t.TempDir(), fmt.Sprintf("--virtual-time-budget=%d", budget.Milliseconds()),
		"--dump-dom", e.base+"/test.html"+hash)
	dom, err := cmd.Output()
	if err != nil {
		e.t.Fatalf("chrome: %v", err)
	}
	m := titleRE.FindSubmatch(dom)
	if m == nil {
		e.t.Fatalf("no result in the page; did the script finish within the budget?")
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(html.UnescapeString(string(m[1]))), &out); err != nil {
		e.t.Fatalf("result %s: %v", m[1], err)
	}
	if errs, _ := out["errors"].([]any); len(errs) > 0 {
		e.t.Errorf("page errors: %v", errs)
	}
	return out
}

// want checks that out[key] contains each substring.
func want(t *testing.T, out map[string]any, key string, subs ...string) {
	t.Helper()
	got := fmt.Sprint(out[key])
	for _, sub := range subs {
		if !strings.Contains(got, sub) {
			t.Errorf("%s = %q, want it to contain %q", key, got, sub)
		}
	}
}

func TestBrowserLoads(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    out.title = text("h1");
    out.hostname = text("#hostname");
    out.pill = text("#state");
    out.rows = $$("#source-rows .src-name").map((x) => x.textContent).join(",");
    out.groups = [...document.getElementById("source-rows").children].map((x) => x.classList.contains("group") ? "group" : "source").join(",");
    out.tab = $$(".tabs:not(.pages) .tab").filter((x) => x.getAttribute("aria-selected") === "true").map((x) => x.dataset.tab).join();
    out.panel = $$(".panel").filter((x) => !x.hidden).map((x) => x.dataset.list).join();
    out.tabOrder = $$(".tabs:not(.pages) .tab").map((x) => x.dataset.tab).join();
    out.page = $$(".page").filter((x) => !x.hidden).map((x) => x.dataset.page).join();
    // Menus open on click and close with Escape or a click elsewhere.
    click("#header-pause");
    out.menuOpen = !document.querySelector("#pause-all-menu .menu-list").hidden;
    document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape" }));
    out.menuClosed = document.querySelector("#pause-all-menu .menu-list").hidden;
    click(row("lists") + ".more-menu .menu-btn");
    click("main h2");
    out.moreClosed = document.querySelector(row("lists") + ".more-menu .menu-list").hidden;
    // Pause all, then Resume all.
    click('#pause-all-menu [data-min="30"]');
    await sleep(400);
    out.pausedAll = text("#state") + "|" + document.getElementById("header-resume").hidden + "|" + text(row("blocked") + ".pill");
    click("#header-resume");
    await sleep(400);
    out.resumedAll = text("#state") + "|" + document.getElementById("header-resume").hidden;
    // Downloaded lists' build status lives in their tab.
    out.buildInTab = document.getElementById("built").closest(".panel").dataset.list;
    out.ssInit = document.getElementById("safesearch-toggle").getAttribute("aria-checked");
    click("#safesearch-toggle");
    await sleep(400);
    out.ssToggled = document.getElementById("safesearch-toggle").getAttribute("aria-checked") + "|" + text("#safesearch-msg");
    out.rebindInit = document.getElementById("rebind-toggle").getAttribute("aria-checked");
    click("#rebind-toggle");
    await sleep(400);
    out.rebindToggled = document.getElementById("rebind-toggle").getAttribute("aria-checked") + "|" + text("#rebind-msg");
    out.blockModeInit = document.getElementById("block-mode-select").value;
    document.getElementById("block-mode-select").value = "nxdomain";
    document.getElementById("block-mode-select").dispatchEvent(new Event("change"));
    await sleep(400);
    out.blockModeToggled = document.getElementById("block-mode-select").value + "|" + text("#block-mode-msg");
`, "", 4*time.Second)
	hn, _ := os.Hostname()
	hn = strings.ToLower(hn)
	want(t, out, "title", "noads@"+hn)
	want(t, out, "hostname", "@"+hn)
	want(t, out, "pill", "Blocking")
	want(t, out, "rows", "Downloaded lists,Allowed domains,Blocked domains")
	want(t, out, "groups", "source,source,group,source")
	want(t, out, "tab", "blocklists")
	want(t, out, "panel", "blocklists")
	if out["tabOrder"] != "blocklists,allow,custom,blocked" {
		t.Errorf("tab order = %q, want the order of the Sources rows", out["tabOrder"])
	}
	want(t, out, "page", "config")
	want(t, out, "menuOpen", "true")
	want(t, out, "menuClosed", "true")
	want(t, out, "moreClosed", "true")
	want(t, out, "pausedAll", "Not blocking|false|Paused until")
	want(t, out, "resumedAll", "Blocking|true")
	want(t, out, "buildInTab", "blocklists")
	want(t, out, "ssInit", "false")
	want(t, out, "ssToggled", "true|SafeSearch is now enabled.")
	want(t, out, "rebindInit", "true")
	want(t, out, "rebindToggled", "false|DNS rebinding protection is now disabled.")
	want(t, out, "blockModeInit", "zero")
	want(t, out, "blockModeToggled", "nxdomain|Block response mode set to nxdomain.")
}

func TestBrowserNamedLists(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    document.getElementById("new-list-name").value = "Social Media";
    document.getElementById("new-list").requestSubmit();
    await sleep(500);
    out.tabAfterCreate = text(".tab[aria-selected=true]");
    const ta = document.querySelector('.panel[data-list="social-media"] textarea');
    ta.value = "*.social.example\n";
    ta.dispatchEvent(new Event("input"));
    out.dirty = !document.querySelector('.tab[data-tab="social-media"] .dirty').hidden;
    click('.panel[data-list="social-media"] [data-act="save"]');
    await sleep(300);
    out.saved = text('.panel[data-list="social-media"] .msg');
    out.checkBefore = await check("www.social.example");
    await fetch("/test/reload");
    out.checkAfter = await check("www.social.example");

    out.pauseMenu = menuItems(row("social-media") + ".pause-menu");
    click(row("social-media") + '.pause-menu [data-min="5"]');
    await sleep(400);
    out.pausedPill = text(row("social-media") + ".pill");
    out.resumeShown = visible(row("social-media") + '[data-act="resume"]') && !visible(row("social-media") + ".pause-menu");
    out.header = text("#state");
    out.checkPaused = await check("www.social.example");
    click(row("social-media") + '[data-act="resume"]');
    await sleep(400);

    out.fixedMenu = menuItems(row("lists") + ".more-menu");
    click("main h2"); // close it
    out.listMenu = menuItems(row("social-media") + ".more-menu");
    click(row("social-media") + '[data-act="rename"]');
    await sleep(100);
    out.menuClosedAfterItem = !visible(row("social-media") + ".more-menu .menu-list");
    out.renameOpen = document.getElementById("ask-dialog").open;
    document.getElementById("ask-input").value = "Blocked domains";
    document.getElementById("ask-form").requestSubmit();
    await sleep(300);
    out.renameTaken = text("#ask-msg");
    document.getElementById("ask-input").value = "Social";
    document.getElementById("ask-form").requestSubmit();
    await sleep(400);
    out.tabsAfterRename = $$(".tabs:not(.pages) .tab").map((x) => x.firstChild.textContent).join(",");

    menuItems(row("social-media") + ".more-menu");
    click(row("social-media") + '[data-act="delete"]');
    await sleep(100);
    out.deleteText = text("#ask-text");
    out.deleteFocus = document.activeElement.id;
    document.getElementById("ask-form").requestSubmit();
    await sleep(400);
    out.rowsAfterDelete = $$("#source-rows .src-name").map((x) => x.textContent).join(",");
`, "", 8*time.Second)
	want(t, out, "tabAfterCreate", "Social Media")
	want(t, out, "dirty", "true")
	want(t, out, "saved", "Saved.")
	want(t, out, "checkBefore", "is not blocked", "You added it to the “Social Media” list")
	want(t, out, "checkAfter", "is blocked by the “Social Media” list")
	if out["pauseMenu"] != "5 minutes/30 minutes/1 hour/4 hours/Until I resume" {
		t.Errorf("pause menu = %q", out["pauseMenu"])
	}
	if out["fixedMenu"] != "Schedule…/Clients…" {
		t.Errorf("downloaded lists' menu = %q, want only Schedule… and Clients…", out["fixedMenu"])
	}
	if out["listMenu"] != "Schedule…/Clients…/Rename…/Delete…" {
		t.Errorf("named list's menu = %q", out["listMenu"])
	}
	want(t, out, "menuClosedAfterItem", "true")
	want(t, out, "pausedPill", "Paused until")
	want(t, out, "resumeShown", "true")
	want(t, out, "header", "Social Media paused")
	want(t, out, "checkPaused", "has it, but it is paused")
	want(t, out, "renameOpen", "true")
	want(t, out, "renameTaken", "already a list called")
	want(t, out, "tabsAfterRename", "Downloaded lists,Allowed domains,Local DNS,Blocked domains,Social")
	want(t, out, "deleteText", "Delete the list “Social”", "1 entry")
	want(t, out, "deleteFocus", "ask-cancel")
	want(t, out, "rowsAfterDelete", "Downloaded lists,Allowed domains,Blocked domains")
	if _, err := os.Stat(filepath.Join(e.dir, listsDir, "social-media.domains")); !os.IsNotExist(err) {
		t.Error("the deleted list's file still exists")
	}
}

func TestBrowserSchedule(t *testing.T) {
	e := newBrowserEnv(t, func(e *browserEnv) {
		s, err := e.na.createList(e.dir, "Games")
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(listPath(e.dir, s), []byte("*.games.example\n"), 0644)
	})
	out := e.run(`
    const hhmm = (h) => String((new Date().getHours() + h + 24) % 24).padStart(2, "0") + ":00";
    async function schedule(fill) {
      menuItems(row("games") + ".more-menu");
      click(row("games") + '[data-act="schedule"]');
      await sleep(100);
      fill(document.querySelector(row("games") + ".sched-editor"));
      click(row("games") + '[data-act="save-schedule"]');
      await sleep(400);
    }
    // Every day, from 2 to 3 hours from now: off now.
    await schedule((ed) => {
      const w = ed.querySelector(".window");
      w.querySelectorAll('.day[aria-pressed="false"]').forEach((b) => b.click());
      w.querySelector(".from").value = hhmm(2);
      w.querySelector(".to").value = hhmm(3);
    });
    out.offPill = text(row("games") + ".pill");
    out.offClass = document.querySelector(row("games") + ".pill").className;
    out.desc = text(row("games") + ".src-desc");
    out.header = text("#state");
    out.checkOff = await check("x.games.example");
    // From an hour ago to 2 hours from now: on.
    await schedule((ed) => {
      const w = ed.querySelector(".window");
      w.querySelector(".from").value = hhmm(-1);
      w.querySelector(".to").value = hhmm(2);
    });
    out.onPill = text(row("games") + ".pill");
    out.checkOn = await check("x.games.example");
    // No days: refused.
    click(row("games") + '[data-act="schedule"]');
    await sleep(100);
    $$(row("games") + '.day[aria-pressed="true"]').forEach((b) => b.click());
    click(row("games") + '[data-act="save-schedule"]');
    await sleep(300);
    out.invalid = text(row("games") + ".sched-editor .msg");
    click(row("games") + '[data-act="cancel-schedule"]');
    // Paused until resumed: amber "Paused", then Resume brings it back.
    click(row("games") + '.pause-menu [data-min="forever"]');
    await sleep(400);
    out.forever = text(row("games") + ".pill") + "|" + document.querySelector(row("games") + ".pill").className
      + "|" + visible(row("games") + '[data-act="resume"]') + "|" + visible(row("games") + ".pause-menu");
    click(row("games") + '[data-act="resume"]');
    await sleep(400);
    out.resumed = text(row("games") + ".pill");
`, "", 6*time.Second)
	want(t, out, "offPill", "Off until")
	want(t, out, "offClass", "bad")
	want(t, out, "desc", "Daily")
	want(t, out, "header", "Blocking") // being outside a schedule is not flagged
	want(t, out, "checkOff", "is not blocked", "scheduled off until")
	want(t, out, "onPill", "On until")
	want(t, out, "checkOn", "is blocked by the “Games” list")
	want(t, out, "invalid", "no days")
	want(t, out, "forever", "Paused|pill warn|true|false")
	want(t, out, "resumed", "On until")
}

func TestBrowserRecent(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    await fetch("/test/block?name=ads.example.com&source=lists");
    await fetch("/test/block?name=mine.example&source=blocked");
    await sleep(5500); // next update
    click('.ptab[data-page="recent"]');
    await sleep(200);
    out.hash = location.hash;
    out.total = text("#recent-total");
    out.rows = $$("#recent .link").map((x) => x.textContent).join(",");
    out.sources = $$("#recent td:nth-child(5)").map((x) => x.textContent).join(",");
    click("#recent .link");
    await sleep(400);
    out.check = text("#check-msg");
    document.getElementById("check-dialog").close();
    // Copy cannot reach the clipboard from a script; it must fall back
    // to selecting the name.
    const copy = document.querySelector("#recent td:last-child button");
    copy.click();
    await sleep(1300);
    out.copy = copy.textContent + "|" + getSelection().toString();
    click("#recent-clear");
    await sleep(400);
    out.afterClear = $$("#recent tr").length + "|" + text("#recent-empty");
    history.back();
    await sleep(200);
    out.back = location.hash + "|" + $$(".page").filter((x) => !x.hidden).map((x) => x.dataset.page).join();
`, "", 12*time.Second)
	want(t, out, "hash", "#recent")
	want(t, out, "total", "2 blocked ·")
	want(t, out, "rows", "mine.example,ads.example.com")
	want(t, out, "sources", "Blocked domains,Lists")
	want(t, out, "check", "mine.example")
	want(t, out, "copy", "mine.example")
	want(t, out, "afterClear", "0|Nothing blocked since the list was cleared.")
	want(t, out, "back", "|config")
}

func TestBrowserDownloadedLists(t *testing.T) {
	allowLocalChecks(t)
	e := newBrowserEnv(t, nil)
	out := e.run(`
    click('.tab[data-tab="blocklists"]');
    out.rows = $$("#bl-rows tr").length;
    out.note = text("#bl-source");
    document.getElementById("bl-url").value = location.origin + "/fixture/list.txt";
    document.getElementById("bl-name").value = "Mine";
    document.getElementById("bl-add").requestSubmit();
    await sleep(500);
    out.check = text("#bl-check-msg");
    document.querySelector("#bl-check-msg button").click();
    await sleep(100);
    out.dirty = !document.querySelector('.tab[data-tab="blocklists"] .dirty').hidden;
    click("#bl-save-rebuild");
    await sleep(400);
    out.saved = text("#bl-msg");
    document.getElementById("bl-url").value = location.origin + "/fixture/page";
    document.getElementById("bl-add").requestSubmit();
    await sleep(500);
    out.html = text("#bl-check-msg");
`, "", 5*time.Second)
	want(t, out, "rows", "3")
	want(t, out, "note", "built-in defaults")
	want(t, out, "check", "3 domains", "1 line skipped")
	want(t, out, "dirty", "true")
	want(t, out, "saved", "Rebuild requested")
	want(t, out, "html", "Not added", "web page")
	data, err := os.ReadFile(filepath.Join(e.dir, "blocklists.json"))
	if err != nil || !strings.Contains(string(data), `"name": "Mine"`) {
		t.Errorf("blocklists.json: %s %v", data, err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, rebuildFile)); err != nil {
		t.Errorf("no rebuild requested: %v", err)
	}
}

func TestBrowserAllowlist(t *testing.T) {
	e := newBrowserEnv(t, func(e *browserEnv) {
		os.WriteFile(filepath.Join(e.dir, allowFile), []byte("cdn.wild.example\n"), 0644)
	})
	out := e.run(`
    out.exempt = await check("cdn.wild.example");
    out.blocked = await check("x.wild.example");
    click(row("allow") + '.pause-menu [data-min="5"]');
    await sleep(400);
    out.paused = await check("cdn.wild.example");
`, "", 4*time.Second)
	want(t, out, "exempt", "is not blocked: your allowed list exempts it")
	want(t, out, "blocked", "is blocked by the downloaded lists")
	want(t, out, "paused", "is blocked by the downloaded lists", "Your allowed list has it, but it is paused")
}

// A query blocked through its CNAME shows the CNAME target, and clicking
// it checks the target, which is the name on a list.
func TestBrowserRecentVia(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    await sleep(300);
    await fetch("/test/block?name=metrics.shop.example&via=x.tracker.example&source=lists");
    await refreshRecent();
    out.name = text("#recent td.name");
    click("#recent .link");
    await sleep(400);
    out.check = text("#check-msg");
`, "", 4*time.Second)
	want(t, out, "name", "metrics.shop.example via CNAME x.tracker.example")
	want(t, out, "check", "x.tracker.example")
}

// A source limited to some clients says so, and checking a domain for a
// client explains why a list that has it does not apply.
func TestBrowserClients(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    await sleep(300);
    const row = document.querySelector('.source[data-source="lists"]');
    click('.source[data-source="lists"] [data-act="clients"]');
    const ed = row.querySelector(".clients-editor");
    out.openDisabled = ed.hidden + "|" + ed.querySelector("textarea").disabled;
    ed.querySelector('input[value="only"]').click();
    ed.querySelector("textarea").value = "192.0.2.7 # tablet\nnot-an-ip";
    click('.source[data-source="lists"] [data-act="save-clients"]');
    await sleep(300);
    out.bad = text('.source[data-source="lists"] .clients-editor .msg');
    ed.querySelector("textarea").value = "192.0.2.7 # tablet\n";
    click('.source[data-source="lists"] [data-act="save-clients"]');
    await sleep(400);
    out.saved = ed.hidden + "|" + text('.source[data-source="lists"] .src-desc');

    checkDomain("ads.example.com", "192.0.2.8");
    await sleep(400);
    out.other = text("#check-msg");
    checkDomain("ads.example.com", "192.0.2.7");
    await sleep(400);
    out.tablet = text("#check-msg");
    document.getElementById("check-dialog").close();

    click('.source[data-source="lists"] [data-act="clients"]');
    out.reopen = ed.querySelector('input[value="only"]').checked + "|" + ed.querySelector("textarea").value;
    ed.querySelector('input[value="all"]').click();
    click('.source[data-source="lists"] [data-act="save-clients"]');
    await sleep(400);
    out.cleared = "[" + text('.source[data-source="lists"] .src-desc') + "]";
`, "", 6*time.Second)
	want(t, out, "openDisabled", "false|true")
	want(t, out, "bad", "Not saved", "not-an-ip")
	want(t, out, "saved", "true|Only for 192.0.2.7 (tablet)")
	want(t, out, "other", "is not blocked for 192.0.2.8", "have it, but only for 192.0.2.7 (tablet)")
	want(t, out, "tablet", "is blocked for 192.0.2.7 by the downloaded lists")
	want(t, out, "reopen", "true|192.0.2.7 # tablet")
	want(t, out, "cleared", "[]")
}

// Updates that overlap (the timer, the tab coming back, Clear) must not add
// the same rows twice.
func TestBrowserRecentOverlappingUpdates(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    await sleep(300);
    await fetch("/test/block?name=ads.example.com&source=lists");
    await Promise.all([refreshRecent(), refreshRecent(), refreshRecent()]);
    out.rows = $$("#recent .link").map((x) => x.textContent).join(",");
`, "", 4*time.Second)
	if got := out["rows"]; got != "ads.example.com" {
		t.Errorf("rows = %q, want one ads.example.com", got)
	}
}

// Text typed while a save is in flight is kept.
func TestBrowserSaveKeepsTyping(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    const ta = document.querySelector('.panel[data-list="allow"] textarea');
    ta.value = "a.example";
    ta.dispatchEvent(new Event("input"));
    click('.panel[data-list="allow"] [data-act="save"]');
    ta.value += "\nb.example"; // typed before the answer arrives
    ta.dispatchEvent(new Event("input"));
    await sleep(400);
    out.text = ta.value;
    out.msg = text('.panel[data-list="allow"] .msg');
`, "", 4*time.Second)
	if got := out["text"]; got != "a.example\nb.example" {
		t.Errorf("text = %q, want the typing kept", got)
	}
	want(t, out, "msg", "Saved.")
}

// A double-clicked Save saves once instead of reporting a conflict.
func TestBrowserDoubleSave(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    const p = '.panel[data-list="allow"] ';
    const ta = document.querySelector(p + "textarea");
    await sleep(300);
    ta.value = "a.example\n";
    ta.dispatchEvent(new Event("input"));
    click(p + '[data-act="save"]');
    click(p + '[data-act="save"]');
    await sleep(400);
    out.msg = text(p + ".msg");
`, "", 4*time.Second)
	want(t, out, "msg", "Saved.")
}

// Save and Discard are enabled only while a list has unsaved changes.
func TestBrowserListButtonsFollowChanges(t *testing.T) {
	e := newBrowserEnv(t, func(e *browserEnv) {
		os.WriteFile(filepath.Join(e.dir, allowFile), []byte("a.example\n"), 0644)
	})
	out := e.run(`
    const p = '.panel[data-list="allow"] ';
    const ta = document.querySelector(p + "textarea");
    const state = () => ["save", "revert"].map((a) => document.querySelector(p + '[data-act="' + a + '"]').disabled ? "off" : "on").join(",");
    await sleep(300);
    out.loaded = state();
    ta.value += "b.example\n";
    ta.dispatchEvent(new Event("input"));
    out.edited = state();
    ta.value = "a.example\n"; // typed back to what is saved
    ta.dispatchEvent(new Event("input"));
    out.undone = state();
    ta.value += "b.example\n";
    ta.dispatchEvent(new Event("input"));
    click(p + '[data-act="save"]');
    await sleep(400);
    out.saved = state();
`, "", 4*time.Second)
	want(t, out, "loaded", "off,off")
	want(t, out, "edited", "on,on")
	want(t, out, "undone", "off,off")
	want(t, out, "saved", "off,off")
}

// Rebuild sits next to Save and rebuild and asks for a rebuild.
func TestBrowserRebuild(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    click('.tab[data-tab="blocklists"]');
    const btn = document.getElementById("rebuild");
    out.visible = visible("#rebuild");
    out.next = btn.previousElementSibling.id;
    click("#rebuild");
    await sleep(400);
    out.msg = text("#rebuild-msg");
`, "", 4*time.Second)
	want(t, out, "visible", "true")
	want(t, out, "next", "bl-save-rebuild")
	want(t, out, "msg", "Rebuild requested")
	if _, err := os.Stat(filepath.Join(e.dir, rebuildFile)); err != nil {
		t.Errorf("no rebuild requested: %v", err)
	}
}

// The Last build column says when each list's content last changed.
func TestBrowserListChanged(t *testing.T) {
	url := blocklists.Default[0].URL
	e := newBrowserEnv(t, func(e *browserEnv) {
		now := time.Now().UTC()
		st := fmt.Sprintf(`{"ok":true,"started":%q,"finished":%q,"lists":[{"url":%q,"entries":1234,"status":"not_modified","changed":%q}]}`,
			now.Format(time.RFC3339), now.Format(time.RFC3339), url, now.Add(-72*time.Hour).Format(time.RFC3339))
		os.WriteFile(filepath.Join(e.dir, statusFile), []byte(st), 0644)
	})
	out := e.run(`
    click('.tab[data-tab="blocklists"]');
    await sleep(300);
    const cell = document.querySelector('#bl-rows tr[data-url="`+url+`"] .result');
    out.text = cell.firstChild.textContent + "|" + cell.lastElementChild.textContent;
    out.title = cell.title;
    // Each line fits on one line on a desktop-width page.
    const lines = (node) => { const r = document.createRange(); r.selectNodeContents(node); return r.getClientRects().length; };
    out.wraps = lines(cell.firstChild) + "|" + lines(cell.lastElementChild);
`, "", 4*time.Second)
	want(t, out, "text", "1,234 domains|Changed 3 days ago")
	want(t, out, "wraps", "1|1")
	want(t, out, "title", "Content last changed")
}

func TestBrowserSuggestedBlocklists(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    click('.tab[data-tab="blocklists"]');
    await sleep(200);
    out.saveDisabledInitial = document.getElementById("bl-save-rebuild").disabled ? "true" : "false";
    click('#bl-suggested');
    await sleep(300);
    const dlg = document.getElementById("suggested-dialog");
    out.dialogOpen = dlg.open ? "true" : "false";
    const items = dlg.querySelectorAll(".suggested-item");
    out.itemCount = items.length.toString();

    // Default list (StevenBlack Unified) should show as Added
    const defRow = Array.from(items).find(el => el.textContent.includes("StevenBlack Unified"));
    out.defAdded = defRow ? defRow.querySelector("button").textContent : "";

    // Find an unadded list (e.g. OISD Big) and click Add
    const oisdRow = Array.from(items).find(el => el.textContent.includes("OISD Big"));
    const oisdLink = oisdRow ? oisdRow.querySelector("a.list-link") : null;
    out.oisdLinkHref = oisdLink ? oisdLink.href : "";
    out.oisdLinkTarget = oisdLink ? oisdLink.target : "";
    const oisdBtn = oisdRow ? oisdRow.querySelector("button") : null;
    out.oisdInitial = oisdBtn ? oisdBtn.textContent : "";
    if (oisdBtn) oisdBtn.click();
    await sleep(200);
    out.oisdAfter = oisdBtn ? oisdBtn.textContent : "";

    // Check that it was added to bl-rows
    const blRow = document.querySelector('#bl-rows tr[data-url="https://big.oisd.nl"]');
    const blLink = blRow ? blRow.querySelector("a.list-link") : null;
    out.blLinkHref = blLink ? blLink.href : "";
    out.blLinkTarget = blLink ? blLink.target : "";
    out.hasBlRow = blRow ? "true" : "false";
    out.dirty = !document.querySelector('.tab[data-tab="blocklists"] .dirty').hidden ? "true" : "false";
    out.saveDisabledAfter = document.getElementById("bl-save-rebuild").disabled ? "true" : "false";

    click('#suggested-close');
    await sleep(200);
    out.dialogClosed = !dlg.open ? "true" : "false";
`, "", 5*time.Second)
	want(t, out, "dialogOpen", "true")
	want(t, out, "saveDisabledInitial", "true")
	want(t, out, "defAdded", "Added")
	want(t, out, "oisdInitial", "Add")
	want(t, out, "oisdAfter", "Added")
	want(t, out, "oisdLinkHref", "https://big.oisd.nl")
	want(t, out, "oisdLinkTarget", "_blank")
	want(t, out, "hasBlRow", "true")
	want(t, out, "blLinkHref", "https://big.oisd.nl")
	want(t, out, "blLinkTarget", "_blank")
	want(t, out, "dirty", "true")
	want(t, out, "saveDisabledAfter", "false")
	want(t, out, "dialogClosed", "true")
}

func TestBrowserAuth(t *testing.T) {
	e := newBrowserEnv(t, func(_ *browserEnv) {
		t.Setenv("NOADS_PASSWORD", "testpass")
	})
	out := e.run(`
    // On load, login dialog is open and logout button is hidden
    out.dialogOpen = document.getElementById("login-dialog").open.toString();
    out.logoutHidden = document.getElementById("logout-btn").hidden.toString();

    // Bad password fails
    document.getElementById("login-password").value = "wrongpass";
    document.getElementById("login-form").dispatchEvent(new Event("submit", { cancelable: true }));
    await sleep(300);
    out.badMsg = text("#login-msg");
    out.stillOpen = document.getElementById("login-dialog").open.toString();

    // Correct password logs in, and loads the recently blocked rows
    await fetch("/test/block?name=ads.example.com&source=lists");
    document.getElementById("login-password").value = "testpass";
    document.getElementById("login-form").dispatchEvent(new Event("submit", { cancelable: true }));
    await sleep(400);
    out.loggedInOpen = document.getElementById("login-dialog").open.toString();
    out.logoutVisible = (!document.getElementById("logout-btn").hidden).toString();
    out.statePill = text("#state");
    out.recentBefore = $$("#recent tr").length.toString();

    // Click logout: the blocked rows leave the page with it
    click("#logout-btn");
    await sleep(300);
    out.recentAfter = $$("#recent tr").length.toString();
    out.afterLogoutOpen = document.getElementById("login-dialog").open.toString();
    out.afterLogoutHidden = document.getElementById("logout-btn").hidden.toString();
    out.afterLogoutAppViewHidden = document.getElementById("app-view").hidden.toString();
`, "", 5*time.Second)
	want(t, out, "dialogOpen", "true")
	want(t, out, "logoutHidden", "true")
	want(t, out, "badMsg", "invalid password")
	want(t, out, "stillOpen", "true")
	want(t, out, "loggedInOpen", "false")
	want(t, out, "logoutVisible", "true")
	want(t, out, "statePill", "Blocking")
	want(t, out, "afterLogoutOpen", "true")
	want(t, out, "afterLogoutHidden", "true")
	want(t, out, "afterLogoutAppViewHidden", "true")
	want(t, out, "recentBefore", "1")
	want(t, out, "recentAfter", "0")
}

func TestBrowserHelpDialog(t *testing.T) {
	e := newBrowserEnv(t, func(_ *browserEnv) {
		t.Setenv("NOADS_PASSWORD", "testpass")
	})
	out := e.run(`
    // On load, login dialog is open
    out.loginOpen = document.getElementById("login-dialog").open.toString();

    // Click "How it works" on login dialog opens help dialog
    click("#login-help-open");
    await sleep(200);
    out.helpOpenFromLogin = document.getElementById("help-dialog").open.toString();

    // Close help dialog
    click("#help-close");
    await sleep(200);
    out.helpClosed = document.getElementById("help-dialog").open.toString();
    out.loginStillOpen = document.getElementById("login-dialog").open.toString();

    // Log in
    document.getElementById("login-password").value = "testpass";
    document.getElementById("login-form").dispatchEvent(new Event("submit", { cancelable: true }));
    await sleep(400);

    // Open help dialog from header
    click("#help-open");
    await sleep(200);
    out.helpOpenFromHeader = document.getElementById("help-dialog").open.toString();

    // Close help dialog again
    click("#help-close");
    await sleep(200);
    out.helpClosedAgain = document.getElementById("help-dialog").open.toString();
`, "", 5*time.Second)
	want(t, out, "loginOpen", "true")
	want(t, out, "helpOpenFromLogin", "true")
	want(t, out, "helpClosed", "false")
	want(t, out, "loginStillOpen", "true")
	want(t, out, "helpOpenFromHeader", "true")
	want(t, out, "helpClosedAgain", "false")
}

// TestBrowserStaleStatus checks that a status response that comes back after
// a newer one does not undo it: a list created in between stays on screen.
func TestBrowserStaleStatus(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    await sleep(300);
    // The first status response is held until the test releases it, after
    // a newer one has been applied.
    const realFetch = window.fetch;
    let release, fetched;
    const gate = new Promise((r) => { release = r; });
    const gotOld = new Promise((r) => { fetched = r; });
    let first = true;
    window.fetch = async (...args) => {
      const hold = first && String(args[0]) === "/api/status";
      if (hold) first = false;
      const res = await realFetch(...args);
      if (hold) { fetched(); await gate; }
      return res;
    };
    const old = refreshStatus(); // gets the status before the list exists
    await gotOld;
    const { data } = await api("POST", "/api/sources", { name: "Later" });
    await refreshStatus();
    out.before = String(!!document.querySelector(row(data.id)));
    release();
    await old;
    out.after = String(!!document.querySelector(row(data.id)));
`, "", 5*time.Second)
	want(t, out, "before", "true")
	want(t, out, "after", "true")
}

// TestBrowserBlocklistEditDuringSave checks that an edit made while the
// blocklists are saving is kept and still marked unsaved.
func TestBrowserBlocklistEditDuringSave(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    click('.tab[data-tab="blocklists"]');
    await sleep(200);
    // The save's response is held until the test has made its edit.
    const realFetch = window.fetch;
    let release, sent;
    const gate = new Promise((r) => { release = r; });
    const saving = new Promise((r) => { sent = r; });
    window.fetch = async (...args) => {
      const put = String(args[0]) === "/api/blocklists" && args[1] && args[1].method === "PUT";
      const res = await realFetch(...args);
      if (put) { sent(); await gate; }
      return res;
    };
    const boxes = () => $$("#bl-rows input[type=checkbox]");
    boxes()[0].click();
    const save = saveBlocklists(false);
    await saving;
    boxes()[1].click();
    release();
    await save;
    out.box = String(boxes()[1].checked);
    out.dirty = String(!document.querySelector('.tab[data-tab="blocklists"] .dirty').hidden);
    out.msg = text("#bl-msg");
`, "", 5*time.Second)
	want(t, out, "box", "false")
	want(t, out, "dirty", "true")
	want(t, out, "msg", "not saved yet")
	data, err := os.ReadFile(filepath.Join(e.dir, "blocklists.json"))
	if err != nil || strings.Count(string(data), `"disabled": true`) != 1 {
		t.Errorf("blocklists.json should have only the first list off: %s %v", data, err)
	}
}

func TestBrowserQueries(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    click('.ptab[data-page="queries"]');
    await sleep(300);
    out.off = document.getElementById("stats-off").hidden + "|" + document.getElementById("stats-body").hidden;
`, "", 3*time.Second)
	want(t, out, "off", "false|true")

	for range 3 {
		e.na.qlog, _ = writeLog(t, time.Now().Add(-10*time.Minute), 6) // q0-q5 from 192.168.1.1 and .2
		// Only the counts below: writing may have saved the previous hour's.
		os.RemoveAll(filepath.Join(e.na.qlog.dir, "sum"))
		now := time.Now()
		s := newHourSum(now.Truncate(time.Hour))
		for range 30 {
			s.count(now, "www.example", "192.0.2.7", false, "", 0, 0)
		}
		for range 10 {
			s.count(now, "ads.example.com", "192.0.2.8", true, "lists", 0, 0)
		}
		e.na.qlog.cur = s
		sc, _ := parseClients([]string{"192.0.2.7 # tablet", "192.168.1.2 # phone"}, false)
		e.na.reg().get(firstListID).scope.Store(sc)
		out = e.run(`
    out.tiles = $$(".tile .v").map((x) => x.textContent).join("|");
    out.bars = $$("#st-chart rect[fill]").length;
    out.domains = $$("#st-domains td.name").map((x) => x.textContent).join(",");
    out.blocked = text("#st-top-blocked td.name");
    out.clients = $$("#st-clients td.name").map((x) => x.textContent).join(",");
    out.pct = $$("#st-clients td.pct").map((x) => x.textContent).join(",");
    out.sources = $$("#st-sources td.name").map((x) => x.textContent).join(",");
    out.log = $$("#log-rows td.name").map((x) => x.textContent).join(",");
    out.logMsg = text("#log-msg");
    out.logFirst = $$("#log-rows tr:first-child td").map((x) => x.textContent).slice(2).join("|");
    $$("#log-rows td.client .link").find((x) => x.textContent === "192.168.1.2").click();
    await sleep(300);
    out.byClient = document.getElementById("log-client").value + "|" + $$("#log-rows td.name").map((x) => x.textContent).join(",");
    document.getElementById("log-result").value = "blocked";
    document.getElementById("log-result").dispatchEvent(new Event("change"));
    await sleep(300);
    out.blockedRows = $$("#log-rows td.name").map((x) => x.textContent).join(",") + "|" + text("#log-rows .res.blocked");
    document.getElementById("log-client").value = "tablet";
    document.getElementById("log-form").requestSubmit();
    await sleep(300);
    out.badClient = text("#log-msg");
    $$("#st-clients .link")[0].click();
    await sleep(300);
    out.topClient = document.getElementById("log-client").value + "|" + document.getElementById("log-result").value + "|" + $$("#log-rows tr").length;
    out.label = document.getElementById("st-chart").getAttribute("aria-label");
    const svg = document.querySelector("#st-chart svg");
    const r = svg.getBoundingClientRect();
    svg.dispatchEvent(new MouseEvent("mousemove", { clientX: r.right - 2, clientY: r.top + 50 }));
    out.tip = text("#st-chart .tip");
    click('#stats-range [data-range="1h"]');
    await sleep(300);
    out.pressed = $$('#stats-range [aria-pressed="true"]').map((x) => x.dataset.range).join();
    out.titles = $$("#stats-range button").map((x) => x.title).join("|");
    out.buckets = document.getElementById("st-chart").getAttribute("aria-label");
    out.stored = localStorage.getItem("noads-range");
    click("#st-top-blocked .link");
    await sleep(400);
    out.check = text("#check-msg");
`, "#queries", 4*time.Second)
		if time.Now().Truncate(15*time.Minute) != now.Truncate(15*time.Minute) {
			continue // crossed a 15-minute bucket boundary; retry with fresh counts
		}
		break
	}
	want(t, out, "tiles", "40|10|25.0 %|–")
	want(t, out, "bars", "2")
	want(t, out, "domains", "www.example,ads.example.com")
	want(t, out, "blocked", "ads.example.com")
	want(t, out, "clients", "192.0.2.7 tablet,192.0.2.8")
	want(t, out, "pct", "0 %,100 %")
	want(t, out, "sources", "Downloaded lists")
	want(t, out, "log", "q5.example,q4.example,q3.example,q2.example,q1.example,q0.example")
	want(t, out, "logMsg", "6 queries, all there are.")
	want(t, out, "logFirst", "A|192.168.1.2 phone|Resolved|0.0")
	want(t, out, "byClient", "192.168.1.2|q5.example,q3.example,q1.example")
	want(t, out, "blockedRows", "q3.example|Blocked · Lists")
	want(t, out, "badClient", `"tablet" is not an IP address`)
	want(t, out, "topClient", "192.0.2.7||0")
	want(t, out, "label", "Queries per 15 min: 40 in total, 10 blocked")
	want(t, out, "tip", "40 queries · 10 blocked (25.0 %)")
	want(t, out, "pressed", "1h")
	want(t, out, "titles", "Last hour. Updates every 10 s|Last 24 hours. Updates every 30 s|Last 7 days. Updates every 5 min|Last 30 days. Updates every 15 min")
	want(t, out, "buckets", "Queries per 1 min")
	want(t, out, "stored", "1h")
	want(t, out, "check", "ads.example.com")
}

// Time-range buttons follow querylog keep, clamping stale stored ranges and
// recovering if a previously saved custom keep range is no longer valid.
func TestBrowserQueryRanges(t *testing.T) {
	e := newBrowserEnv(t, nil)
	e.na.qlog, _ = writeLog(t, time.Now().Add(-10*time.Minute), 3)

	// keep = 14d: shows 1h, 24h, 7d, 14d; requesting 30d clamps to 14d;
	// requesting an unknown custom range (10d) recovers via 400 fallback.
	e.na.qlog.keep.Store(int64(14 * 24 * time.Hour))
	out := e.run(`
    out.labels14 = $$("#stats-range button").map((x) => x.textContent).join("|");
    out.pressed14 = $$('#stats-range [aria-pressed="true"]').map((x) => x.dataset.range).join();
    setRange("30d");
    await sleep(300);
    out.clamped = $$('#stats-range [aria-pressed="true"]').map((x) => x.dataset.range).join();
    out.label14 = document.getElementById("st-chart").getAttribute("aria-label");
    setRange("10d");
    await sleep(300);
    out.recovered = $$('#stats-range [aria-pressed="true"]').map((x) => x.dataset.range).join() + "|" + String(localStorage.getItem("noads-range"));
`, "#queries", 4*time.Second)
	want(t, out, "labels14", "1 h|24 h|7 days|14 days")
	want(t, out, "pressed14", "24h")
	want(t, out, "clamped", "14d")
	want(t, out, "label14", "Queries per 4 h")
	want(t, out, "recovered", "24h|null")

	// keep = 5d: shows 1h, 24h, 5 days.
	e.na.qlog.keep.Store(int64(5 * 24 * time.Hour))
	out = e.run(`
    out.labels5 = $$("#stats-range button").map((x) => x.textContent).join("|");
    out.pressed5 = $$('#stats-range [aria-pressed="true"]').map((x) => x.dataset.range).join();
    click('#stats-range [data-range="5d"]');
    await sleep(300);
    out.label5 = document.getElementById("st-chart").getAttribute("aria-label");
`, "#queries", 4*time.Second)
	want(t, out, "labels5", "1 h|24 h|5 days")
	want(t, out, "pressed5", "24h")
	want(t, out, "label5", "Queries per 2 h")

	// keep = 1h: shows only 1 h and defaults to 1h.
	e.na.qlog.keep.Store(int64(time.Hour))
	out = e.run(`
    out.labels1 = $$("#stats-range button").map((x) => x.textContent).join("|");
    out.pressed1 = $$('#stats-range [aria-pressed="true"]').map((x) => x.dataset.range).join();
`, "#queries", 4*time.Second)
	want(t, out, "labels1", "1 h")
	want(t, out, "pressed1", "1h")
}

// With the query log on, Recently blocked is hidden and Blocked live shows
// new blocked queries at the top, a client's repeats grouped into one row.
func TestBrowserBlockedLive(t *testing.T) {
	e := newBrowserEnv(t, nil)
	e.na.qlog, e.logw = writeLog(t, time.Now().Add(-10*time.Minute), 6) // q0 and q3 blocked
	out := e.run(`
    out.tab = visible('.ptab[data-page="recent"]') + "|" + location.hash;
    click("#log-blocked-live");
    await sleep(300);
    out.first = document.getElementById("log-result").value + "|" + document.getElementById("log-live").getAttribute("aria-checked") + "|" + $$("#log-rows td.name").map((x) => x.textContent).join(",");
    const kept = document.querySelector("#log-rows tr");
    await fetch("/test/log?name=ads.example.com&n=3");
    await sleep(5500);
    out.rows = $$("#log-rows td.name").map((x) => x.textContent).join(",");
    out.top = text("#log-rows tr:first-child .hits") + "|" + document.querySelector("#log-rows tr").className;
    out.kept = String(kept.isConnected);
    out.msg = text("#log-msg");
    await fetch("/test/log?name=ads.example.com&n=1");
    await sleep(5500);
    out.again = $$("#log-rows tr").length + "|" + text("#log-rows tr:first-child .hits");
    // More than a page at once: the table starts over rather than leave
    // a gap above the rows it had.
    await fetch("/test/log?name=burst.example&n=150");
    await sleep(5500);
    out.burst = $$("#log-rows tr").length + "|" + $$("#log-rows td.name").map((x) => x.textContent).join(",");
`, "#recent", 20*time.Second)
	want(t, out, "tab", "false|#queries")
	want(t, out, "first", "blocked|true|q3.example,q0.example")
	want(t, out, "rows", "ads.example.com,q3.example,q0.example")
	want(t, out, "top", "×3|new")
	want(t, out, "kept", "true")
	want(t, out, "msg", "5 queries")
	want(t, out, "again", "3|×4")
	want(t, out, "burst", "1|burst.example")

	// While logging is off, Recently blocked is back.
	e.na.qlog.off.Store(true)
	out = e.run(`out.tab = visible('.ptab[data-page="recent"]') + "|" + location.hash;`, "#recent", 3*time.Second)
	want(t, out, "tab", "true|#recent")
}

// A repeat split by a page boundary joins its row when Older loads.
func TestBrowserQueryLogOlderGroups(t *testing.T) {
	e := newBrowserEnv(t, nil)
	e.na.qlog, e.logw = writeLog(t, time.Now().Add(-10*time.Minute), 6)
	out := e.run(`
    await fetch("/test/log?name=ads.example.com&n=101");
    document.getElementById("log-form").requestSubmit();
    await sleep(300);
    out.first = $$("#log-rows tr").length + "|" + text("#log-rows tr:first-child .hits");
    click("#log-more");
    await sleep(300);
    out.after = $$("#log-rows tr").length + "|" + text("#log-rows tr:first-child .hits") + "|" + text("#log-msg");
`, "#queries", 4*time.Second)
	want(t, out, "first", "1|×100")
	want(t, out, "after", "7|×101|107 queries, all there are.")
}

// Older goes on with the last search, not with filters typed since.
func TestBrowserQueryLogOlder(t *testing.T) {
	e := newBrowserEnv(t, nil)
	e.na.qlog, _ = writeLog(t, time.Now().Add(-3*time.Hour).Truncate(time.Hour).Add(23*time.Minute), 150)
	out := e.run(`
    out.first = $$("#log-rows tr").length + "|" + text("#log-msg");
    document.getElementById("log-name").value = "q14";
    click("#log-more");
    await sleep(300);
    const rows = $$("#log-rows td.name").map((x) => x.textContent);
    out.after = rows.length + "|" + new Set(rows).size + "|" + rows[100] + "|" + rows[149];
    out.msg = text("#log-msg");
    out.more = document.getElementById("log-more").hidden;
`, "#queries", 4*time.Second)
	want(t, out, "first", "100|100 queries. Older shows more.")
	want(t, out, "after", "150|150|q49.example|q0.example")
	want(t, out, "msg", "150 queries, all there are.")
	want(t, out, "more", "true")
}

func TestBrowserQueryLogSwitch(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    out.noLog = visible("#log-pause-menu") + "|" + visible("#log-resume");
`, "#queries", 3*time.Second)
	want(t, out, "noLog", "false|false")

	e.na.qlog = newQueryLog(time.Hour)
	e.na.qlog.dir = t.TempDir()
	out = e.run(`
    out.on = visible("#log-pause-menu") + "|" + visible("#log-resume") + "|" + visible("#log-state");
    click("#log-pause-menu .menu-btn");
    click('#log-pause-menu [data-min="30"]');
    await sleep(400);
    out.paused = text("#log-state") + "|" + visible("#log-resume") + "|" + visible("#log-pause-menu");
    click("#log-resume");
    await sleep(400);
    out.resumed = visible("#log-state") + "|" + visible("#log-pause-menu");
    click("#log-pause-menu .menu-btn");
    click('#log-pause-menu [data-min="forever"]');
    await sleep(400);
    out.off = text("#log-state");
`, "#queries", 4*time.Second)
	want(t, out, "on", "true|false|false")
	want(t, out, "paused", "Logging is paused until", "|true|false")
	want(t, out, "resumed", "false|true")
	want(t, out, "off", "Logging is off until you resume it.")
	if !e.na.qlog.off.Load() {
		t.Error("not off on the server")
	}
}

// A pause that cannot be saved rolls back and keeps its error on screen.
func TestBrowserQueryLogSwitchNotSaved(t *testing.T) {
	e := newBrowserEnv(t, nil)
	e.na.qlog = newQueryLog(time.Hour)
	e.na.qlog.dir = t.TempDir()
	if os.Geteuid() == 0 {
		t.Skip("root writes to read-only directories")
	}
	os.Chmod(e.dir, 0o500) // sources.json cannot be saved
	t.Cleanup(func() { os.Chmod(e.dir, 0o750) })
	out := e.run(`
    click("#log-pause-menu .menu-btn");
    click('#log-pause-menu [data-min="30"]');
    await sleep(600);
    out.state = visible("#log-state");
    out.msg = text("#log-switch-msg");
`, "#queries", 3*time.Second)
	want(t, out, "state", "false")
	want(t, out, "msg", "Failed: not saved:")
	if e.na.qlog.pausedUntil.Load() != 0 {
		t.Error("querylog pause stayed set after save failure")
	}
}

func TestBrowserQueryLogSettings(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`out.hidden = visible("#log-config");`, "#config", 3*time.Second)
	want(t, out, "hidden", "false")

	e.na.qlog, _ = writeLog(t, time.Now().Add(-10*time.Minute), 6)
	out = e.run(`
    out.shown = visible("#log-config") + "|" + document.getElementById("log-exclude-save").disabled + "|" + document.getElementById("log-aliases-save").disabled;
    const area = document.getElementById("log-exclude");
    area.value = "nope";
    area.dispatchEvent(new Event("input"));
    click("#log-exclude-save");
    await sleep(300);
    out.bad = text("#log-exclude-msg");
    area.value = "192.168.1.2 # phone";
    area.dispatchEvent(new Event("input"));
    click("#log-exclude-save");
    await sleep(400);
    out.saved = text("#log-exclude-msg") + "|" + area.value + "|" + document.getElementById("log-exclude-save").disabled;
    const aArea = document.getElementById("log-aliases");
    aArea.value = "192.168.1.2 Living Room";
    aArea.dispatchEvent(new Event("input"));
    click("#log-aliases-save");
    await sleep(400);
    out.aliasSaved = text("#log-aliases-msg") + "|" + aArea.value + "|" + document.getElementById("log-aliases-save").disabled;
    out.aliasTable = $$("#log-rows td.client .link").map(x => x.textContent + ":" + x.title).join("|");
    click("#log-delete");
    out.ask = text("#ask-title") + "|" + document.getElementById("ask-ok").className;
    document.getElementById("ask-form").requestSubmit();
    await sleep(500);
    out.deleted = text("#log-delete-msg") + "|" + $$("#log-rows td.name").length + "|" + text("#st-total") + "|" + document.getElementById("ask-dialog").open;
`, "#config", 5*time.Second)
	want(t, out, "shown", "true|true|true")
	want(t, out, "bad", "Not saved:", "not an IP address")
	want(t, out, "saved", "Saved.|192.168.1.2 # phone|true")
	want(t, out, "aliasSaved", "Saved.|192.168.1.2 Living Room|true")
	want(t, out, "aliasTable", "Living Room:192.168.1.2")
	want(t, out, "ask", "Delete the query history?|danger")
	want(t, out, "deleted", "History deleted.|0|0|false")
	if sc := e.na.qlog.exclude.Load(); sc == nil || sc.Clients[0] != "192.168.1.2 # phone" {
		t.Errorf("exclude on the server: %+v", sc)
	}
	if al := e.na.reg().aliases.Load(); al == nil || al.names["192.168.1.2"] != "Living Room" {
		t.Errorf("aliases on the server: %+v", al)
	}
}

func TestBrowserThemeToggle(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    click("#theme-btn");
    out.theme1 = document.documentElement.getAttribute("data-theme") + "|" + localStorage.getItem("noads-theme");
    click("#theme-btn");
    out.theme2 = document.documentElement.getAttribute("data-theme") + "|" + localStorage.getItem("noads-theme");
    document.getElementById("theme-btn").dispatchEvent(new MouseEvent("click", { shiftKey: true, bubbles: true }));
    out.reset = String(document.documentElement.getAttribute("data-theme")) + "|" + String(localStorage.getItem("noads-theme"));
`, "", 5*time.Second)
	want(t, out, "theme1", "dark|dark")
	want(t, out, "theme2", "light|light")
	want(t, out, "reset", "null|null")
}

func TestBrowserBackupRestoreRefreshesEditors(t *testing.T) {
	e := newBrowserEnv(t, nil)
	out := e.run(`
    const dt = new DataTransfer();
    dt.items.add(new File([JSON.stringify({
      version: 1,
      allow: "restored.example.com\n",
      sources: { lists: [{ id: "blocked", name: "Blocked domains" }] }
    })], "backup.json", { type: "application/json" }));
    const input = document.getElementById("backup-file");
    input.files = dt.files;
    input.dispatchEvent(new Event("change"));
    click("#backup-import");
    await sleep(400);
    click('.tab[data-tab="allow"]');
    const ta = document.querySelector('.panel[data-list="allow"] textarea');
    out.afterRestore = ta.value.trim();
    ta.value = "restored.example.com\nsecond.example.com\n";
    ta.dispatchEvent(new Event("input"));
    click('.panel[data-list="allow"] [data-act="save"]');
    await sleep(400);
    out.saveMsg = text('.panel[data-list="allow"] .msg');
`, "", 5*time.Second)
	want(t, out, "afterRestore", "restored.example.com")
	want(t, out, "saveMsg", "Saved.")
}

func TestBrowserQueryLogDisconnected(t *testing.T) {
	e := newBrowserEnv(t, nil)
	e.na.qlog, _ = writeLog(t, time.Now().Add(-10*time.Minute), 4)
	out := e.run(`
    out.initial = visible("#log-disconnected") + "|" + document.getElementById("log-section").classList.contains("disconnected");
    const origFetch = window.fetch;
    let fail = true;
    window.fetch = (url, opts) => fail ? Promise.reject(new TypeError("offline")) : origFetch(url, opts);
    await sleep(5500);
    out.offline = text("#state") + "|" + visible("#log-disconnected") + "|" + text("#log-disconnected") + "|" + document.getElementById("log-section").classList.contains("disconnected");
    fail = false;
    await sleep(5500);
    out.online = text("#state") + "|" + visible("#log-disconnected") + "|" + document.getElementById("log-section").classList.contains("disconnected");
`, "#queries", 15*time.Second)
	want(t, out, "initial", "false|false")
	want(t, out, "offline", "Cannot reach CoreDNS|true|Cannot reach CoreDNS|true")
	want(t, out, "online", "Blocking|false|false")
}
