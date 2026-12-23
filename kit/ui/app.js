import { get, post } from "./api.js";
import { askSheet } from "./ask.js";
import { issueCard } from "./issue.js";
import { ExposureMap } from "./map.js";
import { FALL, calm, land, move, refuse, underline } from "./motion.js";
import { scanDialog, liveSheet } from "./scan.js";
import { companiesView } from "./companies.js";
import { assetsView, changesView, reportView } from "./views.js";
import { ago, counter, day, dialog, fill, h, hideTip, icon, plural, toast } from "./ui.js";

const S = { targets: [], profiles: [], job: null, demo: false, name: null, state: null, view: "map", filter: "open", open: null };
const VIEWS = [["map", "Exposure"], ["assets", "Assets"], ["companies", "Companies"], ["changes", "Changes"], ["report", "Report"]];
const main = document.getElementById("main"), bar = document.getElementById("bar");
let map = null, live = null, back = null;

// ---- where we are lives in the address: #/target/view/issue ----

export const go = (name, view = S.view, issue = null) => {
  location.hash = `#/${[name, view, issue].filter(Boolean).map(encodeURIComponent).join("/")}`;
};

async function route() {
  const [name, view, issue] = location.hash.slice(2).split("/").map(decodeURIComponent);
  const known = S.targets.find((t) => t.name === name) || S.targets[0];
  if (!known) return welcome();
  if (!name || !S.targets.some((t) => t.name === name)) return go(known.name, "map");
  const changed = S.name !== name || S.view !== (view || "map");
  const before = VIEWS.findIndex(([v]) => v === S.view);
  S.view = VIEWS.some(([v]) => v === view) ? view : "map";
  // Views lie side by side in the order of the tabs.
  document.documentElement.style.setProperty("--way", Math.sign(VIEWS.findIndex(([v]) => v === S.view) - before));
  S.open = issue || null;
  if (S.name !== name) {
    S.name = name;
    S.state = null;
    S.filter = "open";
    await load();
  } else if (changed) swap(render);
  else if (S.view === "map") focusIssue();
}

async function load(quiet = false) {
  const name = S.name;
  try {
    const state = await get(`/api/state/${name}`);
    if (name !== S.name) return;
    S.state = state;
    if (quiet && S.view === "map" && map) updateHome();
    else quiet ? render(true) : swap(render);
  } catch (e) {
    toast(e.message, "bad");
  }
}

const swap = (fn) => (document.startViewTransition && !calm() ? document.startViewTransition(fn) : fn());

function render(quiet) {
  header();
  if (!S.state) return;
  if (S.view !== "map") {
    map?.destroy();
    map = null;
  }
  if (S.view === "map") home();
  else {
    const view = { assets: assetsView, companies: companiesView, changes: changesView, report: reportView }[S.view];
    fill(main, h("div", { class: `page${quiet === true ? " still" : ""}` }, view(S.state, { openIssue, scan, refresh: () => load(true) })));
  }
}

// ---- top bar ----

function header() {
  const t = S.targets.find((x) => x.name === S.name) || S.state?.target;
  if (!t) return bar.replaceChildren();
  const changes = S.state ? S.state.changes : null;
  const fresh = changes ? Object.values(changes.new || {}).reduce((n, l) => n + l.length, 0) : 0;
  fill(bar, 
    h("img", { class: "brand", src: "/icon.svg", alt: "recon-recursion" }),
    menu(h("button", { class: "switcher", "aria-haspopup": "true" }, h("span", { class: "cut" }, t.name), icon("chevron")),
      () => S.targets.map((x) => h("button", { onclick: () => go(x.name) },
        h("span", { class: "grow" }, x.name, h("div", { class: "soft" }, x.kind === "supplier" ? "Supplier, watched passively" : plural(x.open, "open exposure"))),
        x.new ? h("span", { class: "mark" }, `${x.new} new`) : null))),
    h("nav", { class: "tabs", "aria-label": "Views" }, VIEWS.map(([v, label]) =>
      h("a", { href: `#/${S.name}/${v}`, "aria-current": S.view === v ? "page" : null }, label, v === "changes" && fresh ? h("sup", null, fresh) : null))),
    h("button", { class: "find", onclick: palette, "aria-label": "Search or check a CVE" }, icon("search"), h("span", null, "Find a host or CVE"), h("kbd", null, "/")),
    h("button", { class: "link", onclick: () => S.state && askSheet(S.state, null, openIssue) }, "Ask"),
    jobPill() || h("button", { class: "btn main", onclick: () => scan() }, "Scan"));
  underline("tabs", bar.querySelector("[aria-current]"));
}

const total = (job) => Object.values(job.found || {}).reduce((a, b) => a + b, 0);

function jobPill() {
  const j = S.job;
  if (!j || j.status !== "running") return null;
  return h("div", { class: "job" }, h("span", { class: "pulse" }),
    h("button", { class: "link", onclick: openLive }, j.kind === "verify" ? "Checking the fix" : ["Scanning ", h("span", { id: "found" }, counter("job", total(j))), " found"]),
    h("button", { class: "btn small bad", onclick: stop }, "Stop"));
}

function menu(button, items, right) {
  const box = h("div", { class: "menu" }, button);
  const open = () => box.querySelector(".pop:not([data-closing])");
  const close = async () => {
    const pop = open();
    removeEventListener("pointerdown", outside);
    removeEventListener("keydown", esc);
    if (!pop) return;
    pop.dataset.closing = "";
    await move(pop, [{ opacity: 1, translate: "0 0", scale: 1 }, { opacity: 0, translate: "0 -10px", scale: 0.95 }], 140, FALL, { fill: "forwards" });
    pop.remove();
    land(button, -2);
  };
  const outside = (e) => !box.contains(e.target) && close();
  const esc = (e) => e.key === "Escape" && (close(), button.focus());
  button.addEventListener("click", () => {
    if (open()) return close();
    box.append(h("div", { class: `pop${right ? " right" : ""}`, onclick: close }, items()));
    addEventListener("pointerdown", outside);
    addEventListener("keydown", esc);
  });
  return box;
}

// ---- home: the map, and what to fix first ----

const FILTERS = [
  ["open", "Open", (i) => i.status === "open" || i.status === "unseen"],
  ["new", "New", (i) => i.new && i.status === "open"],
  ["exploited", "Exploited", (i) => i.exploited && i.status !== "fixed" && i.status !== "accepted"],
  ["paths", "Worse together", (i) => i.paths.length > 0],
  ["fixed", "Fixed", (i) => i.status === "fixed"],
  ["accepted", "Accepted", (i) => i.status === "accepted"],
];
const matching = () => S.state.issues.filter(FILTERS.find(([f]) => f === S.filter)[2]);

function home() {
  map?.destroy();
  const canvas = h("canvas", { role: "img", "aria-label": "Map of everything found. The list beside it holds the same exposures." });
  fill(main, h("div", { class: "home" },
    h("div", { class: "sea" }, canvas,
      h("div", { class: "headline", id: "headline" }),
      h("div", { class: "mapkeys" },
        h("button", { "aria-label": "Zoom in", onclick: (e) => map.zoom(1.4) || refuse(e.currentTarget) }, icon("plus")),
        h("button", { "aria-label": "Zoom out", onclick: (e) => map.zoom(0.7) || refuse(e.currentTarget) }, icon("minus")),
        h("button", { "aria-label": "Show everything", tip: "Show everything", onclick: () => { map.highlight(null); map.fit(); } }, icon("fit")))),
    h("aside", { class: "fix", id: "fix", "aria-label": "What to fix first" })));
  map = new ExposureMap(canvas, {
    onissue: (id) => openIssue(id),
    onhost: (host) => {
      const first = matching().find((i) => i.host === host);
      first ? openIssue(first.id) : import("./views.js").then((v) => v.assetSheet(S.state, host, { openIssue, onclose: () => map?.thud(host) }));
    },
    onclear: () => { map.highlight(null); if (S.open) go(S.name, "map"); },
  });
  updateHome();
  map.setScanning(S.job?.status === "running" && S.job.kind === "scan" && S.job.target === S.name);
}

function updateHome() {
  header();
  const s = S.state, health = s.health || { ok: true };
  if (S.open) {
    const it = s.issues.find((i) => i.id === S.open), f = it && FILTERS.find(([, , t]) => t(it));
    if (it && !matching().includes(it) && f) show(f[0]);
  }
  fill(document.getElementById("headline"),
    h("div", { class: "big" }, h("b", null, counter("open", s.issues.filter(FILTERS[0][2]).length)), s.issues.filter(FILTERS[0][2]).length === 1 ? "open exposure" : "open exposures"),
    h("div", { class: "facts" },
      s.scans[0] ? h("span", { tabindex: 0, tip: `${s.scans[0].profile} scan, ${day(s.scans[0].at)}` }, `Scanned ${ago(s.scans[0].at)}`) : null,
      health.ok ? null : h("span", { class: "warn", tabindex: 0, tip: () => h("div", null, (health.blind || []).map((b) => h("div", null, b))) }, plural(Object.keys(health.failed || {}).length || 1, "blind spot")),
      s.target.kind === "supplier" ? h("span", { tabindex: 0, tip: "Suppliers are only watched through public sources" }, "Supplier") : null,
      s.demo ? h("span", { tabindex: 0, tip: "A made-up company. Nothing here is real." }, "Demo data") : null,
      s.target.stopped ? h("button", { class: "link hot", onclick: resume }, "Scans are stopped. Resume") : null));
  map.set(s.map, s.target.targets);
  fixList();
  focusIssue(false);
}

function fixList(fresh = false) {
  hideTip();
  const s = S.state, list = matching();
  const chips = FILTERS.map(([f, label, test]) => [f, label, s.issues.filter(test).length]).filter(([f, , n]) => n || f === "open" || f === S.filter);
  const box = document.getElementById("fix"), at = box.querySelector(".list")?.scrollTop || 0;
  const verifying = S.job?.status === "running" && S.job.kind === "verify" ? S.job.issue_id : null;
  fill(box, 
    h("header", null,
      h("div", null, h("h2", null, S.filter === "fixed" ? "Fixed" : S.filter === "accepted" ? "Accepted for now" : "Fix first"),
        menu(h("button", { class: "link soft" }, "Export"), () => exportLinks(), true)),
      h("div", { class: "filters" }, chips.map(([f, label, n]) => h("button", { "aria-pressed": String(S.filter === f), onclick: () => { S.filter = f; back = null; fixList(true); } }, label, h("span", { class: "num" }, n))))),
    h("div", { class: `list${fresh ? " fresh" : ""}` }, list.length
      ? list.slice(0, 200).map((i) => issueCard(i, { target: S.name, domains: s.target.targets, open: i.id === S.open, busy: verifying === i.id, supplier: s.target.kind === "supplier", state: s, openIssue, ontoggle: (id) => (S.open === id ? go(S.name, "map") : openIssue(id)), refresh: () => load(true) }))
      : h("div", { class: "empty" }, s.scans.length ? (S.filter === "open" ? "Nothing open. Nice work." : "Nothing here.") : "Run a first scan to see your exposure.",
        s.scans.length ? null : h("button", { class: "btn main", onclick: () => scan() }, "Scan"))));
  box.querySelector(".list").scrollTop = fresh ? 0 : at;
  if (S.proven) box.querySelector(`.card[data-id="${CSS.escape(S.proven)}"]`)?.classList.add("done");
  underline("filters", box.querySelector('.filters [aria-pressed="true"]'));
}

export const exportLinks = () => [["report.html", "Executive report"], ["issues.csv", "Exposures (CSV)"], ["assets.csv", "Assets (CSV)"], ["evidence.csv", "Audit evidence (CSV)"], ["issues.json", "Exposures (JSON)"]]
  .map(([f, label]) => h("a", { href: `/export/${S.name}/${f}`, ...(f.endsWith("html") ? { target: "_blank" } : { download: "" }) }, label));

// Opening a fixed issue shows the fixed list; closing it returns to where you were.
function show(filter) {
  back = back || S.filter;
  S.filter = filter;
}

function openIssue(id) {
  go(S.name, "map", id);
}

function focusIssue(scroll = true) {
  if (!map) return;
  const box = document.getElementById("fix");
  if (S.open && !box.querySelector(`[data-id="${CSS.escape(S.open)}"]`)) {
    const it = S.state.issues.find((i) => i.id === S.open), f = it && FILTERS.find(([, , t]) => t(it));
    if (f) { show(f[0]); fixList(); }
  } else if (!S.open && back) {
    S.filter = back;
    back = null;
    fixList();
  }
  for (const card of box.querySelectorAll(".card")) {
    const on = card.dataset.id === S.open, was = card.classList.contains("open");
    if (on && !was) { card.fill(); void card.offsetHeight; }
    card.classList.toggle("fresh", on && !was);
    if (was && !S.open) setTimeout(() => land(card.querySelector(".score"), 4), calm() ? 0 : 200); // the lid drops shut
    card.classList.toggle("open", on);
    card.querySelector("button").setAttribute("aria-expanded", String(on));
    if (on && scroll) setTimeout(() => card.scrollIntoView({ block: "nearest", behavior: calm() ? "auto" : "smooth" }), 380);
  }
  const node = S.open && S.state.map.nodes.find((n) => n.issue_id === S.open);
  map.select(node ? node.id : null);
  if (!node && !map.lit) map.fit();
}

// ---- search, commands, and "are we affected?" ----

function palette() {
  if (document.querySelector("dialog")) return;
  let picked = 0, rows = [];
  const input = h("input", { type: "search", placeholder: "Find a host, an exposure, or type a CVE or product", "aria-label": "Search", autocomplete: "off", spellcheck: "false" });
  const list = h("ul");
  const box = dialog("palette", h("div", null, input, list));
  const run = (r) => box.dismiss().then(() => r.go());
  const mark = (n) => {
    list.children[picked]?.firstChild.setAttribute("aria-selected", "false");
    picked = n;
    list.children[picked]?.firstChild.setAttribute("aria-selected", "true");
  };
  const paint = () => fill(list, ...rows.map((r, n) => h("li", null, h("button", { "aria-selected": String(n === picked), onclick: () => run(r), onpointermove: () => mark(n) }, h("span", { class: "grow cut" }, r.text), r.hint ? h("span", { class: "soft" }, r.hint) : null))));
  const update = () => {
    const q = input.value.trim(), low = q.toLowerCase(), s = S.state;
    picked = 0;
    rows = q
      ? [
          ...(q.length > 1 ? [{ text: `Are we affected by “${q}”?`, hint: "saved scans", go: () => affected(q) }] : []),
          ...s.issues.filter((i) => `${i.playbook?.title} ${i.name} ${i.host} ${i.cves}`.toLowerCase().includes(low)).slice(0, 5).map((i) => ({ text: i.playbook?.title || i.name, hint: i.host, go: () => openIssue(i.id) })),
          ...s.assets.filter((a) => a.host.includes(low)).slice(0, 6).map((a) => ({ text: a.host, hint: a.open_issues ? plural(a.open_issues, "exposure") : "", go: () => import("./views.js").then((v) => v.assetSheet(s, a.host, { openIssue })) })),
        ]
      : [
          { text: "Start a scan", go: scan },
          { text: "Ask about the results", go: () => askSheet(S.state, null, openIssue) },
          ...VIEWS.map(([v, label]) => ({ text: `Go to ${label.toLowerCase()}`, go: () => go(S.name, v) })),
          ...S.targets.filter((t) => t.name !== S.name).map((t) => ({ text: `Switch to ${t.name}`, go: () => go(t.name) })),
          { text: "Switch light or dark", go: flip },
        ];
    paint();
  };
  input.addEventListener("input", update);
  input.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      mark((picked + (e.key === "ArrowDown" ? 1 : rows.length - 1)) % rows.length);
      list.children[picked]?.scrollIntoView({ block: "nearest" });
    } else if (e.key === "Enter" && rows[picked]) {
      e.preventDefault();
      run(rows[picked]);
    }
  });
  update();
  input.focus();
}

async function affected(q) {
  try {
    const r = await get(`/api/affected/${S.name}?q=${encodeURIComponent(q)}`);
    const hosts = [...new Set(r.matches.map((m) => m.host))], sure = r.matches.filter((m) => m.certainty === "likely").length, maybe = r.matches.length - sure;
    const show = () => { if (S.view !== "map") go(S.name, "map"); setTimeout(() => map?.highlight(hosts), S.view === "map" ? 0 : 500); };
    const box = dialog("side", h("div", { class: "sheet" },
      h("header", null, h("h2", { class: "grow" }, q), h("button", { class: "btn square", "aria-label": "Close", onclick: () => box.dismiss() }, icon("close"))),
      h("div", { class: "stats" }, sure ? h("div", { class: "stat" }, h("b", { class: "hot" }, sure), h("span", null, "likely affected")) : null, maybe || !sure ? h("div", { class: "stat" }, h("b", null, maybe), h("span", null, maybe ? "worth checking" : "matches in saved scans")) : null),
      r.note ? h("p", { class: "soft" }, r.note) : null,
      r.matches.length ? h("div", null, h("button", { class: "btn main", onclick: () => box.dismiss().then(show) }, "Show on the map")) : null,
      h("div", { class: "rows" }, r.matches.slice(0, 100).map((m) => h("div", { class: "row", tabindex: 0, tip: m.why }, h("span", { class: "grow" }, h("div", { class: "host cut" }, m.host), h("div", { class: "soft cut" }, `${m.name} ${m.version || ""}`)), h("span", { class: m.certainty === "likely" ? "hot" : "soft" }, m.certainty === "likely" ? "Likely" : "Check"))))));
  } catch (e) {
    toast(e.message, "bad");
  }
}

// ---- scanning ----

function scan(profile) {
  if (S.job?.status === "running") return openLive();
  scanDialog(S.state.target, S.profiles, typeof profile === "string" ? profile : null, async (choice, confirm) => {
    S.job = await post(`/api/scan/${S.name}`, { profile: choice, confirm });
    onJob(S.job);
    if (S.view !== "map") go(S.name, "map");
  });
}

const openLive = () => (live = liveSheet(S.job, { stop, onclose: () => (live = null) }));

async function stop() {
  try {
    await post("/api/stop");
    toast("Stopping. New scans are blocked until you resume.", "good");
    refreshTargets();
  } catch (e) {
    toast(e.message, "bad");
  }
}

async function resume() {
  try {
    await post("/api/resume");
    toast("Scans are allowed again", "good");
    await refreshTargets();
    load(true);
  } catch (e) {
    toast(e.message, "bad");
  }
}

function onJob(job) {
  const was = S.job;
  S.job = job;
  live?.update(job);
  // Only the number changes while a scan runs, so that Stop stays under the pointer.
  const found = document.getElementById("found");
  if (was?.status !== job.status || was?.id !== job.id) header();
  else if (found && found.textContent !== String(total(job))) found.replaceChildren(counter("job", total(job)));
  const running = job.status === "running";
  map?.setScanning(running && job.kind === "scan" && job.target === S.name);
  if (was?.status !== job.status || was?.id !== job.id) {
    if (S.view === "map" && S.state && map && job.kind === "verify") fixList(), focusIssue(false);
    if (was?.status === "running" && !running) finished(job);
  }
}

async function finished(job) {
  await refreshTargets();
  if (job.target === S.name) await load(true);
  if (job.status === "failed") return toast(job.error || "The scan failed", "bad");
  if (job.status === "stopped") return;
  if (job.kind !== "verify") return toast("Scan finished", "good");
  const it = S.state?.issues.find((i) => i.id === job.issue_id), result = it?.last_check?.result;
  const said = { gone: ["Proven fixed", "good"], "still-there": ["Still there", "bad"], unreachable: ["Nothing answered, so this isn't proof yet", ""], inconclusive: ["No clear answer. Try again.", ""] }[result] || ["Check finished", ""];
  toast(...said);
  const card = document.querySelector(`.card[data-id="${CSS.escape(job.issue_id || "")}"]`);
  if (result !== "gone") return refuse(card?.querySelector(".acts"));
  card?.classList.add("done");
  S.proven = job.issue_id; // the list may be drawn again right away
  setTimeout(() => (S.proven = null), 700);
}

async function readTargets() {
  Object.assign(S, await get("/api/targets"));
}

async function refreshTargets() {
  await readTargets();
  header();
}

function listen() {
  const events = new EventSource("/api/events");
  const on = (name, fn) => events.addEventListener(name, (e) => fn(JSON.parse(e.data)));
  on("job", onJob);
  on("found", (f) => { live?.found(f); if (S.job?.target === S.name) map?.ping(f.value); });
  on("state", async ({ target }) => { await refreshTargets(); if (target === S.name && S.job?.status !== "running") load(true); });
}

// ---- first visit without any scope file ----

function welcome() {
  fill(bar, h("img", { class: "brand", src: "/icon.svg", alt: "" }), h("strong", null, "recon-recursion"));
  fill(main, h("div", { class: "page" }, h("div", { class: "wrap" }, h("div", { class: "stack" },
    h("h2", null, "Tell it what you may scan"),
    h("p", { class: "soft" }, "A scope file records who gave permission, until when, and what is off limits."),
    h("div", null, "cp targets/example.yml targets/mycorp.yml"),
    h("p", { class: "soft" }, "Edit it, then reload. To look around first, run ", h("b", null, "./bbot.sh demo"), "."),
    h("div", null, h("button", { class: "btn main", onclick: () => location.reload() }, "Reload"))))));
}

function flip() {
  const root = document.documentElement, dark = root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches;
  root.style.setProperty("--way", 0);
  swap(() => {
    root.dataset.theme = dark ? "light" : "dark";
    localStorage.setItem("theme", root.dataset.theme);
    map?.theme();
  });
}

addEventListener("keydown", (e) => {
  const typing = e.target.closest?.("input, textarea, select, dialog");
  if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !typing)) { e.preventDefault(); if (S.state) palette(); }
  if (typing || S.view !== "map" || !S.state || e.metaKey || e.ctrlKey || e.altKey) return;
  if (e.key === "Escape" && S.open) go(S.name, "map");
  if (e.key === "j" || e.key === "k") {
    const list = matching(), at = list.findIndex((i) => i.id === S.open), next = list[Math.max(0, Math.min(list.length - 1, at + (e.key === "j" ? 1 : -1)))];
    if (next) openIssue(next.id);
  }
});
matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => map?.theme());
document.addEventListener("visibilitychange", () => !document.hidden && map?.wake());
addEventListener("hashchange", route);

if (localStorage.getItem("theme")) document.documentElement.dataset.theme = localStorage.getItem("theme");
try {
  await readTargets();
  await route();
  listen();
} catch (e) {
  fill(main, h("div", { class: "empty" }, e.message));
}
