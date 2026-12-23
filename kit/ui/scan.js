// Starting a scan, and watching it find things.

import { beckon, land, refuse } from "./motion.js";
import { dialog, fill, h, icon, toast } from "./ui.js";

const ABOUT = { passive: "Public sources and DNS", standard: "Also visits websites and takes screenshots", full: "Also scans ports and tests for vulnerabilities" };
// Modules added by each level: quiet, active, loud, invasive. Same colors as in the README.
const PARTS = { passive: [38], standard: [38, 21], full: [38, 21, 6, 2] };
const SHADES = ["var(--sea1)", "var(--faint)", "var(--high)", "var(--critical)"];

export function scanDialog(target, profiles, preset, start) {
  const main = profiles.filter((p) => ABOUT[p.name]), more = profiles.filter((p) => !ABOUT[p.name] && p.name !== "lab");
  const levels = ["passive", "standard", "full"], most = levels.indexOf(target.max_intensity);
  const allowed = (p) => levels.indexOf(p.intensity) <= most;
  let choice = preset || "passive";
  const closed = target.expired ? "The permission in the scope file has expired" : target.stopped ? "Scans are stopped. Resume them first." : target.limits && !target.limits.open ? `Outside the scan window (${target.limits.summary})` : null;
  const body = h("div", { class: "sheet" }), box = dialog("", body);
  const paint = () => {
    const p = profiles.find((x) => x.name === choice) || profiles[0], loud = p.intensity === "full";
    const typed = h("input", { type: "text", placeholder: `Type ${target.name} to confirm`, "aria-label": `Type ${target.name} to confirm`, autocomplete: "off", spellcheck: "false", oninput: () => {
      const ready = !closed && typed.value.trim() === target.name;
      if (ready && button.disabled) beckon(button);
      button.disabled = !ready;
    } });
    const button = h("button", { class: "btn main", disabled: !!closed || loud, onclick: async () => {
      button.disabled = true;
      try {
        await start(p.name, loud ? typed.value.trim() : undefined);
        box.dismiss();
      } catch (e) {
        toast(e.message, "bad");
        button.disabled = false;
        refuse(button);
      }
    } }, "Start scan");
    const card = (x) => {
      const ok = allowed(x);
      return h("button", { "aria-pressed": String(choice === x.name), disabled: !ok, tip: ok ? `${x.modules} modules` : `The scope file allows up to ${target.max_intensity}`, onclick: () => { choice = x.name; paint(); } },
        h("h3", null, x.name[0].toUpperCase() + x.name.slice(1)),
        h("span", { class: "volume" }, PARTS[x.name].map((n, k) => h("i", { vars: { "--n": n, "--c": SHADES[k] } }))),
        h("small", null, ABOUT[x.name]));
    };
    fill(body, 
      h("header", null, h("h2", { class: "grow" }, `Scan ${target.name}`), h("button", { class: "btn square", "aria-label": "Close", onclick: () => box.dismiss() }, icon("close"))),
      h("div", { class: "noise" }, main.map(card)),
      more.filter(allowed).length ? h("details", null, h("summary", null, "Other profiles"), h("div", { class: "filters" }, more.filter(allowed).map((x) => h("button", { "aria-pressed": String(choice === x.name), tip: x.description, onclick: () => { choice = x.name; paint(); body.querySelector("details").open = true; } }, x.name)))) : null,
      loud ? typed : null,
      closed ? h("div", { class: "state warn" }, closed) : null,
      h("div", { class: "tools" }, h("span", { class: "grow soft", tip: () => h("div", null, target.targets.join(", ")) }, `Allowed by ${target.granted_by.split(",")[0]} until ${target.expires}${target.seeds ? `. Starts at ${target.seeds} known assets` : ""}`), button));
    loud ? typed.focus() : body.querySelector('[aria-pressed="true"]')?.focus();
  };
  paint();
}

const KINDS = { DNS_NAME: "Host", URL: "Site", OPEN_TCP_PORT: "Port", FINDING: "Exposure" };

export function liveSheet(job, { stop, onclose }) {
  const nums = Object.fromEntries(["hosts", "ports", "sites", "issues"].map((k) => [k, h("b", { class: "num" }, job.found?.[k] || 0)]));
  const feed = h("ul", { class: "feed" }), last = h("p", { class: "soft cut" }, job.last || "");
  const end = h("button", { class: "btn bad", onclick: stop }, "Stop now");
  const box = dialog("side", h("div", { class: "sheet" },
    h("header", null, h("span", { class: "pulse" }), h("h2", { class: "grow" }, job.kind === "verify" ? "Checking the fix" : `Scanning ${job.target}`), h("button", { class: "btn square", "aria-label": "Close", onclick: () => box.dismiss() }, icon("close"))),
    h("div", { class: "counts" }, Object.entries(nums).map(([k, b]) => h("div", null, b, h("span", null, k === "issues" ? "exposures" : k)))),
    last, feed, h("div", null, end)), { onclose });
  return {
    update(j) {
      for (const k in nums) {
        const n = String(j.found?.[k] || 0);
        if (nums[k].textContent === n) continue;
        nums[k].textContent = n;
        land(nums[k]);
      }
      last.textContent = j.status === "running" ? j.last || "" : { done: "Finished", failed: j.error || "Failed", stopped: "Stopped" }[j.status];
      if (j.status !== "running") { end.remove(); box.querySelector(".pulse")?.remove(); }
    },
    found(f) {
      feed.prepend(h("li", null, h("span", { class: "kind" }, KINDS[f.type] || ""), h("span", { class: "host cut" }, f.value)));
      while (feed.children.length > 80) feed.lastChild.remove();
    },
  };
}
