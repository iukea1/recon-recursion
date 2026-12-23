// The companies yours owns, and domains that may belong to them. Nothing here starts a scan.

import { post } from "./api.js";
import { foldAway, refuse } from "./motion.js";
import { copy, counter, h, plural, toast } from "./ui.js";

const STATES = {
  scanned: ["good", "Covered", "In a scope file"],
  open: ["off", "Not covered", "No scope file covers it"],
  "off-limits": ["soft", "Excluded", "On the blacklist of the scope file"],
};

export function companiesView(s, { refresh }) {
  const f = s.family, name = s.target.name;
  if (!f.companies.length && !f.domains.length && !f.not_ours.length) {
    const command = `./bbot.sh family ${name} "Company Name"`;
    return h("div", { class: "wrap" }, h("div", { class: "empty" },
      h("h2", null, "Find the companies yours owns"), h("p", null, "Run this in a terminal. It reads a public list, and nobody learns your company's name."),
      h("div", { class: "tools" }, h("code", null, command), h("button", { class: "btn small", onclick: (e) => copy(command, e.currentTarget) }, "Copy"))));
  }
  const decide = async (domain, ours, row) => {
    try {
      await post(`/api/domain/${name}`, { domain, ours });
      await foldAway(row);
      toast(ours ? `${domain} is back in the list` : `${domain} is set aside`);
      refresh();
    } catch (e) {
      refuse(row);
      toast(e.message, "bad");
    }
  };
  const claim = (d) => {
    const row = h("div", { class: "claim" },
      h("div", { class: "grow" }, h("div", { class: "host cut" }, d.domain), h("div", { class: "soft" }, d.why.join(". "))),
      h("span", { class: d.certainty === "likely" ? "off" : "soft", tabindex: 0, tip: d.certainty === "likely" ? "Its owner is one of your companies" : "Only a hint. Check who owns it" }, d.certainty === "likely" ? "Likely yours" : "Possibly yours"),
      h("button", { class: "btn small", tip: "With permission, add it to a scope file", onclick: (e) => copy(`  - ${d.domain}`, e.currentTarget) }, "Copy for scope file"),
      h("button", { class: "btn small", onclick: () => decide(d.domain, false, row) }, "Not ours"));
    return row;
  };
  const aside = f.not_ours.map((domain) => {
    const row = h("div", { class: "row" }, h("span", { class: "grow host cut" }, domain), h("button", { class: "btn small", onclick: () => decide(domain, true, row) }, "Restore"));
    return row;
  });
  return h("div", { class: "wrap" },
    h("section", { class: "stack" }, h("h2", null, counter("claims", f.domains.length), ` ${f.domains.length === 1 ? "domain" : "domains"} you may have missed`),
      f.domains.length ? h("div", { class: "kinless" }, f.domains.map(claim)) : h("p", { class: "soft" }, "None found in these sources")),
    f.companies.length ? h("section", { class: "stack kin" },
      h("h2", null, plural(f.companies.filter((c) => c.status !== "sold").length, "company", "companies")),
      h("div", { class: "rows" }, f.companies.map(company))) : null,
    aside.length ? h("details", { class: "stack" }, h("summary", null, `Not yours (${aside.length})`), h("div", { class: "rows" }, aside)) : null);
}

function company(c) {
  const dates = c.status === "sold" ? (/^\d/.test(c.until) ? `Sold ${c.until.slice(0, 4)}` : "Sold") : c.status === "dissolved" ? "Dissolved" : c.since ? `Since ${c.since.slice(0, 4)}` : "";
  return h("div", { class: `row${c.status === "sold" ? " gone" : ""}`, vars: { "--deep": c.depth } },
    h("span", { class: "grow cut" }, c.name), dates ? h("span", { class: "soft" }, dates) : null,
    c.status === "sold" ? null : c.domains.map((d) => {
      const [cls, text, tip] = STATES[d.state];
      return h("span", { class: `host ${cls}`, tabindex: 0, tip: `${text}. ${tip}` }, d.domain);
    }));
}
