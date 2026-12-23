// Questions to the model on this computer. What it writes is only ever text; the exposures below it come from the register.
import { openStream } from "./api.js";
import { land, refuse } from "./motion.js";
import { dialog, fill, h, icon, plural, scoreMark } from "./ui.js";

const IDEAS = ["What should I fix first, and why?", "What changed since the last scan?", "Write a summary for management"];
const ABOUT_ONE = ["Explain this to a manager", "Write a message to the team that has to fix it", "What could an attacker do with it?"];
const STATUS = { open: "Open", unseen: "Not proven fixed", fixed: "Proven fixed", accepted: "Accepted" };
const talks = new Map(); // target and issue -> [{question, text, about, doubts}], until the page is reloaded

// Small models like Markdown. Only the marks are taken away; nothing becomes HTML.
const clean = (text) => text.replace(/\*\*|__|`/g, "").replace(/^#+ /gm, "").replace(/^\s*[*-]\s+/gm, "\u2013 ").trim();

export function askSheet(s, issue, openIssue) {
  const name = s.target.name, model = s.target.analyst, key = `${name}/${issue?.id || ""}`;
  const talk = talks.get(key) || talks.set(key, []).get(key);
  let running = null;
  const said = h("div", { class: "talk", "aria-live": "polite" });
  const input = h("input", { type: "text", placeholder: issue ? "Ask about this exposure" : "Ask about your results", "aria-label": "Question", maxlength: 500, autocomplete: "off" });
  const button = h("button", { class: "btn main" }, "Ask");
  const ideas = h("div", { class: "ideas" }, (issue ? ABOUT_ONE : IDEAS).map((q) => h("button", { type: "button", class: "link", onclick: () => ask(q) }, q)));
  const jump = (id) => box.dismiss().then(() => openIssue(id));

  const turn = (t) => {
    const el = h("section", { class: "turn" });
    const draw = () => {
      const refs = t.about?.refs || {}, ids = [...new Set([...t.text.matchAll(/\bE\d+\b/g)].map((m) => refs[m[0]]).filter(Boolean))];
      const words = clean(t.text).split(/(\[?\bE\d+\b\]?)/).map((w) => {
        const id = refs[w.replace(/[[\]]/g, "")];
        return id ? h("button", { class: "link num", onclick: () => jump(id) }, w.replace(/[[\]]/g, "")) : w;
      });
      fill(el, h("h3", null, t.question),
        t.text ? h("p", { class: "answer" }, words) : t.end ? null : h("p", { class: "soft" }, h("span", { class: "pulse" }), " Reading your results. The first answer can take a minute."),
        (t.doubts || []).map((d) => h("p", { class: "state warn" }, d)),
        t.error ? h("p", { class: "state warn" }, t.error) : null,
        t.end && ids.length ? h("div", { class: "rows" }, ids.map((id) => s.issues.find((i) => i.id === id)).filter(Boolean).map((i) => h("button", { class: "row", onclick: () => jump(i.id) },
          scoreMark(i.score.value), h("span", { class: "grow" }, h("div", { class: "cut" }, i.playbook.title), h("div", { class: "host soft cut" }, i.host)), h("span", { class: "soft" }, STATUS[i.status])))) : null,
        t.end && t.about && t.about.read < t.about.of ? h("p", { class: "soft" }, `Read ${t.about.read} of ${plural(t.about.of, "open exposure")}. More fit with a larger context.`) : null);
    };
    draw();
    return { el, draw };
  };

  async function ask(question) {
    if (running) return;
    if (!question.trim()) { input.focus(); return refuse(input); }
    const t = { question: question.trim(), text: "" }, view = turn(t);
    const earlier = talk.filter((x) => x.text && !x.error).slice(-3).map((x) => [x.question, x.text.slice(0, 1200)]);
    const mine = (running = new AbortController());
    input.value = "";
    button.textContent = "Stop";
    ideas.hidden = true;
    said.append(view.el);
    view.el.scrollIntoView({ block: "start" });
    try {
      for await (const line of openStream(`/api/ask/${name}`, { question: t.question, issue: issue?.id, earlier }, mine.signal)) {
        if (line.refs) t.about = line;
        else if (line.error) t.error = line.error;
        else if (line.done) t.doubts = line.doubts;
        else if (line.text) { t.text += line.text; view.draw(); }
      }
      if (!t.error && !t.doubts) t.error = "The answer broke off";
    } catch (e) {
      t.error = mine.signal.aborted ? "Stopped" : e.message;
    }
    t.end = true;
    talk.push(t);
    view.draw();
    running = null;
    button.textContent = "Ask";
    if (box.isConnected) land(button, 1);
  }

  const form = h("form", { class: "asking", onsubmit: (e) => { e.preventDefault(); running ? running.abort() : ask(input.value); } }, input, button);
  const setup = h("div", { class: "stack" },
    h("p", null, "A language model on your own computer can answer questions about these results. Nothing leaves this computer."),
    h("ol", { class: "todo" }, ["Install Ollama", "Run: ollama pull gemma3:4b", "Copy analyst.example.yml to custom_bbot/.config/analyst.yml"].map((x) => h("li", null, x))),
    h("p", { class: "soft" }, "More in docs/analyst.md"));
  const box = dialog("side", h("div", { class: "sheet" },
    h("header", null, h("h2", { class: "grow" }, issue ? issue.playbook.title : "Ask about your results"), h("button", { class: "btn square", "aria-label": "Close", onclick: () => box.dismiss() }, icon("close"))),
    issue ? h("p", { class: "host soft" }, issue.host) : null,
    model ? [said, ideas, form, h("p", { class: "soft" }, model === "Demo" ? "Demo answers, written by rules. No model is used." : h("span", { tabindex: 0, tip: "It can only read results. It can't scan or change anything" }, `${model}, on this computer. It can be wrong or leave things out.`))] : setup),
  { onclose: () => running?.abort() });
  said.append(...talk.map((t) => turn(t).el));
  ideas.hidden = talk.length > 0;
  if (model) input.focus();
}
