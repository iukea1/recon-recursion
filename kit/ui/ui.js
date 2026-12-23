// Small building blocks. Scan data is untrusted, so text only ever enters the page as text
// nodes or through setAttribute on known attributes; there is no HTML string anywhere.

import { SPRING, arrive, calm, land, leave, move, origin } from "./motion.js";

const SVG = "http://www.w3.org/2000/svg";

export function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key === "tip") tip(el, value);
    else if (key === "vars") for (const [k, v] of Object.entries(value)) el.style.setProperty(k, v);
    else if (key in el && typeof value !== "string") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  add(el, children);
  return el;
}

function add(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
}

export function svg(tag, attrs, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) el.setAttribute(k, v);
  add(el, children);
  return el;
}

const PATHS = {
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14ZM20 20l-4-4",
  chevron: "m7 10 5 5 5-5",
  close: "m6 6 12 12M18 6 6 18",
  plus: "M12 5v14M5 12h14",
  minus: "M5 12h14",
  fit: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
};

export function icon(name, label) {
  const el = svg("svg", { viewBox: "0 0 24 24", class: "icon", "aria-hidden": label ? undefined : "true" });
  if (label) el.append(svg("title", null, label));
  el.append(svg("path", { d: PATHS[name] || PATHS.file }));
  return el;
}

// Like replaceChildren, but skips empty values instead of printing them.
export function fill(el, ...children) {
  el.replaceChildren();
  add(el, children);
}

// ---- tooltips: hover or keyboard focus, content is a string or a function returning a node ----

const tips = new WeakMap();
let tipTimer;

export function tip(el, content) {
  tips.set(el, content);
  el.dataset.tip = "";
}

export function showTip(content, x, y, below = true) {
  const box = document.getElementById("tip");
  const body = typeof content === "function" ? content() : content;
  if (!body) return hideTip();
  box.replaceChildren(body instanceof Node ? body : document.createTextNode(body));
  box.hidden = false;
  const w = box.offsetWidth, hgt = box.offsetHeight;
  const left = Math.max(10, Math.min(innerWidth - w - 10, x - w / 2));
  let top = below ? y + 10 : y - hgt - 10;
  if (top + hgt > innerHeight - 10) top = y - hgt - 26;
  box.style.transform = `translate(${Math.round(left)}px, ${Math.round(Math.max(10, top))}px)`;
}

export function hideTip() {
  clearTimeout(tipTimer);
  document.getElementById("tip").hidden = true;
}

function tipFor(event) {
  const el = event.target.closest?.("[data-tip]");
  if (!el || !tips.has(el)) return;
  clearTimeout(tipTimer);
  tipTimer = setTimeout(() => {
    if (!el.isConnected) return;
    const r = el.getBoundingClientRect();
    showTip(tips.get(el), r.left + r.width / 2, r.bottom);
  }, event.type === "focusin" ? 0 : 180);
}
document.addEventListener("pointerover", (e) => e.pointerType !== "touch" && tipFor(e));
document.addEventListener("focusin", (e) => e.target.matches?.(":focus-visible") && tipFor(e));
document.addEventListener("pointerout", (e) => e.target.closest?.("[data-tip]") && hideTip());
document.addEventListener("focusout", hideTip);
document.addEventListener("pointerdown", hideTip);
document.addEventListener("scroll", hideTip, true);

// ---- feedback ----

export function toast(text, kind = "") {
  const el = h("div", { class: `toast ${kind}` }, text);
  document.getElementById("toasts").append(el);
  move(el, [{ opacity: 0, translate: "0 26px", scale: 0.94 }, { opacity: 1, offset: 0.3 }, { opacity: 1, translate: "0 0", scale: 1 }], 460, SPRING);
  setTimeout(async () => {
    await move(el, [{ opacity: 1, translate: "0 0" }, { opacity: 0, translate: "0 34px" }], 220, "ease-in", { fill: "forwards" });
    el.remove();
  }, kind === "bad" ? 6500 : 3800);
}

// ---- dialogs: one at a time, native <dialog> gives focus trapping and Escape ----
// They open out of what was pressed and drop back into it.

export function dialog(cls, content, { onclose } = {}) {
  const el = h("dialog", { class: cls }), from = origin(), side = cls === "side";
  let closing;
  el.append(content);
  const close = () => (closing ||= (async () => {
    el.dataset.closing = "";
    await leave(el, from, side);
    el.close();
    el.remove();
    land(from);
    onclose?.();
  })());
  el.addEventListener("cancel", (e) => { e.preventDefault(); close(); });
  el.addEventListener("pointerdown", (e) => e.target === el && close());
  document.getElementById("layer").append(el);
  el.showModal();
  arrive(el, from, side);
  el.dismiss = close;
  return el;
}

// ---- words and numbers ----

export const level = (score) => (score >= 80 ? "critical" : score >= 60 ? "high" : score >= 35 ? "medium" : "low");

export function ago(iso) {
  if (!iso) return "never";
  const seconds = (Date.now() - new Date(iso)) / 1000;
  const units = [["month", 2629800], ["week", 604800], ["day", 86400], ["hour", 3600], ["minute", 60]];
  for (const [unit, size] of units) if (seconds >= size) return `${plural(Math.floor(seconds / size), unit)} ago`;
  return "just now";
}

export const day = (iso) => (iso ? new Date(iso).toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" }) : "");
export const plural = (n, word, many) => `${n} ${n === 1 ? word : many || word + "s"}`;

export function scoreMark(score, reasons) {
  const el = h("span", { class: `score ${level(score)}`, "aria-label": `Priority ${score} of 100`, role: "img" }, score);
  if (reasons?.length)
    tip(el, () => h("div", { class: "why" }, h("strong", null, "Why this score"),
      reasons.map((r) => h("div", null, h("span", null, r.label), h("b", null, r.points > 0 ? `+${r.points}` : r.points)))));
  return el;
}

// Counts up or down to a number, so a change is noticed.
const shown = new Map();
export function counter(key, value) {
  const el = h("span", { class: "num" }, value);
  const known = shown.has(key), from = known ? shown.get(key) : 0;
  shown.set(key, value);
  if (calm() || from === value || typeof value !== "number") return el;
  const start = performance.now();
  const tick = (now) => {
    const t = Math.min(1, (now - start) / 700);
    el.textContent = Math.round(from + (value - from) * (1 - (1 - t) ** 3));
    if (t < 1 && (el.isConnected || t < 0.1)) requestAnimationFrame(tick);
    else {
      el.textContent = value;
      if (known) land(el, 4);
    }
  };
  requestAnimationFrame(tick);
  return el;
}

// The answer appears on the button itself, where the eyes already are.
export async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    const label = button.dataset.label ||= button.textContent;
    button.style.setProperty("min-width", `${button.offsetWidth}px`);
    button.textContent = "Copied";
    button.classList.add("good");
    land(button, 2);
    clearTimeout(button.timer);
    button.timer = setTimeout(() => { button.textContent = label; button.classList.remove("good"); }, 1600);
  } catch {
    toast("The browser blocked copying", "bad");
  }
}
