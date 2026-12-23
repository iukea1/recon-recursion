// The exposure map. Every ring is one discovery step away from the domain you started with,
// so the distance from the center shows how an attacker would have to dig. Issues orbit the
// host they sit on. Drawn on a canvas so that hundreds of hosts stay smooth; the fix list
// beside it carries the same information for keyboards and screen readers.

import { calm, h, hideTip, level, plural, showTip } from "./ui.js";

const TAU = Math.PI * 2;

export class ExposureMap {
  constructor(canvas, { onissue, onhost, onclear }) {
    Object.assign(this, { canvas, onissue, onhost, onclear });
    this.ctx = canvas.getContext("2d");
    this.nodes = new Map();
    this.view = { x: 0, y: 0, k: 1 };
    this.goal = null;
    this.path = new Set();
    this.lit = null;
    this.ripples = [];
    this.scanning = false;
    this.pointers = new Map();
    this.observer = new ResizeObserver(() => this.resize());
    this.observer.observe(canvas);
    this.theme();
    this.listen();
  }

  destroy() {
    this.observer.disconnect();
    cancelAnimationFrame(this.frame);
    this.dead = true;
  }

  theme() {
    const css = getComputedStyle(document.documentElement);
    this.c = Object.fromEntries(
      ["bg", "ink", "soft", "faint", "route", "sea1", "sea2", "sea3", "sea4", "critical", "high", "medium", "low"].map((k) => [k, css.getPropertyValue(`--${k}`).trim()]));
    this.wake();
  }

  // ---- data and layout ----

  set(map, domains = []) {
    this.domains = domains;
    const byId = new Map(map.nodes.map((n) => [n.id, n]));
    const hosts = map.nodes.filter((n) => n.kind === "root" || n.kind === "host");
    const hostOf = (n) => {
      for (let at = n, i = 0; at && i < 20; at = byId.get(at.parent), i++) if (at.kind === "host" || at.kind === "root") return at.id;
      return null;
    };
    const kids = new Map(), roots = [];
    for (const n of hosts) {
      const parent = byId.has(n.parent) ? hostOf(byId.get(n.parent)) : null;
      if (parent && parent !== n.id) kids.set(parent, [...(kids.get(parent) || []), n]);
      else roots.push(n);
    }
    // One root sits in the middle; several share an invisible center.
    const main = roots.filter((r) => r.kind === "root");
    let center = main.length === 1 ? main[0] : { id: "\0center", kind: "center", label: "" };
    kids.set(center.id, [...(kids.get(center.id) || []), ...roots.filter((r) => r !== center)]);
    // The first domain of the scope file is the center itself, not one step away from it.
    const domain = kids.get(center.id).find((n) => n.label === domains[0]);
    if (domain) {
      kids.set(domain.id, [...(kids.get(domain.id) || []), ...kids.get(center.id).filter((n) => n !== domain)]);
      byId.set(center.id, domain);
      center = { ...domain, kind: "root" };
    }

    const weight = (n, seen = new Set()) => {
      if (seen.has(n.id)) return 0;
      seen.add(n.id);
      const below = kids.get(n.id) || [];
      return (n.w = Math.max(1, below.reduce((sum, k) => sum + weight(k, seen), 0)));
    };
    weight(center);
    const next = new Map(), counts = [];
    const place = (n, depth, from, to, parent) => {
      if (next.has(n.id)) return;
      const old = this.nodes.get(n.id), a = (from + to) / 2;
      counts[depth] = (counts[depth] || 0) + 1;
      const node = { ...n, depth, angle: a, up: parent?.id, issues: [], old };
      next.set(n.id, node);
      const below = (kids.get(n.id) || []).slice().sort((p, q) => (q.score || 0) - (p.score || 0));
      // alternate heavy branches left and right so that the map stays balanced
      const spread = below.filter((_, i) => i % 2).reverse().concat(below.filter((_, i) => !(i % 2)));
      const total = spread.reduce((sum, k) => sum + k.w, 0) || 1;
      let at = from;
      for (const k of spread) {
        const size = ((to - from) * k.w) / total;
        place(k, depth + 1, at, at + size, node);
        at += size;
      }
    };
    place(center, 0, -Math.PI / 2, TAU - Math.PI / 2, null);

    this.radii = [0];
    counts.forEach((count, depth) => {
      if (depth) this.radii[depth] = Math.max(this.radii[depth - 1] + Math.max(46, 124 - depth * 17), (count * 24) / TAU);
    });
    for (const n of next.values()) {
      const r = this.radii[n.depth] + (n.depth ? ((this.hash(n.id) % 100) / 100 - 0.5) * 16 : 0);
      n.tx = Math.cos(n.angle) * r;
      n.ty = Math.sin(n.angle) * r;
    }
    for (const n of map.nodes.filter((m) => m.kind === "issue")) {
      const host = next.get(hostOf(n)) || next.get(center.id);
      host.issues.push({ ...n, onHost: host.id });
    }
    this.issueNodes = [];
    for (const host of next.values()) {
      host.issues.sort((a, b) => b.score - a.score);
      host.issues.forEach((issue, i) => {
        const fan = Math.min(2.6, 0.62 * host.issues.length), step = host.issues.length > 1 ? fan / (host.issues.length - 1) : 0;
        const a = host.depth ? host.angle - fan / 2 + i * step + (host.issues.length > 1 ? 0 : fan / 2) : -Math.PI * ((i + 1) / (host.issues.length + 1)); // above the middle, clear of its name
        const d = host.depth ? 19 + (i % 2) * 5 : 34;
        issue.tx = host.tx + Math.cos(a) * d;
        issue.ty = host.ty + Math.sin(a) * d;
        issue.old = this.nodes.get(issue.id);
        this.issueNodes.push(issue);
      });
    }
    for (const issue of this.issueNodes) next.set(issue.id, issue);
    // New nodes grow out of the place they were found from.
    for (const n of next.values()) {
      const from = n.old || this.nodes.get(n.up || n.onHost) || next.get(n.up || n.onHost);
      n.x = calm() ? n.tx : n.old ? n.old.x : from?.x ?? 0;
      n.y = calm() ? n.ty : n.old ? n.old.y : from?.y ?? 0;
      n.vx = n.vy = 0;
      n.grow = n.old || calm() ? 1 : 0;
      n.wait = n.old ? 0 : (n.depth ?? (next.get(n.onHost)?.depth || 0) + 1) * 130 + (this.hash(n.id) % 160);
      delete n.old;
    }
    const first = !this.nodes.size;
    this.nodes = next;
    this.born = performance.now();
    this.more = map.more || 0;
    this.select(this.selected, false);
    if (first) this.fit(false);
    this.wake();
  }

  hash(text) {
    let v = 7;
    for (let i = 0; i < text.length; i++) v = (v * 31 + text.charCodeAt(i)) >>> 0;
    return v;
  }

  short(label) {
    const domain = this.domains.find((d) => label.endsWith(`.${d}`)), name = domain ? label.slice(0, -domain.length - 1) : label;
    return name.length > 26 ? `${name.slice(0, 25)}…` : name;
  }

  // ---- selection: light the way from the center to the thing ----

  select(id, move = true) {
    this.selected = id && this.nodes.has(id) ? id : null;
    this.path = new Set();
    let at = this.nodes.get(this.selected);
    while (at && !this.path.has(at.id)) {
      this.path.add(at.id);
      at = this.nodes.get(at.onHost || at.up);
    }
    if (this.selected && move) this.frameNodes([...this.path].map((p) => this.nodes.get(p)));
    this.wake();
  }

  highlight(hosts) {
    this.lit = hosts?.length ? new Set([...this.nodes.values()].filter((n) => hosts.includes(n.label)).map((n) => n.id)) : null;
    if (this.lit?.size) this.frameNodes([...this.lit].map((i) => this.nodes.get(i)));
    this.wake();
  }

  // ---- camera ----

  resize() {
    const { clientWidth: w, clientHeight: hgt } = this.canvas;
    if (!w || !hgt) return;
    const dpr = Math.min(2, devicePixelRatio || 1), first = !this.w;
    Object.assign(this, { w, h: hgt, dpr });
    this.canvas.width = w * dpr;
    this.canvas.height = hgt * dpr;
    if (first) this.fit(false);
    this.draw(performance.now());
    this.wake();
  }

  frameNodes(list, animate = true, most = 1.7) {
    if (!this.w || !list.length) return;
    const xs = list.map((n) => n.tx), ys = list.map((n) => n.ty), pad = 70;
    const x0 = Math.min(...xs) - pad, x1 = Math.max(...xs) + pad, y0 = Math.min(...ys) - pad, y1 = Math.max(...ys) + pad;
    const w = this.w, top = w < 600 ? 44 : 0, hgt = this.h - top; // the headline covers the top of a small map
    const k = Math.max(0.12, Math.min(most, w / (x1 - x0), hgt / (y1 - y0)));
    this.goal = { k, x: w / 2 - ((x0 + x1) / 2) * k, y: top + hgt / 2 - ((y0 + y1) / 2) * k };
    if (!animate || calm()) {
      this.view = this.goal;
      this.goal = null;
    }
    this.wake();
  }

  fit(animate = true) {
    this.frameNodes([...this.nodes.values()], animate, 1.35);
  }

  zoom(factor, cx = this.w / 2, cy = this.h / 2, animate = true) {
    const from = this.goal || this.view, k = Math.max(0.1, Math.min(5, from.k * factor));
    const to = { k, x: cx - ((cx - from.x) * k) / from.k, y: cy - ((cy - from.y) * k) / from.k };
    if (animate && !calm()) this.goal = to;
    else {
      this.view = to;
      this.goal = null;
    }
    this.wake();
  }

  // ---- live scan ----

  setScanning(on) {
    this.scanning = on;
    this.wake();
  }

  ping(value) {
    if (calm()) return;
    const known = [...this.nodes.values()].find((n) => n.label && value.includes(n.label) && n.depth !== undefined);
    const a = Math.random() * TAU, r = this.radii?.[1 + Math.floor(Math.random() * Math.max(1, this.radii.length - 1))] || 120;
    this.ripples.push({ x: known ? known.x : Math.cos(a) * r, y: known ? known.y : Math.sin(a) * r, at: performance.now() });
    if (this.ripples.length > 40) this.ripples.shift();
    this.wake();
  }

  // ---- pointer ----

  listen() {
    const el = this.canvas, at = (e) => [e.offsetX, e.offsetY];
    let moved = 0;
    el.addEventListener("pointerdown", (e) => {
      el.setPointerCapture(e.pointerId);
      this.pointers.set(e.pointerId, at(e));
      moved = 0;
      hideTip();
    });
    el.addEventListener("pointermove", (e) => {
      const old = this.pointers.get(e.pointerId), [x, y] = at(e);
      if (!old) return this.hoverAt(x, y, e);
      if (this.pointers.size === 2) {
        const [, other] = [...this.pointers].find(([id]) => id !== e.pointerId);
        const gap = (p) => Math.hypot(p[0] - other[0], p[1] - other[1]);
        this.zoom(gap([x, y]) / Math.max(1, gap(old)), (x + other[0]) / 2, (y + other[1]) / 2, false);
      } else {
        this.goal = null;
        this.view = { ...this.view, x: this.view.x + x - old[0], y: this.view.y + y - old[1] };
      }
      moved += Math.abs(x - old[0]) + Math.abs(y - old[1]);
      this.pointers.set(e.pointerId, [x, y]);
      if (moved > 5) el.classList.add("grabbing");
      this.wake();
    });
    const up = (e) => {
      if (!this.pointers.delete(e.pointerId)) return;
      el.classList.remove("grabbing");
      if (moved > 5 || e.type === "pointercancel") return;
      const node = this.hit(...at(e));
      if (!node) this.onclear?.();
      else if (node.kind === "issue") this.onissue?.(node.issue_id || node.id);
      else if (node.kind !== "center") this.onhost?.(node.host || node.label);
    };
    el.addEventListener("pointerup", up);
    el.addEventListener("pointercancel", up);
    el.addEventListener("pointerleave", () => this.hoverAt(-1e4, -1e4));
    el.addEventListener("wheel", (e) => {
      e.preventDefault();
      const [x, y] = at(e);
      this.zoom(Math.exp(-Math.max(-60, Math.min(60, e.deltaY)) * (e.ctrlKey ? 0.012 : 0.006)), x, y, false);
      hideTip();
    }, { passive: false });
  }

  hit(px, py) {
    const { x, y, k } = this.view, reach = 13;
    let best = null, near = reach;
    for (const n of this.nodes.values()) {
      const d = Math.hypot(n.x * k + x - px, n.y * k + y - py) - (n.kind === "root" ? 10 : 0) - (n.kind === "issue" ? 2 : 0);
      if (d < near) [best, near] = [n, d];
    }
    return best;
  }

  hoverAt(px, py, event) {
    const node = this.hit(px, py);
    if (node === this.hover) return;
    this.hover = node;
    this.canvas.style.cursor = node ? "pointer" : "";
    if (!node || node.kind === "center") hideTip();
    else if (event) {
      const box = this.canvas.getBoundingClientRect(), { x, y, k } = this.view;
      showTip(() => h("div", { class: "maptip" },
        h("strong", null, node.label),
        node.via ? h("span", null, `Found via ${node.via}`) : null,
        node.issues?.length ? h("span", null, plural(node.issues.length, "exposure")) : null,
        node.new ? h("em", null, "New since last scan") : null), box.left + node.x * k + x, box.top + node.y * k + y + 8);
    }
    this.wake();
  }

  // ---- drawing ----

  wake() {
    if (this.dead || this.running) return;
    this.running = true;
    this.frame = requestAnimationFrame((t) => this.tick(t));
  }

  tick(now) {
    this.running = false;
    if (this.dead || !this.w) return;
    let busy = false;
    for (const n of this.nodes.values()) {
      if (now - this.born < n.wait) {
        busy = true;
        continue;
      }
      if (n.grow < 1) n.grow = Math.min(1, n.grow + 0.055);
      n.vx = (n.vx + (n.tx - n.x) * 0.055) * 0.76;
      n.vy = (n.vy + (n.ty - n.y) * 0.055) * 0.76;
      n.x += n.vx;
      n.y += n.vy;
      if (n.grow < 1 || Math.abs(n.vx) + Math.abs(n.vy) > 0.02) busy = true;
    }
    if (this.goal) {
      const v = this.view, g = this.goal, t = 0.13;
      this.view = { x: v.x + (g.x - v.x) * t, y: v.y + (g.y - v.y) * t, k: v.k + (g.k - v.k) * t };
      if (Math.abs(g.x - v.x) + Math.abs(g.y - v.y) < 0.4 && Math.abs(g.k - v.k) < 0.002) this.goal = null;
      busy = true;
    }
    this.ripples = this.ripples.filter((r) => now - r.at < 1500);
    this.draw(now);
    const alive = !calm() && (this.scanning || this.selected || this.ripples.length || this.issueNodes?.some((i) => i.new));
    if ((busy || alive) && !document.hidden) this.wake();
  }

  draw(now) {
    const { ctx, dpr, c } = this, { x, y, k } = this.view;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, this.w, this.h);
    const X = (n) => n.x * k + x, Y = (n) => n.y * k + y;
    const focus = this.path.size ? this.path : this.lit;
    const dim = (id) => (focus && !focus.has(id) ? 0.22 : 1);

    // depth: each step away from the domain is deeper water
    const far = (this.radii || []).length;
    for (let i = far; i >= 1; i--) {
      ctx.fillStyle = c[`sea${Math.min(4, i)}`];
      ctx.beginPath();
      ctx.arc(x, y, (this.radii[i - 1] + (i > 1 ? 40 : 62)) * k, 0, TAU);
      ctx.fill();
    }
    ctx.font = "500 13px Archivo, sans-serif";
    ctx.textAlign = "center";
    for (let i = 1; i < far && this.w > 600; i++) {
      if (this.radii[i] * k < 40) continue;
      ctx.globalAlpha = 0.9;
      ctx.fillStyle = c.soft;
      ctx.fillText(i === 1 ? "1 step" : `${i} steps`, x, y - (this.radii[i] + 27) * k);
    }
    ctx.textAlign = "left";
    if (this.scanning && !calm()) {
      // a sounding runs outwards while a scan is on
      const t = (now / 2400) % 1;
      ctx.globalAlpha = 1 - t;
      ctx.strokeStyle = c.route;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(x, y, ((this.radii.at(-1) || 200) + 60) * k * t, 0, TAU);
      ctx.stroke();
    }

    // links
    const link = (from, to) => {
      const mx = ((from.x + to.x) / 2) * 0.94, my = ((from.y + to.y) / 2) * 0.94;
      ctx.beginPath();
      ctx.moveTo(X(from), Y(from));
      ctx.quadraticCurveTo(mx * k + x, my * k + y, X(to), Y(to));
      ctx.stroke();
    };
    for (const n of this.nodes.values()) {
      const from = this.nodes.get(n.up || n.onHost);
      if (!from || !n.grow || from.kind === "center") continue;
      const on = this.path.has(n.id);
      if (on) continue;
      ctx.globalAlpha = 0.75 * n.grow * dim(n.id);
      ctx.strokeStyle = c.faint;
      ctx.lineWidth = 1;
      link(from, n);
    }
    if (this.path.size > 1) {
      ctx.lineCap = "round";
      for (const id of this.path) {
        const n = this.nodes.get(id), from = this.nodes.get(n.up || n.onHost);
        if (!from || from.kind === "center") continue;
        ctx.globalAlpha = 1;
        ctx.strokeStyle = c.route;
        ctx.lineWidth = 2.5;
        ctx.setLineDash([9, 6]);
        ctx.lineDashOffset = calm() ? 0 : -now / 45;
        link(from, n);
        ctx.setLineDash([]);
      }
    }

    // ripples from live discoveries
    for (const r of this.ripples) {
      const t = (now - r.at) / 1500;
      ctx.globalAlpha = (1 - t) * 0.8;
      ctx.strokeStyle = c.route;
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.arc(r.x * k + x, r.y * k + y, 3 + t * 30, 0, TAU);
      ctx.stroke();
    }

    // nodes
    const size = Math.max(0.6, Math.min(1.7, k ** 0.5));
    for (const n of this.nodes.values()) {
      if (n.kind === "center" || !n.grow) continue;
      const px = X(n), py = Y(n), grow = n.grow * size, hot = n === this.hover || n.id === this.selected;
      if (px < -60 || py < -60 || px > this.w + 60 || py > this.h + 60) continue;
      ctx.globalAlpha = dim(n.id);
      if (n.kind === "issue") {
        // a hazard mark: a diamond, with a dotted danger line around new ones
        const r = (5 + n.score / 17) * grow * (hot ? 1.3 : 1);
        ctx.fillStyle = c[level(n.score)];
        ctx.strokeStyle = c.bg;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(px, py - r);
        ctx.lineTo(px + r, py);
        ctx.lineTo(px, py + r);
        ctx.lineTo(px - r, py);
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
        if (n.new) {
          ctx.strokeStyle = c.route;
          ctx.lineWidth = 2;
          ctx.setLineDash([2, 4]);
          ctx.lineDashOffset = calm() ? 0 : now / 90;
          ctx.beginPath();
          ctx.arc(px, py, r + 6, 0, TAU);
          ctx.stroke();
          ctx.setLineDash([]);
        }
        continue;
      }
      const root = n.kind === "root", on = this.path.has(n.id) || hot, r = (root ? 8 : 3.4) * grow * (hot ? 1.3 : 1);
      ctx.fillStyle = root || !on ? c.ink : c.route;
      ctx.beginPath();
      ctx.arc(px, py, r, 0, TAU);
      ctx.fill();
      if (root) {
        ctx.strokeStyle = c.ink;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(px, py, r + 5, 0, TAU);
        ctx.stroke();
      }
    }
    this.labels(X, Y, size, focus);
    ctx.globalAlpha = 1;
  }

  labels(X, Y, size, focus) {
    const { ctx, c } = this, taken = [];
    const rank = (n) => (n.kind === "root" ? 1e4 : 0) + (this.path.has(n.id) ? 5e3 : 0) + (n === this.hover ? 6e3 : 0) + (this.lit?.has(n.id) ? 4e3 : 0) + (n.new ? 60 : 0) + (n.score || 0);
    const list = [...this.nodes.values()].filter((n) => n.kind !== "issue" && n.kind !== "center" && n.grow > 0.6).sort((a, b) => rank(b) - rank(a));
    ctx.textBaseline = "middle";
    for (const n of list) {
      const strong = n.kind === "root" || this.path.has(n.id) || n === this.hover || this.lit?.has(n.id);
      if (focus && !strong) continue;
      if (!strong && this.view.k < 0.62 && !n.issues.length && !n.new && n.depth > 1) continue;
      ctx.font = `${n.kind === "root" ? 700 : strong ? 650 : 480} ${n.kind === "root" ? 16 : 13}px Archivo, sans-serif`;
      const text = n.kind === "root" ? n.label : this.short(n.label), w = ctx.measureText(text).width;
      // Labels sit on the inner side of a host, because its issues fan outwards.
      const left = n.depth && Math.cos(n.angle) >= 0 && n.issues.length > 0 ? true : n.depth ? Math.cos(n.angle) < 0 && !n.issues.length : false;
      const gap = n.kind === "root" ? 0 : 10 * size;
      const px = n.kind === "root" ? X(n) - w / 2 : left ? X(n) - gap - w : X(n) + gap, py = Y(n) + (n.kind === "root" ? 30 : 0);
      const box = [px - 4, py - 9, px + w + 4, py + 9];
      if (!strong && taken.some((t) => box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1])) continue;
      taken.push(box);
      ctx.globalAlpha = 1;
      ctx.lineWidth = 3;
      ctx.lineJoin = "round";
      ctx.strokeStyle = c[`sea${Math.min(4, n.depth + 1)}`];
      ctx.strokeText(text, px, py);
      ctx.fillStyle = c.ink;
      ctx.fillText(text, px, py);
    }
  }
}
