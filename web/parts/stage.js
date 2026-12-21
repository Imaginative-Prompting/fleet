/**
 * The One Tap picture under his finger. A tap is a click on the page; two fingers zoom about the point between them;
 * one finger drags once zoomed. Moves are written straight to the frame, so they never wait on a render.
 */
import { h } from "/lib/dom.js";
import { motionOn, play } from "/lib/motion.js";
import { wideScreen } from "/lib/screen.js";
import { copy } from "/copy.js";

const MOST = 5;
const SLOP = 8; // a finger wobbles this far and still means a tap

export class Stage {
  /**
   * onTap(x, y) with 0..1 across the picture. onZoom() after the zoom changed (the button shows it).
   *
   * Zoom 1 is the whole page. `fill` is the zoom at which the picture covers the stage: a phone starts there, because
   * a whole page at phone width is too small to tap with any aim. The frame is laid out at fill size, so that is
   * where it is sharpest, and every other zoom is a scale of it.
   */
  constructor({ onTap, onZoom }) {
    this.onTap = onTap;
    this.onZoom = onZoom;
    this.fingers = new Map();
    this.fill = 1;
    this.ratio = 1.6;
    this.sized = new ResizeObserver(() => this.measure() && requestAnimationFrame(() => this.onZoom())); // painting inside a size change would start another
    this.reset();
  }

  /** A new request: back to where a picture opens. A finger already down was on the old one, so its tap is dropped. */
  reset() {
    this.fingers.clear();
    this.zoom = 0; // until the stage has a size
    this.his = false; // he, or the film, chose the zoom; until then it is the one a picture opens at
    this.x = 0;
    this.y = 0;
    this.aim = null;
    this.measure();
  }

  /** The film drives zoom and pan from its own clock. */
  set({ zoom, x, y }) {
    this.his = true;
    this.zoom = Math.max(1, Math.min(MOST, zoom));
    this.x = x;
    this.y = y;
    this.write();
  }

  /** Fit the picture to the stage. True when that changed the zoom, which the button shows. */
  measure() {
    const w = this.stage?.clientWidth;
    const tall = this.stage?.clientHeight;
    if (!w || !tall) return false;
    const wide = tall * this.ratio;
    this.fill = Math.max(w, wide) / Math.min(w, wide);
    const before = this.zoom;
    if (!this.his) this.zoom = wideScreen.matches ? 1 : Math.min(MOST, this.fill);
    this.clamp();
    this.write();
    return before !== this.zoom;
  }

  get scale() {
    return (this.zoom || this.fill) / this.fill;
  }

  write() {
    if (!this.frame) return;
    this.frame.style.transform = `translate3d(${this.x.toFixed(2)}px, ${this.y.toFixed(2)}px, 0) scale(${this.scale.toFixed(4)})`;
    if (this.held && this.point) this.place(this.held, ...this.point);
  }

  /** Put a ring over a point of the picture. It sits on the stage, so it is the same size at any zoom. */
  place(el, x, y) {
    const { stage, frame } = this;
    if (!stage || !frame) return; // the picture arrives before the stage around it; measuring the stage places the ring
    el.style.left = `${stage.clientWidth / 2 + this.x + (x - 0.5) * frame.offsetWidth * this.scale}px`;
    el.style.top = `${stage.clientHeight / 2 + this.y + (y - 0.5) * frame.offsetHeight * this.scale}px`;
  }

  /** The picture may be dragged until its edge meets the stage's edge, and no further. */
  clamp() {
    const { stage, frame } = this;
    if (!stage || !frame) return;
    const spareX = Math.max(0, (frame.offsetWidth * this.scale - stage.clientWidth) / 2);
    const spareY = Math.max(0, (frame.offsetHeight * this.scale - stage.clientHeight) / 2);
    this.x = Math.max(-spareX, Math.min(spareX, this.x));
    this.y = Math.max(-spareY, Math.min(spareY, this.y));
  }

  /** Zoom to a level, keeping the page under (clientX, clientY) where it is. */
  zoomTo(level, clientX, clientY, smooth = false) {
    const { stage, frame } = this;
    if (!stage || !frame) return;
    const was = getComputedStyle(frame).transform;
    const next = Math.max(1, Math.min(MOST, level));
    const r = stage.getBoundingClientRect();
    const px = (clientX ?? r.left + r.width / 2) - (r.left + r.width / 2);
    const py = (clientY ?? r.top + r.height / 2) - (r.top + r.height / 2);
    const k = next / this.zoom;
    this.x = px - (px - this.x) * k;
    this.y = py - (py - this.y) * k;
    const shown = this.level;
    this.his = true;
    this.zoom = next;
    this.clamp();
    this.write();
    if (smooth) this.glide = play(frame, [{ transform: was }, { transform: frame.style.transform }], { dur: "quick" });
    if (shown !== this.level) this.onZoom();
  }

  /** The button: the whole page, then covering the stage, then closer, then around again. */
  step() {
    const covers = this.fill > 1.25 ? this.fill : 2;
    const next = [1, covers, Math.min(MOST, covers * 1.5)].find((z) => z > this.zoom + 0.05) || 1;
    this.zoomTo(next, undefined, undefined, true);
  }

  /** Where on the picture a point on the screen is, 0..1 each way. */
  at(clientX, clientY) {
    const r = this.frame.querySelector("img")?.getBoundingClientRect();
    return r?.width ? [(clientX - r.left) / r.width, (clientY - r.top) / r.height] : null;
  }

  ring(x, y) {
    const el = document.createElement("span");
    el.className = "tap-ring";
    this.place(el, x, y);
    el.addEventListener("animationend", () => el.remove());
    this.stage.append(el);
    if (!motionOn()) setTimeout(() => el.remove(), 400);
  }

  send(x, y) {
    if (!(x >= 0 && x < 1 && y >= 0 && y < 1)) return;
    this.ring(x, y);
    this.onTap(x, y);
  }

  down = (ev) => {
    if (!ev.isTrusted || ev.button || ev.target.closest("button")) return;
    this.glide?.finish(); // a touch takes over at once
    this.stage.setPointerCapture(ev.pointerId);
    this.fingers.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
    this.aim = null;
    if (this.fingers.size === 1) this.start = { x: ev.clientX, y: ev.clientY, moved: false };
    else this.pinch = this.span(), (this.start.moved = true);
  };

  span() {
    const [a, b] = [...this.fingers.values()];
    return { d: Math.hypot(a.x - b.x, a.y - b.y) || 1, x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 };
  }

  move = (ev) => {
    const f = this.fingers.get(ev.pointerId);
    if (!f) return;
    const dx = ev.clientX - f.x;
    const dy = ev.clientY - f.y;
    f.x = ev.clientX;
    f.y = ev.clientY;
    if (this.fingers.size >= 2) {
      const now = this.span();
      this.x += now.x - this.pinch.x;
      this.y += now.y - this.pinch.y;
      this.zoomTo(this.zoom * (now.d / this.pinch.d), now.x, now.y);
      this.pinch = now;
      return;
    }
    if (!this.start.moved && Math.hypot(ev.clientX - this.start.x, ev.clientY - this.start.y) > SLOP) this.start.moved = true;
    if (this.start.moved) {
      this.x += dx;
      this.y += dy;
      this.clamp();
      this.write();
    }
  };

  up = (ev) => {
    if (!this.fingers.delete(ev.pointerId)) return;
    if (this.fingers.size) return; // the other finger of a pinch is still down
    if (!this.start.moved && ev.type === "pointerup") {
      const p = this.at(ev.clientX, ev.clientY);
      if (p) this.send(...p);
    }
  };

  /** A trackpad pinch arrives as a wheel with ctrl held; a plain scroll drags a zoomed picture. */
  wheel = (ev) => {
    if (ev.ctrlKey) {
      ev.preventDefault();
      this.zoomTo(this.zoom * Math.exp(-ev.deltaY / 100), ev.clientX, ev.clientY);
    } else if (this.zoom > 1.02) {
      ev.preventDefault();
      this.x -= ev.deltaX;
      this.y -= ev.deltaY;
      this.clamp();
      this.write();
    }
  };

  /** Without a pointer: arrows move a ring over the picture, Enter taps there. */
  key = (ev) => {
    if (!ev.isTrusted) return;
    const by = ev.shiftKey ? 0.1 : 0.02;
    const go = { ArrowLeft: [-by, 0], ArrowRight: [by, 0], ArrowUp: [0, -by], ArrowDown: [0, by] }[ev.key];
    if (go) {
      const [x, y] = this.aim || [0.5, 0.5];
      this.aim = [Math.min(0.99, Math.max(0, x + go[0])), Math.min(0.99, Math.max(0, y + go[1]))];
    } else if (ev.key === "Enter" && this.aim) {
      this.send(...this.aim);
    } else if (ev.key === "Escape" && this.aim) {
      this.aim = null;
    } else return;
    ev.preventDefault();
    this.onZoom();
  };

  staged = (el) => {
    if (el === this.stage) return;
    this.sized.disconnect();
    this.stage = el;
    this.fingers.clear();
    if (!el) return;
    this.sized.observe(el);
    if (this.measure()) this.onZoom();
  };

  holding = (el) => {
    this.held = el;
    if (el && this.frame && this.point) this.place(el, ...this.point);
  };

  framed = (el) => {
    if (el === this.frame) return;
    this.frame = el;
    this.write();
    if (el) play(el, [{ opacity: 0 }, { opacity: 1 }], { dur: "quick" });
  };

  /**
   * `picture` is { src, ratio } or null; `note` fills the stage instead. `old` stands in for a picture that is on its
   * way: dimmed, and out of reach of a press. `held` keeps a ring up (the film's clock).
   */
  view({ picture, old = null, alt = "", note = null, held = null }) {
    const shown = picture || old;
    if (!picture) this.stage?.querySelectorAll(".tap-ring").forEach((el) => el.remove());
    if (shown && shown.ratio !== this.ratio) {
      this.ratio = shown.ratio;
      queueMicrotask(() => this.measure() && this.onZoom());
    }
    this.point = held ? [Number(held.x), Number(held.y)] : this.aim;
    return h("div", {
      class: "tap-stage", key: "stage", inert: !picture && Boolean(old), tabindex: picture ? "0" : null, role: picture ? "application" : null, "aria-label": picture ? copy.tap.stageLabel : null,
      ref: this.staged,
      ...(picture ? { onpointerdown: this.down, onpointermove: this.move, onpointerup: this.up, onpointercancel: this.up, onwheel: this.wheel, onkeydown: this.key } : {}),
    },
    shown
      ? h("div", { class: "tap-frame", key: "frame", "data-zoom": "fill", "data-state": picture ? null : "old", ref: this.framed },
        h("img", { src: shown.src, alt, draggable: "false" }))
      : note ? h("p", { class: "tap-note", key: "note" }, note) : null,
    picture && this.point ? h("span", { class: "tap-ring", key: "held", "data-state": "held", ref: this.holding }) : null,
    shown && this.zoom ? h("button", { class: "tap-zoom", key: "zoom", type: "button", "aria-label": copy.tap.zoomLabel(this.level), onclick: () => this.step() }, `${this.level}×`) : null);
  }

  /** "2" when it is as good as 2, else "1.4". */
  get level() {
    const z = this.zoom;
    return Math.abs(z - Math.round(z)) < 0.08 ? Math.round(z) : Number(z.toFixed(1));
  }
}
