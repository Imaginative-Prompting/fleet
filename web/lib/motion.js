/**
 * Motion: one switch, the stylesheet's own timings, and moves that always start from where things are on screen.
 *
 * Nothing here blocks input. A row that is gliding is already at its final place as far as a tap is concerned, and a
 * second change mid-glide starts from the current position. Only transform and opacity are animated.
 */

const root = document.documentElement;
const PREF_KEY = "fleet.motion"; // "system" | "on" | "off" ("flat" is the old word for off)
const reduced = matchMedia("(prefers-reduced-motion: reduce)");

// ---- the switch ----------------------------------------------------------------------------------------------------

export function motionPref() {
  try {
    const v = localStorage.getItem(PREF_KEY);
    return v === "on" ? "on" : v === "off" || v === "flat" ? "off" : "system";
  } catch {
    return "system";
  }
}

export function setMotionPref(value) {
  try {
    if (value === "system") localStorage.removeItem(PREF_KEY);
    else localStorage.setItem(PREF_KEY, value);
  } catch {
    // Private browsing: the choice lasts until the page closes.
  }
  applyMotion(value);
}

function applyMotion(pref = motionPref()) {
  const paused = root.dataset.demoClockPaused === "1"; // the film's clock: every frame must be still
  const off = paused || pref === "off" || (pref === "system" && reduced.matches);
  const next = off ? "off" : "on";
  if (root.dataset.motion === next) return;
  root.dataset.motion = next;
  if (off) stopEverything();
  window.dispatchEvent(new Event("fleet:motionchange"));
}

/** Out of sight nothing plays: started there, it would wait, and play when he looks again. */
export const motionOn = () => root.dataset.motion !== "off" && !document.hidden;
document.addEventListener("visibilitychange", () => document.hidden && stopEverything());

reduced.addEventListener("change", () => applyMotion());
new MutationObserver(() => applyMotion()).observe(root, { attributes: true, attributeFilter: ["data-demo-clock-paused"] });

// ---- the stylesheet's timings --------------------------------------------------------------------------------------

let tokens = null;

function token(name) {
  if (!tokens) {
    const cs = getComputedStyle(root);
    const ms = (n) => {
      const raw = cs.getPropertyValue(n).trim();
      return raw.endsWith("ms") ? parseFloat(raw) : parseFloat(raw) * 1000;
    };
    const read = {
      press: ms("--dur-press"), quick: ms("--dur-quick"), move: ms("--dur-move"), sheet: ms("--dur-sheet"),
      exit: parseFloat(cs.getPropertyValue("--exit")), rise: parseFloat(cs.getPropertyValue("--rise")),
      out: cs.getPropertyValue("--ease-out").trim(), in: cs.getPropertyValue("--ease-in").trim(),
      spring: cs.getPropertyValue("--ease-spring").trim(),
    };
    if (!Number.isFinite(read.move)) return { press: 0, quick: 0, move: 0, sheet: 0, exit: 1, rise: 0, out: "linear", in: "linear", spring: "linear" }[name];
    tokens = read;
  }
  return tokens[name];
}

const running = new Set();

function stopEverything() {
  for (const a of running) a.finish();
  running.clear();
}

/**
 * Play keyframes with the design's own timings. Returns the Animation, or null when motion is off (the caller is then
 * already in the end state, because the end state is what the stylesheet says without any animation).
 */
export function play(el, frames, { dur = "move", ease = "out", exit = false, fill = "none", delay = 0 } = {}) {
  if (!motionOn() || !el.animate) return null;
  const duration = token(dur) * (exit ? token("exit") : 1);
  if (!duration) return null;
  const a = el.animate(frames, { duration, easing: token(exit ? "in" : ease), fill, delay });
  running.add(a);
  const done = () => running.delete(a);
  a.addEventListener("finish", done);
  a.addEventListener("cancel", done);
  return a;
}

// ---- rows that enter, leave and make room --------------------------------------------------------------------------

const tracked = new Set(); // every element the renderer marked `flip`
const covering = new WeakSet(); // of those, the ones marked "over": new, they cover what leaves from their place
const glide = new WeakMap(); // element -> its running move
let before = null; // element -> where it was on screen before this change
let entering = [];
const going = new Map(); // element on its way out -> its fade
let leaving = [];

export function track(el, flip) {
  if (flip) tracked.add(el);
  else tracked.delete(el);
  if (flip === "over") covering.add(el);
}

const onScreen = (r) => r.bottom > 0 && r.top < innerHeight && r.width > 0;

/** Called by the renderer once per render, just before the first change to the structure. */
export function beforeLayoutChange() {
  if (before) return;
  before = new Map();
  for (const el of tracked) {
    if (!el.isConnected) tracked.delete(el);
    else if (motionOn() && !el.closest("[data-tab][hidden]")) before.set(el, el.getBoundingClientRect()); // includes a move in progress
  }
}

export function enter(el) {
  if (motionOn()) entering.push(el);
}

/** Returns true if the element will fade where it stood and remove itself; false if the caller should remove it now. */
export function leave(el) {
  const was = before?.get(el);
  for (const row of tracked) if (el.contains(row)) tracked.delete(row); // what is in it goes with it
  if (!motionOn() || !was || !onScreen(was)) return false;
  el.__leaving = true;
  el.dataset.leaving = ""; // for the stylesheet
  el.inert = true;
  leaving.push([el, was]);
  return true;
}

/** The surface it is drawn on: a conversation lies over the list, and what moves in one is nothing to the other. */
function surfaceOf(el) {
  let top = null;
  for (let p = el; p; p = p.parentElement) if (p.__tree) top = p;
  return top;
}

function trackedAbove(el) {
  let p = el.parentElement;
  while (p && !tracked.has(p)) p = p.parentElement;
  return p;
}

/** Out of everyone's way and the size it was, until it has faded. Where it stood is worked out later, from a place that stays the same one. */
function takeOut(el, r) {
  const host = trackedAbove(el); // gliding, it is what the row is placed from; so it is that from the start
  if (host && getComputedStyle(host).position === "static") host.style.position = "relative";
  Object.assign(el.style, { position: "absolute", margin: "0", width: `${r.width}px`, height: `${r.height}px`, top: "0", left: "0" });
}

const SLIDES = ".meter-fill, .switch"; // what the stylesheet moves when a number or a setting changes. Asking for every animation there is costs a tab turn 4 ms

/** `el` comes into sight as things are now: nothing in it is still on its way, not from before and not by the stylesheet. */
export function atRest(el) {
  for (const gone of [...going.keys()]) {
    if (!el.contains(gone)) continue;
    going.delete(gone);
    gone.remove();
  }
  for (const a of running) if (tracked.has(a.effect.target) && el.contains(a.effect.target)) a.finish();
  for (const it of el.querySelectorAll(SLIDES)) for (const a of it.getAnimations({ subtree: true })) a.finish();
}

/** `settle` puts the scrolling right once what leaves is out of the way, before anything is measured. */
export function afterLayoutChange(settle) {
  const was = before;
  const came = entering;
  let went = leaving;
  before = null;
  entering = [];
  leaving = [];
  if (!was || !motionOn()) {
    for (const [el] of went) el.remove();
    settle?.();
    return;
  }

  // Writes first, then every read together, then the animations: one layout, not one per row.
  for (const [el, r] of went) {
    glide.get(el)?.cancel();
    takeOut(el, r);
  }

  settle?.();
  const isNew = new Set(came);
  const moves = new Map(); // what is on screen before or after: how far it has to glide, from where to where
  for (const [el, r] of was) {
    if (!tracked.has(el) || isNew.has(el) || !el.isConnected) continue;
    const now = el.getBoundingClientRect();
    if (onScreen(r) || onScreen(now)) moves.set(el, { x: r.left - now.left, y: r.top - now.top, was: r, now });
  }
  // A glide that was under way goes on as it was, unless this change moves its row: then it starts again from here, and
  // so does what is in it. Everything is measured once more then, as a glide carries along all that stands in its row.
  const gliding = [...moves.keys()].filter((el) => ["running", "paused"].includes(glide.get(el)?.playState));
  const stops = gliding.filter((el) => { const { x, y } = moves.get(el); return Math.abs(x) >= 0.5 || Math.abs(y) >= 0.5; });
  for (const el of gliding) if (stops.some((it) => it.contains(el))) glide.get(el).cancel();
  if (stops.length) {
    for (const [el, m] of moves) {
      m.now = el.getBoundingClientRect();
      m.x = m.was.left - m.now.left;
      m.y = m.was.top - m.now.top;
    }
  }
  let cameNow = came.filter((el) => el.isConnected).map((el) => [el, el.getBoundingClientRect()]).filter(([, r]) => onScreen(r));
  const moved = changedPlaces(moves);
  for (const el of moved) {
    if (moved.some((it) => it !== el && it.contains(el))) continue;
    const { was: r, now } = moves.get(el);
    // What is in it goes and comes with it, as it is now: nothing in there moves, leaves or arrives by itself.
    const inside = (it) => it !== el && el.contains(it);
    for (const row of [...moves.keys()]) if (el.contains(row)) moves.delete(row);
    for (const row of [...going.keys(), ...went.map(([it]) => it)].filter(inside)) {
      going.delete(row);
      row.remove();
    }
    went = went.filter(([it]) => !inside(it));
    cameNow = cameNow.filter(([it]) => !inside(it));
    if (onScreen(now)) cameNow.push([el, now]);
    if (!onScreen(r)) continue;
    const left = el.cloneNode(true);
    Object.assign(left, { __leaving: true, inert: true });
    left.dataset.leaving = "";
    el.after(left);
    takeOut(left, r);
    went.push([left, r]);
  }
  const goneNow = went.map(([el]) => el.getBoundingClientRect()); // last, when nothing it is placed from changes any more
  const carrier = (el) => { // what it stands in takes it along
    for (let p = el.parentElement; p; p = p.parentElement) if (moves.has(p)) return moves.get(p);
    return { x: 0, y: 0 };
  };
  // Rows that were on their way out before this change were cut for that one. Crossed by this one, they end here.
  const meet = (a, b) => a.top < b.bottom - 1 && a.bottom > b.top + 1 && a.left < b.right && a.right > b.left;
  const fading = [];
  for (const [el, a] of going) {
    const r = el.getBoundingClientRect();
    const on = surfaceOf(el);
    const crossed = [...moves].some(([other, { x, y, was: from, now }]) => (Math.abs(x) >= 0.5 || Math.abs(y) >= 0.5) && !other.contains(el) && surfaceOf(other) === on
      && meet(r, { left: Math.min(from.left, now.left), right: Math.max(from.right, now.right), top: Math.min(from.top, now.top), bottom: Math.max(from.bottom, now.bottom) }));
    if (crossed) {
      going.delete(el);
      el.remove();
    } else fading.push({ r, on, left: a.effect.getComputedTiming().endTime - a.currentTime });
  }
  const arrivals = cameNow.map(([el, now]) => {
    const on = carrier(el);
    const along = rideOf(moves, el, now, on);
    const from = { x: on.x, y: on.y + along }; // where it starts, seen from where it will be
    const first = covering.has(el) ? fading.filter(({ r, on: its }) => its === surfaceOf(el) && meet(r, now)) : [];
    const wait = Math.max(0, ...first.map(({ left }) => left));
    return { el, now, along, from, wait, was: new DOMRect(now.left + from.x, now.top + from.y, now.width, now.height) };
  });
  // Two that change places at once: one may come in where the other still fades. It covers all of its way from the start.
  const way = (a, b) => { const top = Math.min(a.top, b.top); return new DOMRect(b.left, top, b.width, Math.max(a.bottom, b.bottom) - top); };
  const covers = new Map([...moves, ...arrivals.filter(({ el }) => covering.has(el) || moved.includes(el)).map(({ el, was, now }) =>
    [el, moved.includes(el) ? { was: way(was, now), now: way(was, now), over: true } : { was, now, over: true }])]);

  went.forEach(([el, r], i) => {
    const on = carrier(el);
    const at = new DOMRect(r.left - on.x, r.top - on.y, r.width, r.height);
    el.style.left = `${at.left - goneNow[i].left}px`;
    el.style.top = `${at.top - goneNow[i].top}px`;
    const cut = cutBy(covers, el, at, on, true);
    const a = play(el, [{ opacity: getComputedStyle(el).opacity, ...cut?.[0] }, { opacity: 0, ...cut?.[1] }], { exit: !cut, fill: "forwards" });
    if (!a) return el.remove();
    going.set(el, a);
    a.finished.catch(() => {}).then(() => { going.delete(el); el.remove(); });
  });

  for (const [el, { x, y }] of moves) {
    const on = carrier(el); // a row inside a section that is itself gliding only makes up the difference
    if (Math.abs(x - on.x) < 0.5 && Math.abs(y - on.y) < 0.5) continue;
    const a = play(el, [{ transform: `translate(${x - on.x}px, ${y - on.y}px)` }, { transform: "none" }]);
    if (a) glide.set(el, a);
  }

  for (const { el, now, along, from, wait } of arrivals) {
    if (wait) { // its place isn't free yet
      const a = play(el, [{ opacity: 0 }, { opacity: 1 }], { delay: wait, fill: "backwards" });
      if (a) glide.set(el, a);
      continue;
    }
    const cut = cutBy(moves, el, now, from, false);
    const start = along || (cut ? 0 : token("rise"));
    const way = start ? [{ transform: `translateY(${start}px)` }, { transform: "none" }] : [];
    const a = play(el, [{ opacity: 0, ...way[0], ...cut?.[0] }, { opacity: 1, ...way[1], ...cut?.[1] }]);
    if (a) glide.set(el, a);
  }
}

/**
 * The rows that would have to pass through their neighbours to get to their new place. Each leaves its old place and
 * comes in at the new one, as if it were two rows. They are the fewest that let all the others keep their order.
 */
function changedPlaces(moves) {
  const lists = new Map();
  for (const row of moves) {
    const list = row[0].parentElement;
    if (lists.has(list)) lists.get(list).push(row);
    else lists.set(list, [row]);
  }
  const out = [];
  for (const rows of lists.values()) {
    rows.sort(([, a], [, b]) => a.now.top - b.now.top);
    const passes = ([, a], [, b]) => a.was.top > b.was.top + 1 && a.now.bottom < b.now.top + 1 && a.was.left < b.was.right && b.was.left < a.was.right; // b was above a, and is under it now
    if (!rows.some((b, i) => i && passes(rows[i - 1], b))) continue;
    const best = []; // the longest run that ends at each row in which none passes another: [its length, the row before]
    rows.forEach((row, i) => {
      best[i] = [1, -1];
      for (let j = 0; j < i; j += 1) if (!passes(rows[j], row) && best[j][0] >= best[i][0]) best[i] = [best[j][0] + 1, j];
    });
    const keep = new Set();
    for (let i = best.reduce((top, [n], k) => (n > best[top][0] ? k : top), 0); i >= 0; i = best[i][1]) keep.add(i);
    rows.forEach(([el], i) => keep.has(i) || out.push(el));
  }
  return out;
}

/**
 * How far a new row starts from its place. What the rows above and below it do together, it does too, and it comes
 * down with the one above; otherwise it stands in its place from the start, and they make room for it. In a section
 * that moves, only what is in there counts: after a row of another section, it would leave its own heading behind.
 */
function rideOf(moves, el, r, on) {
  let above = null;
  let below = null;
  const its = surfaceOf(el);
  let host = el.parentElement;
  while (host && !moves.has(host)) host = host.parentElement;
  for (const [other, m] of moves) {
    if (host && !host.contains(other)) continue;
    if (m.now.right <= r.left || m.now.left >= r.right || other.contains(el) || surfaceOf(other) !== its) continue;
    if (m.now.bottom < r.top + 1) above = above?.now.bottom >= m.now.bottom ? above : m;
    else if (m.now.top > r.bottom - 1) below = below?.now.top <= m.now.top ? below : m;
  }
  const a = above ? above.y - on.y : 0;
  const b = below ? below.y - on.y : 0;
  const along = a < 0 ? a : Math.max(0, Math.min(a, b));
  return Math.abs(along) < 0.5 ? 0 : along;
}

/**
 * Nothing is drawn through anything else: a row that goes is covered by the neighbour that glides over its place, and
 * a row that comes is uncovered by the one that glides away from it. The cut follows that neighbour's own edge from
 * where it was to where it is, so on the same timing the two meet in every frame. All of it is seen from what carries
 * the row (`on`), as the cut moves with it. Null when no neighbour, below it or above, crosses its place.
 *
 * A new row marked "over", or one that changes places, may stand in the place from its first frame: then what goes ends at its edge from the start.
 */
function cutBy(moves, el, r, on, going) {
  const cut = { above: null, below: null }; // from each side, as far as any of them reaches, at the start and at the end
  const its = surfaceOf(el);
  for (const [other, { was, now, over }] of moves) {
    if (was.right <= r.left || was.left >= r.right || other.contains(el) || surfaceOf(other) !== its) continue;
    const from = { top: was.top - on.y, bottom: was.bottom - on.y };
    const [clear, across] = going ? [from, now] : [now, from];
    const below = over ? now.top + now.bottom > r.top + r.bottom : clear.top > r.bottom - 1 && across.top < r.bottom - 1;
    const crosses = over ? Math.max(from.bottom, now.bottom) > r.top + 1 && Math.min(from.top, now.top) < r.bottom - 1 : below || (clear.bottom < r.top + 1 && across.bottom > r.top + 1);
    if (!crosses) continue;
    const side = below ? "below" : "above";
    const reach = [from, now].map((at) => (below ? r.bottom - at.top : at.bottom - r.top));
    cut[side] = cut[side]?.map((far, i) => Math.max(far, reach[i])) || reach;
  }
  const { above, below } = cut;
  const px = (far, i) => (far ? `${far[i]}px` : "-100vh");
  return above || below ? [0, 1].map((i) => ({ clipPath: `inset(${px(above, i)} -100vw ${px(below, i)})` })) : null;
}

// ---- whole pages ---------------------------------------------------------------------------------------------------

let turn = null;
/** Once no page is turning. What can wait for that should: the first picture One Tap draws costs a frame or two. */
export const pageTurned = () => turn || Promise.resolve();

/** A tab opens: its content fades in with a short slide from the side the tab is on. `from` is -1 (left) or 1. */
export function turnPage(el, from) {
  glide.get(el)?.cancel();
  const a = play(el, [{ opacity: 0, transform: `translateX(${from * token("rise")}px)` }, { opacity: 1, transform: "none" }], { dur: "quick" });
  if (a) glide.set(el, a);
  turn = a && a.finished.catch(() => {}); // turned away from before it ended: that counts too
  if (below.has(el)) setTimeout(drawTheRest, 2 * token("quick"), el);
}

const below = new WeakMap(); // a page that hasn't shown yet -> its sections that start under the screen

/**
 * Lay out a page he may turn to next. The phone draws well past the screen, and drawing a long page for the first time
 * took longer than a frame, in the middle of its turn. So the sections under the screen are left undrawn, at the height
 * they were just measured to have, until the turn is over; scrolled to sooner, the browser draws them at once.
 */
export function layOutAhead(el) {
  const top = el.getBoundingClientRect().top;
  const under = [...el.querySelectorAll(".section")].map((s) => [s, s.getBoundingClientRect()]).filter(([, r]) => r.top - top > innerHeight);
  for (const [s, r] of under) Object.assign(s.style, { contentVisibility: "auto", containIntrinsicSize: `auto ${r.height}px` });
  below.set(el, under.map(([s]) => s));
}

function drawTheRest(el) {
  if (el.closest("[data-tab][hidden]")) return; // he has gone on: the next turn to it takes this up again
  const s = below.get(el)?.shift();
  if (!s) return void below.delete(el);
  s.style.contentVisibility = s.style.containIntrinsicSize = "";
  requestAnimationFrame(() => drawTheRest(el));
}

/** Something lands: the approved check, the ring where the page was tapped. */
export function land(el) {
  return play(el, [{ opacity: 0, transform: "scale(0.6)" }, { opacity: 1, transform: "none" }], { ease: "spring" });
}

// Last, so everything it may stop exists: a page that starts with animation off comes through here too.
applyMotion();
