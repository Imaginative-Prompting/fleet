/**
 * One Tap by itself: the home-screen app at /tap, on its own small server so it works while Fleet restarts.
 * Saved, it follows whatever is waiting. Opened as /tap#id, it can only ever work that one request.
 * Being let in here already took a trusted device, so there is no Face ID step.
 */
import "/lib/theme.js";
import { h, render } from "/lib/dom.js";
import { Tap } from "/lib/tap.js";
import { copy } from "/copy.js";
import { Stage } from "/parts/stage.js";
import { pressFor, tapFace } from "/parts/tapface.js";
import { say } from "/parts/toast.js";

const LOOK_EVERY = 1500; // while nothing is waiting
const GIVE_UP = 7000;

const pinned = location.hash.slice(1);
const build = new URL(import.meta.url).searchParams.get("v");
const deck = new URL("/", location.href);
deck.port = "";
document.documentElement.style.setProperty("--tabbar", "0px"); // there are no tabs here to keep clear of

const now = () => Date.now() / 1000;
let waiting = pinned ? [{ id: pinned, who: "", why: "", unlocked: true }] : [];
let others = 0;
let link = "loading"; // loading | live | lost
let over = ""; // a pinned link's last words

async function call(action, body = {}) {
  let res;
  let data;
  try {
    res = await fetch(`/api/agent-browser/tap/${action === "open" ? "frame" : action}`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Fleet-Tap": "1" },
      body: JSON.stringify(body),
      cache: "no-store",
      signal: AbortSignal.timeout(GIVE_UP),
    });
    data = await res.json();
  } catch (e) {
    throw Object.assign(new Error(String(e?.message || e)), { kind: "offline" });
  }
  if (!res.ok) throw Object.assign(new Error(data.error), { status: res.status, kind: data.reason === "no_text_field" ? "noField" : { 409: "stale", 410: "ended" }[res.status] || "refused" });
  link = "live";
  // A home-screen app can sleep through an update. Never reload under a finger, with a tap on its way, or while he is typing.
  if (data.ui_version !== build && !stage.fingers.size && !tap.busy && !tap.text) location.reload();
  if (data.frame) {
    waiting = [{ ...data, jpeg: "", unlocked: true }];
    others = Number(data.waiting || 0);
  }
  return data;
}

const tap = new Tap({
  call,
  requests: () => waiting.filter((r) => !r.expires || r.expires > now()),
  now,
  paused: () => false,
  filmed: () => false,
  changed: paintSoon,
  ended: () => {
    if (pinned) over = copy.tap.endedTitle;
    else say(copy.tap.ended, "info");
  },
});
const stage = new Stage({ onTap: (x, y) => tap.tap(x, y), onZoom: paintSoon });

/** Nothing is up: ask what waits. Once something is, its own pictures carry the rest. */
let looking = 0;
async function look() {
  clearTimeout(looking);
  if (document.hidden || pinned || over) return;
  if (!tap.id) {
    try {
      const { next, count } = await call("pending");
      waiting = next ? [{ ...next, unlocked: true }] : [];
      others = Math.max(0, Number(count || 0) - 1);
      tap.start();
    } catch {
      link = "lost";
    }
    paintSoon();
  }
  looking = setTimeout(look, LOOK_EVERY);
}

async function done() {
  try {
    if ((await tap.finishCurrent()) && pinned) over = copy.tap.allDone;
    paintSoon();
    look();
  } catch {
    say(copy.tap.doneFailed, "negative");
  }
}

const head = () => h("header", { class: "page-head", key: "head" }, h("span", { class: "page-name" }, copy.nav.onetap));

const statement = (title, line, cta = null) =>
  h("div", { class: "tap", "data-state": "idle", key: "idle" }, head(),
    h("div", { class: "page-intro", key: "intro" },
      h("h1", { class: "page-title" }, title),
      line ? h("p", { class: "page-line" }, line) : null,
      cta ? h("div", { class: "page-cta" }, cta) : null));

let onStage = "";
function view() {
  if (over) return statement(over, null, h("a", { class: "btn", "data-kind": "solid", href: deck.href }, copy.tap.openFleet));
  const r = tap.request;
  if (!r) {
    if (link === "lost") return statement(copy.errors.unreachable, copy.tap.checkTailscale);
    if (link === "loading") return h("div", { class: "tap", "data-state": "idle", key: "idle", "aria-busy": "true" }, head());
    return statement(copy.tap.idle, copy.tap.idleLine);
  }
  if (onStage !== r.id) {
    onStage = r.id;
    stage.reset();
  }
  return tapFace({
    tap, stage, request: r, head: head(),
    more: others ? h("span", { class: "tap-more" }, copy.tap.more(others)) : null,
    action: h("button", { class: "btn", type: "button", "data-kind": "solid", "data-size": "lg", "data-state": tap.busy === "done" ? "busy" : null, ...pressFor(tap, done, { ends: true }) }, copy.tap.done),
  });
}

let queued = false;
function paintSoon() {
  if (queued) return;
  queued = true;
  queueMicrotask(() => {
    queued = false;
    render(document.getElementById("tap"), view());
  });
}

setInterval(() => {
  if (document.hidden || !tap.id) return;
  tap.follow(); // it may have just run out
  paintSoon();
}, 1000);

const wake = () => {
  if (document.hidden) return;
  tap.start();
  look();
};
document.addEventListener("visibilitychange", wake);
addEventListener("pageshow", (ev) => ev.persisted && wake());
addEventListener("hashchange", () => location.reload());
addEventListener("touchstart", () => {}, { passive: true }); // iOS shows a press only where something listens

paintSoon();
wake();
