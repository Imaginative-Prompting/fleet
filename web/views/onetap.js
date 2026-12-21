/** One Tap: the page, the tap, done. One frame for every state, so nothing jumps when the picture comes in. */
import * as demo from "/demo.js?v=1";
import { h } from "/lib/dom.js";
import { post, explain } from "/lib/api.js";
import { countdown } from "/lib/format.js";
import { tapRequests } from "/lib/model.js";
import { pageTurned } from "/lib/motion.js";
import { goTo } from "/lib/route.js";
import { wideScreen } from "/lib/screen.js";
import { changed, now, store } from "/lib/store.js";
import { Tap } from "/lib/tap.js";
import { copy } from "/copy.js";
import { btn, icon, stateWord } from "/parts/bits.js";
import { openSheet } from "/parts/sheet.js";
import { pageHead, pageIntro, unready } from "/parts/shell.js";
import { Stage } from "/parts/stage.js";
import { pressFor, saysWho, tapFace } from "/parts/tapface.js";
import { say } from "/parts/toast.js";

export const tap = new Tap({
  call: (action, body) => post(`/api/agent-browser/tap/${action}`, body, { quiet: true, askFaceId: action === "open", limit: 7000, headers: { "X-Fleet-Tap": "1" } }),
  requests: tapRequests,
  now,
  paused: () => demo.isClockPaused(store.state) || demo.shouldPollOneTapFrame?.(store.state) === false,
  filmed: () => Boolean(film) && demo.isFilmDemo(store.state),
  changed,
  settled: pageTurned,
  ended: () => say(copy.tap.ended, "info"),
});

const stage = new Stage({ onTap: (x, y) => tap.tap(x, y), onZoom: changed });
let onStage = ""; // whose picture the zoom belongs to
let film = null; // the film's clock drives the stage itself

/** A new snapshot: follow the queue, and let a paused or filmed demo place the picture. */
export function syncTap() {
  tap.follow();
  const tv = store.state?.demo?.tap_view;
  film = tv && (demo.isFilmDemo(store.state) || demo.isClockPaused(store.state)) ? tv : null;
  if (!film) return;
  if (film.id && tap.queue.some((r) => r.id === String(film.id))) tap.id = String(film.id);
  const src = film.jpeg ? `data:image/jpeg;base64,${film.jpeg}` : film.image_url;
  const asking = store.state.demo.open_sheet === "onetap-faceid";
  if (tap.id) {
    tap.mode = asking ? "opening" : film.unlocked === false || !src ? "locked" : "live";
    tap.said = film.refused || film.moved ? "moved" : film.ripple ? "sent" : "aim";
  }
  if (src && tap.mode === "live" && tap.picture?.src !== src) {
    tap.picture = { id: tap.id, src, ratio: tap.picture?.ratio || 1.6, token: "", taps: 0 };
    const img = new Image();
    img.onload = () => {
      if (tap.picture?.src !== src || !img.naturalHeight) return;
      tap.picture.ratio = img.naturalWidth / img.naturalHeight;
      changed();
    };
    img.src = src;
  }
  if (typeof film.zoom !== "number" || wideScreen.matches) return; // no word on it, or a phone's pinch on a desk: the page opens as it does for him
  onStage = tap.id;
  stage.set({ zoom: film.zoom, x: Number(film.panX) || 0, y: Number(film.panY) || 0 });
}

async function finish() {
  try {
    await tap.finishCurrent();
  } catch (e) {
    say(explain(e, copy.tap.doneFailed), "negative");
  }
}

/** Under the picture, in the thumb's reach: the one thing to do in this state. */
function action() {
  const big = { kind: "solid", size: "lg" };
  switch (tap.old ? "live" : tap.mode) { // while the old picture stands in, nothing else changes
    case "locked": return btn(copy.tap.openFaceId, () => tap.unlock(), { ...big, mark: "faceid" });
    case "opening": return btn(copy.tap.openFaceId, null, { ...big, mark: "faceid", "data-state": "busy", "aria-busy": "true" });
    case "setup": return btn(copy.tap.setUp, () => goTo("settings"), big);
    case "address": return tap.address
      ? h("a", { class: "btn", "data-kind": "solid", "data-size": "lg", href: tap.address, rel: "noopener noreferrer" }, copy.tap.openThere, icon("external"))
      : btn(copy.tap.setUp, () => goTo("settings"), big);
    default: return btn(copy.tap.done, null, { ...big, ...pressFor(tap, finish, { ends: true }), "data-state": tap.busy === "done" ? "busy" : null });
  }
}

export const queueRow = (r, { current = false, onpick, full = false } = {}) =>
  h("button", { class: "row", type: "button", key: r.id, flip: true, "aria-current": current ? "true" : null, onclick: () => onpick(r.id) },
    h("span", { class: "row-body" },
      h("span", { class: "row-title" }, full ? r.why : h("span", { class: "truncate" }, r.why)),
      saysWho(r) ? null : h("span", { class: "row-line" }, h("span", { class: "truncate" }, r.who))),
    current ? stateWord(copy.tap.onScreen, "quiet", "dot") : r.expires ? h("time", { class: "row-meta" }, countdown(r.expires)) : null);

export function onetapView() {
  if (!store.state) return unready(copy.nav.onetap);
  const r = tap.request;
  if (!r) {
    return h("div", { class: "tap", "data-state": "idle", key: "tap" }, pageHead(copy.nav.onetap), pageIntro({ title: copy.tap.idle, line: copy.tap.idleLine }));
  }
  if (onStage !== r.id) {
    onStage = r.id;
    stage.reset();
  }
  const others = tap.queue.filter((q) => q.id !== r.id);
  return tapFace({
    tap, stage, request: r, head: pageHead(copy.nav.onetap), action: action(),
    more: others.length ? btn([copy.tap.more(others.length), icon("chevron", { size: "sm" })], () => openSheet({ type: "queue" }), { kind: "ghost", size: "sm", class: "btn tap-more" }) : null,
    held: film?.ripple && Number.isFinite(Number(film.ripple.x)) ? film.ripple : null,
    verified: Boolean(film?.verified),
  });
}
