/**
 * The one sheet. It rises over the page, the page behind it goes quiet (inert), and it leaves by its buttons, the
 * backdrop, Escape, or a finger pulling it down. What it shows stays put until it is out of sight.
 */
import { h, render } from "/lib/dom.js";
import { changed, store, wideScreen } from "/lib/store.js";
import { copy } from "/copy.js";

let shown = null; // what is on the sheet, including while it slides away
let last = null; // its contents, for when the subject is gone before the sheet is
let openNow = false;
let returnTo = null;
let drag = null;

export function openSheet(sheet) {
  store.sheet = sheet;
  changed();
}

export function closeSheet() {
  if (!store.sheet) return;
  store.sheet = null;
  changed();
}

/** `contents(sheet)` returns { title, line, body, foot, actions }. The body scrolls; the foot stays above the buttons. */
export function paintSheet(root, contents) {
  const next = store.sheet;
  if (next) shown = next;
  if (!shown) return;
  const fresh = contents(shown);
  if (next && !fresh) return closeSheet(); // what it was about is gone
  const c = fresh || last;
  last = c;

  if (!c) return;
  if (next && !openNow) {
    returnTo = document.activeElement;
    draw(root, c, false);
    root.querySelector(".sheet").getBoundingClientRect(); // it starts below the edge, then rises
    openNow = true;
    draw(root, c, true);
    document.getElementById("app").inert = true;
    document.documentElement.dataset.locked = "";
    const target = root.querySelector("[data-autofocus]") || root.querySelector(".sheet");
    target.focus({ preventScroll: true });
    return;
  }
  if (!next && openNow) {
    openNow = false;
    document.getElementById("app").inert = false;
    delete document.documentElement.dataset.locked;
    if (returnTo?.isConnected) returnTo.focus({ preventScroll: true });
    returnTo = null;
    draw(root, c, false);
    leave(root);
    return;
  }
  if (openNow && c) draw(root, c, true);
}

/**
 * Take it away once it has slid out. Closed before it had risen at all, there is no slide and so no "it ended" to wait
 * for: ask which moves are running instead of waiting to be told.
 */
let leaving = 0;
async function leave(root) {
  const turn = (leaving += 1);
  const moves = root.querySelector(".sheet").getAnimations();
  if (moves.length) await Promise.allSettled(moves.map((m) => m.finished));
  if (turn === leaving) gone(root);
}

function gone(root) {
  if (openNow) return; // opened again on its way out
  shown = last = null;
  render(root, []);
}

function draw(root, c, open) {
  render(root, [
    h("div", { class: "sheet-backdrop", key: "backdrop", "data-open": open, onclick: closeSheet }),
    h("section", {
      class: "sheet", key: "sheet", role: "dialog", "aria-modal": "true", "aria-labelledby": "sheet-title", tabindex: "-1", "data-open": open, "data-kind": shown.type,
    },
    h("div", { class: "sheet-top", onpointerdown: grab, onpointermove: pull, onpointerup: release, onpointercancel: release },
      h("div", { class: "sheet-grab", "aria-hidden": "true" }),
      h("h2", { class: "sheet-title", id: "sheet-title" }, c.title),
      c.line ? h("p", { class: "sheet-line" }, c.line) : null),
    c.body ? h("div", { class: "sheet-body" }, c.body) : null,
    c.foot ? h("div", { class: "sheet-foot" }, c.foot) : null,
    c.actions ? h("div", { class: "sheet-actions" }, c.actions, c.cancel === false ? null : h("button", { class: "btn", type: "button", "data-kind": "ghost", "data-size": "lg", onclick: closeSheet }, c.cancel || copy.common.cancel)) : null),
  ]);
}

// ---- pulling it down -----------------------------------------------------------------------------------------------

function grab(ev) {
  if (ev.pointerType === "mouse" || !ev.isPrimary || wideScreen.matches) return; // on a desk it is a dialog, not a sheet
  const sheet = ev.currentTarget.closest(".sheet");
  drag = { sheet, from: ev.clientY, y: 0, at: ev.timeStamp, speed: 0, height: sheet.offsetHeight };
  ev.currentTarget.setPointerCapture(ev.pointerId);
}

function pull(ev) {
  if (!drag) return;
  const raw = ev.clientY - drag.from;
  const y = raw > 0 ? raw : raw / 6; // a little give upward, so it feels held
  drag.speed = (y - drag.y) / Math.max(1, ev.timeStamp - drag.at);
  drag.y = y;
  drag.at = ev.timeStamp;
  drag.sheet.style.transition = "none";
  drag.sheet.style.transform = `translateY(${y}px)`;
}

function release() {
  if (!drag) return;
  const { sheet, y, speed, height } = drag;
  drag = null;
  if (!y) return;
  sheet.getBoundingClientRect();
  sheet.style.transition = "";
  sheet.style.transform = ""; // the stylesheet takes it from here, starting where the finger left it
  if (y > height * 0.35 || speed > 0.6) closeSheet();
}

addEventListener("keydown", (ev) => {
  if (ev.key === "Escape" && store.sheet) {
    ev.preventDefault();
    closeSheet();
  }
});
