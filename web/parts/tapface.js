/**
 * What a One Tap request looks like, from its reason to its button. The tab and the stand-alone /tap page both draw
 * this, and /tap may load only the few files its server lists, so nothing here may import the rest of the Deck.
 */
import { h } from "/lib/dom.js";
import { countdown, secondsLeft } from "/lib/format.js";
import { copy } from "/copy.js";
import { icon, stateWord } from "./icon.js";

const timeLeft = (r) => {
  if (!r.expires) return null;
  const words = h("span", null, h("time", null, countdown(r.expires)), copy.tap.left);
  return secondsLeft(r.expires) <= 30
    ? h("span", { class: "tap-left state", "data-tone": "warning" }, icon("clock", { cls: "state-mark" }), words)
    : h("span", { class: "tap-left" }, words);
};

/** Most reasons already name their session; then nothing needs to say it again. */
export const saysWho = (r) => !r.who || String(r.why || "").toLowerCase().includes(String(r.who).toLowerCase());

const line = (text, tone = "", mark = "") =>
  h("p", { class: tone ? "state" : null, "data-tone": tone || null, role: "status" }, mark ? icon(mark, { cls: "state-mark" }) : null, text);

const SAID = {
  aim: () => line(copy.tap.aim),
  sending: () => line(copy.tap.sending),
  sent: () => line(copy.tap.sent, "positive", "check"),
  typed: () => line(copy.tap.typed, "positive", "check"),
  again: () => line(copy.tap.again),
  noField: () => line(copy.tap.noField, "warning", "warning"),
  notTyped: () => line(copy.tap.notTyped, "warning", "warning"),
  unsureText: () => line(copy.tap.unsureText, "warning", "warning"),
  moved: () => line(copy.tap.moved, "warning", "warning"),
  unsure: () => line(copy.tap.unsure, "warning", "warning"),
  reaching: () => line(copy.tap.reaching, "warning", "warning"),
};

const NOTES = {
  locked: () => [icon("lock"), copy.tap.lockedNote],
  opening: () => [icon("lock"), copy.tap.openingNote],
  setup: () => [icon("faceid"), copy.tap.setupNote],
  address: () => [icon("lock"), copy.tap.addressNote],
};

/** The stage has no picture: why, and when the last try failed, that. */
function note(tap) {
  if (tap.said === "cancelled") return [icon("faceid"), copy.errors.faceIdCancelled];
  if (tap.said === "reaching") return [icon("warning"), tap.mode === "locked" ? copy.errors.offline : copy.tap.reaching];
  return (NOTES[tap.mode] || NOTES.opening)();
}

/**
 * For a check that wants text: he taps the box in the picture, types here and sends. Backspace and Enter go to the page
 * one press at a time. The row keeps its place while the page is closed, so the picture never changes size under him.
 * The field offers nothing and remembers nothing: the page's own words are often codes.
 */
function typeRow(tap, open) {
  const ready = open && Boolean(tap.text);
  const key = (name, glyph, label) =>
    h("button", { class: "icon-btn", type: "button", "data-kind": "quiet", "aria-label": label, ...pressFor(tap, () => tap.type({ key: name })) }, icon(glyph));
  return h("div", { class: "tap-type", key: "type", "data-state": open ? null : "closed", inert: !open },
    h("div", { class: "field" },
      h("input", {
        type: "text", value: tap.text, placeholder: copy.tap.typeHere, "aria-label": copy.tap.typeLabel, maxlength: "200",
        autocomplete: "off", autocorrect: "off", autocapitalize: "none", spellcheck: "false", enterkeyhint: "send", "data-1p-ignore": "", "data-lpignore": "true",
        oninput: (ev) => { tap.text = ev.target.value; tap.io.changed(); },
        onkeydown: (ev) => {
          if (ev.key !== "Enter" || ev.isComposing) return;
          ev.preventDefault();
          if (ev.isTrusted && !ev.repeat) tap.send();
        },
      }),
      h("button", { class: "icon-btn field-action", type: "button", "data-kind": ready ? "solid" : "quiet", "data-size": "sm", "aria-label": copy.tap.send, disabled: !ready, ...pressFor(tap, () => tap.send()) }, icon("send"))),
    key("Backspace", "backspace", copy.tap.backspace),
    key("Enter", "enter", copy.tap.enter));
}

/** `head` sits above it all, `more` beside the line under the picture, `action` in the thumb's reach. */
export function tapFace({ tap, stage, request: r, head, more = null, action, held = null, verified = false }) {
  const picture = tap.mode === "live" && tap.picture?.id === r.id ? tap.picture : null;
  const old = tap.mode === "opening" && tap.old?.id === r.id ? tap.old : null;
  return h("div", { class: "tap", "data-state": tap.mode === "opening" ? "locked" : tap.mode, key: "tap", vars: { "--ratio": ((picture || old)?.ratio || 1.6).toFixed(4) } },
    head,
    h("div", { class: "tap-head", key: "why" },
      h("h1", { class: "page-title", "data-size": "title" }, r.why || copy.tap.noReason),
      h("p", { class: "tap-meta" }, saysWho(r) ? null : h("span", null, r.who), timeLeft(r))),
    stage.view({ picture, old, alt: copy.tap.pictureAlt(r.who), note: picture ? null : note(tap), held }),
    h("div", { class: "tap-status", key: "status" },
      picture ? (verified ? stateWord(copy.tap.verified, "positive") : (SAID[tap.said] || SAID.aim)()) : null,
      more),
    typeRow(tap, Boolean(picture)),
    h("div", { class: "tap-actions", key: "actions" }, action));
}

/**
 * A button that ends a request, tied to the request it was pressed on: if that one runs out between finger down and
 * finger up, the next must not be closed by mistake. `ends`: it is "Done", and a second press on "Open with Face ID"
 * mustn't land on it as the page comes in. A press made by a script on the page counts for nothing.
 */
export function pressFor(tap, act, { ends = false } = {}) {
  const tooSoon = () => ends && tap.justOpened();
  return {
    onpointerdown: () => { tap.pressed = tooSoon() ? "" : tap.id; },
    onclick: (ev) => {
      const byPointer = ev.detail > 0; // a keyboard press has no finger to go down first
      if (!ev.isTrusted || (byPointer ? tap.pressed !== tap.id : tooSoon())) return;
      act();
    },
  };
}
