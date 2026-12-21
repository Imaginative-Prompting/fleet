/** The small parts every view is made of. Looks are in ds/parts.css; words come from copy.js. */
import { h } from "/lib/dom.js";
import { changed, store } from "/lib/store.js";
import { GETTING_LOW, LOW } from "/lib/model.js";
import { copy } from "/copy.js";
import { crewSpec } from "/crew.js";
import { icon, stateWord } from "./icon.js";

export { icon, stateWord };

export const workingBars = () => h("span", { class: "working", "aria-hidden": "true" }, h("i"), h("i"), h("i"));

export const num = (value, props = {}) => h("span", { ...props, class: ["num", props.class].filter(Boolean).join(" ") }, String(value));

export const count = (n, tone = "solid") => (n ? h("span", { class: "count", "data-tone": tone }, String(n)) : null);

/**
 * A button. `busy` is the name of an action in flight (see `during`): the button then shows it is working and
 * ignores a second press, without anything else on the page waiting.
 */
export function btn(label, onclick, { kind = "", size = "", mark = "", busy = "", disabled = false, type = "button", label: aria, ...rest } = {}) {
  const inFlight = Boolean(busy) && store.busy.has(busy);
  return h("button", {
    class: "btn", type, "data-kind": kind || null, "data-size": size || null, "data-state": inFlight ? "busy" : null,
    "aria-busy": inFlight ? "true" : null, "aria-label": aria || null, disabled, onclick: inFlight ? null : onclick, ...rest,
  }, mark ? icon(mark) : null, label);
}

export const iconBtn = (name, label, onclick, { kind = "", size = "", cls = "", ...rest } = {}) =>
  h("button", { class: ["icon-btn", cls].filter(Boolean).join(" "), type: "button", "aria-label": label, title: label, "data-kind": kind || null, "data-size": size || null, onclick, ...rest }, icon(name));

/** `action` is an iconBtn with class "field-action". */
export function field({ icon: glyph, value, placeholder, oninput, onenter, action = null, label, type = "text", multiline = false, state = "", cls = "", key, ...rest }) {
  return h("div", { class: ["field", cls].filter(Boolean).join(" "), key, flip: key ? true : null, "data-state": state || null },
    glyph ? icon(glyph, { cls: "icon field-icon" }) : null,
    h(multiline ? "textarea" : "input", {
      type: multiline ? null : type, value, placeholder, "aria-label": label || placeholder,
      autocomplete: "off", autocapitalize: multiline ? "sentences" : "off", spellcheck: multiline ? "true" : "false", rows: multiline ? "1" : null,
      oninput: (ev) => oninput(ev.target.value, ev.target),
      onkeydown: onenter ? (ev) => {
        if (ev.key !== "Enter" || ev.shiftKey || ev.isComposing) return;
        ev.preventDefault();
        onenter();
      } : null,
      ...rest,
    }),
    action);
}

export const switchBtn = (on, label, onclick, { busy = "", disabled = false } = {}) =>
  h("button", { class: "switch", type: "button", role: "switch", "aria-checked": String(Boolean(on)), "aria-label": label, disabled: disabled || (Boolean(busy) && store.busy.has(busy)), onclick });

export const segments = (options, value, onpick, label) =>
  h("div", { class: "segments", role: "group", "aria-label": label },
    options.map(([id, word]) => h("button", { type: "button", "aria-pressed": String(id === value), onclick: () => onpick(id) }, word)));

/** A fold. The body is only built once it has been opened, and stays so it can close smoothly. */
const seen = new Set();
export function disclosure({ id, open, label, count: n = null, extra = null, onToggle, cls = "" }, body) {
  if (open) seen.add(id);
  return h("div", { class: ["disclosure", cls].filter(Boolean).join(" "), key: id, flip: true, "data-open": open },
    h("button", { class: "disclosure-head", type: "button", "aria-expanded": String(open), "aria-controls": `fold-${id}`, onclick: onToggle },
      h("span", null, label), n == null ? null : num(n, { class: "section-count" }), extra, icon("chevron", { cls: "icon disclosure-chevron" })),
    h("div", { class: "disclosure-body", id: `fold-${id}`, inert: !open }, h("div", null, seen.has(id) ? body() : null)));
}

export const section = ({ id, label, n = null, action = null, gap = "" }, ...content) =>
  h("section", { class: "section", key: id, flip: true, "data-gap": gap || null },
    label ? h("h2", { class: "section-label" }, label, n == null ? null : num(n, { class: "section-count" }), action ? h("span", { class: "section-action" }, action) : null) : null,
    ...content);

/** The meter: what is left, in one tone from full to empty. */
export function meter(w) {
  const tone = w.left == null ? "" : w.left <= LOW ? "negative" : w.left <= GETTING_LOW ? "warning" : "";
  return h("div", { class: "meter", key: w.id, "data-tone": tone || null, "data-state": w.left == null ? "unknown" : null },
    h("div", { class: "meter-head" },
      h("span", { class: "meter-name" }, w.name),
      tone ? stateWord(tone === "warning" ? copy.usage.gettingLow : w.left > 0 ? copy.usage.low : copy.usage.out, tone) : null,
      w.reset ? h("span", { class: "meter-reset" }, copy.usage.resetsIn, h("time", null, w.reset)) : null,
      w.left == null ? h("span", { class: "meter-value" }, copy.usage.unknown) : h("span", { class: "meter-value num" }, copy.usage.left(w.left))),
    h("div", { class: "meter-track", role: "meter", "aria-label": w.name, "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": w.left == null ? null : String(w.left) },
      h("div", { class: "meter-fill", vars: { "--left": `${w.left ?? 0}%` } })));
}

/** A session's character, bare on the canvas. It draws itself (crew.js) and only while it can be seen. */
export const crew = (session, { asking = false, cls = "crew" } = {}) =>
  h("span", { class: cls, "aria-hidden": "true" }, h("canvas", { class: "crew-canvas", "data-crew-spec": crewSpec(session, { asking }) }));

/** Run something once at a time, show it on its button, and repaint either side. Errors are the caller's to word. */
export async function during(name, work) {
  if (store.busy.has(name)) return undefined;
  store.busy.add(name);
  changed();
  try {
    return await work();
  } finally {
    store.busy.delete(name);
    changed();
  }
}

const BLANK = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='16' height='10'/%3E";
const missing = new Map(); // a picture that didn't load → its address

/** A picture that can't load keeps its place, empty, and is asked for again when the Mac is back. */
export const picture = (src) =>
  h("img", { src, alt: "", onerror: (ev) => {
    const el = ev.currentTarget;
    if (el.src === BLANK) return;
    missing.set(el, src);
    el.src = BLANK;
  } });

addEventListener("fleet:live", () => {
  for (const [el, src] of missing) if (el.isConnected && el.src === BLANK) el.src = src;
  missing.clear();
});
