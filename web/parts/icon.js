/** An icon from the lead's set, and a state: its shape and its word, always both. */
import { h } from "/lib/dom.js";
import { icon as drawIcon } from "/ds/icons.js";

/** Memoised: the same drawing is the same string, so the renderer leaves it alone. */
const drawn = new Map();
export function icon(name, { size = "", cls = "icon" } = {}) {
  const id = `${cls}/${size}/${name}`;
  if (!drawn.has(id)) {
    try {
      drawn.set(id, parse(drawIcon(name, { cls, size })));
    } catch (e) {
      console.error(`Fleet: ${e.message}`); // a missing drawing must never take the page with it
      return null;
    }
  }
  const { attrs, inner } = drawn.get(id);
  return h("svg", { ...attrs, html: inner });
}

/** The set hands out markup; the renderer wants an element with attributes and an inside. */
function parse(markup) {
  const t = document.createElement("template");
  t.innerHTML = markup;
  const el = t.content.firstElementChild;
  return { attrs: Object.fromEntries([...el.attributes].map((a) => [a.name, a.value])), inner: el.innerHTML };
}

const SHAPES = { positive: "check", warning: "warning", negative: "cross", info: "dot" };

export const stateWord = (word, tone, shape = SHAPES[tone] || "dot") =>
  h("span", { class: "state", "data-tone": tone || null }, icon(shape, { cls: "state-mark" }), word);
