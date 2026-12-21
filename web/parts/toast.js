/** One line at a time, gone on its own. It says what happened; the page itself shows the result. */
import { h, render } from "/lib/dom.js";
import { icon } from "./icon.js";

const MARKS = { positive: "check", warning: "warning", negative: "cross" };
let current = null;
let seq = 0;
let timer = 0;

export function say(text, tone = "positive") {
  if (!text) return;
  current = { id: (seq += 1), text, tone };
  clearTimeout(timer);
  timer = setTimeout(hush, tone === "negative" ? 6000 : 3200);
  paint();
}

function hush() {
  current = null;
  paint();
}

function paint() {
  const root = document.getElementById("toasts");
  if (!root) return;
  // The renderer plays nothing on a root's first paint; give it an empty one so even the first toast arrives.
  if (!root.__tree) render(root, []);
  render(root, current
    ? h("div", { class: "toast", key: current.id, flip: true, "data-tone": current.tone, onclick: hush }, icon(MARKS[current.tone] || "dot", { cls: "state-mark" }), h("span", null, current.text))
    : []);
}
