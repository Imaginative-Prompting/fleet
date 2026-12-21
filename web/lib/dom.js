/**
 * A small keyed renderer. A view returns a tree of h() nodes; render() makes the page match it by changing only what
 * differs, so a state push from the Mac never disturbs what is being typed, read, scrolled or animated.
 *
 *   render(root, h("ul", { class: "list" }, rows.map((r) => h("li", { key: r.id, flip: true }, r.name))));
 *
 * Children with a `key` keep their element when they move. Special props:
 *   key       identity among siblings
 *   flip      glide to a new position when the layout around it changes; fade in when added, out when removed.
 *             "over": and when added, cover what leaves from its place
 *   html      trusted markup (an icon, rendered markdown); replaces children
 *   value     sets a field only when the view's value changed, never over what is being typed
 *   onX       event listener (onclick, oninput, onkeydown …); the latest function is always the one called
 *   vars      { "--left": "62%" }: run-time values for the stylesheet. Looks belong in the stylesheet, not here
 *   ref       called with the element after it is in the page, and with null when it goes
 *   still     true: this element's children belong to someone else (a canvas, an image stream); never touched again
 */
import { beforeLayoutChange, afterLayoutChange, enter, leave, track } from "./motion.js";

const SVG = "http://www.w3.org/2000/svg";
const PROPERTIES = new Set(["checked", "disabled", "hidden", "indeterminate", "inert", "open", "readOnly", "selected"]);
const SPECIAL = new Set(["key", "flip", "html", "value", "vars", "ref", "still"]);

export function h(tag, props, ...children) {
  const p = props || {};
  const kids = [];
  flatten(children, kids);
  return { tag, props: p, key: p.key ?? null, kids, el: null };
}

function flatten(list, out) {
  for (const c of list) {
    if (Array.isArray(c)) flatten(c, out);
    else if (c === null || c === undefined || c === false || c === true || c === "") continue;
    else if (typeof c === "object") out.push(c);
    else if (out.length && out[out.length - 1].tag === null) out[out.length - 1].text += String(c);
    else out.push({ tag: null, text: String(c), key: null, el: null });
  }
}

let refs = [];
let first = false; // this render arrives whole: nothing in it moves, comes or goes by itself

/**
 * Make `root`'s children match `tree` (one node, or a list). Returns nothing; the tree is remembered on the root.
 * A root's first render arrives whole, and so does one marked `whole`: a page that is turned to moves as one. `settle`
 * puts the scrolling right once the new rows are in, before anything is measured to glide.
 */
export function render(root, tree, { whole = false, settle = null } = {}) {
  const next = [];
  flatten([tree], next);
  const pass = { touched: false };
  const wasFirst = first;
  first = whole || !root.__tree;
  try {
    patchKids(root, root.__tree || [], next, pass, false);
  } finally {
    first = wasFirst;
    root.__tree = next;
    if (pass.touched) afterLayoutChange(settle);
  }
  const run = refs;
  refs = [];
  for (const [fn, el] of run) fn(el);
}

/** Positions are read just before the first change to the structure, and only if there is one. */
function willMove(pass) {
  if (pass.touched || first) return; // measuring every row twice only pays when something will move
  pass.touched = true;
  beforeLayoutChange();
}

function sameKind(a, b) {
  return a.tag === b.tag && a.key === b.key;
}

function create(node, inSvg) {
  if (node.tag === null) return (node.el = document.createTextNode(node.text));
  const svg = inSvg || node.tag === "svg";
  const el = (node.el = svg ? document.createElementNS(SVG, node.tag) : document.createElement(node.tag));
  const { props } = node;
  if (props.html !== undefined) el.innerHTML = props.html;
  else for (const k of node.kids) el.appendChild(create(k, svg));
  for (const name in props) if (!SPECIAL.has(name)) setProp(el, name, undefined, props[name]);
  if (props.value !== undefined) el.value = props.value; // after <option>s exist
  setVars(el, undefined, props.vars);
  if (props.flip) track(el, props.flip);
  if (props.ref) refs.push([props.ref, el]);
  return el;
}

function setProp(el, name, before, after) {
  if (before === after) return;
  if (name.startsWith("on")) {
    const type = name.slice(2).toLowerCase();
    const on = (el.__on ||= {});
    if (!(type in on)) el.addEventListener(type, (ev) => on[type]?.(ev), type === "wheel" ? { passive: false } : undefined);
    on[type] = after || null;
  } else if (PROPERTIES.has(name)) {
    el[name] = Boolean(after);
  } else if (after === undefined || after === null || after === false) {
    el.removeAttribute(name);
  } else {
    el.setAttribute(name, after === true ? "" : String(after));
  }
}

function setVars(el, before, after) {
  if (before) for (const k in before) if (!after || !(k in after)) el.style.removeProperty(k);
  if (after) for (const k in after) if (!before || before[k] !== after[k]) el.style.setProperty(k, String(after[k]));
}

function patch(a, b, pass, svg) {
  if (a === b) return; // a view may hand back the same node to say "nothing here changed"
  const el = (b.el = a.el);
  if (b.tag === null) {
    if (a.text !== b.text) el.nodeValue = b.text;
    return;
  }
  const p = a.props;
  const q = b.props;
  for (const name in p) if (!(name in q) && !SPECIAL.has(name)) setProp(el, name, p[name], undefined);
  for (const name in q) if (!SPECIAL.has(name)) setProp(el, name, p[name], q[name]);
  setVars(el, p.vars, q.vars);
  if (Boolean(p.flip) !== Boolean(q.flip)) track(el, q.flip);
  if (q.html !== undefined) {
    if (p.html !== q.html) el.innerHTML = q.html;
  } else if (!q.still) {
    patchKids(el, a.kids, b.kids, pass, svg || b.tag === "svg");
  }
  if (q.value !== undefined && p.value !== q.value && el.value !== String(q.value)) el.value = q.value;
  if (p.ref !== q.ref && q.ref) refs.push([q.ref, el]);
}

function patchKids(parent, was, now, pass, svg) {
  // Common start and end first: most updates change no structure at all.
  let start = 0;
  let endA = was.length - 1;
  let endB = now.length - 1;
  while (start <= endA && start <= endB && sameKind(was[start], now[start])) {
    patch(was[start], now[start], pass, svg);
    start += 1;
  }
  while (endA >= start && endB >= start && sameKind(was[endA], now[endB])) {
    patch(was[endA], now[endB], pass, svg);
    endA -= 1;
    endB -= 1;
  }
  if (start > endA && start > endB) return;
  willMove(pass);

  const byKey = new Map();
  const loose = [];
  for (let i = start; i <= endA; i += 1) {
    const n = was[i];
    if (n.key !== null) byKey.set(n.key, n);
    else loose.push(n);
  }
  const kept = new Set();
  for (let i = start; i <= endB; i += 1) {
    const n = now[i];
    const old = n.key !== null ? byKey.get(n.key) : loose.find((x) => !kept.has(x) && x.tag === n.tag);
    if (old && old.tag === n.tag && !kept.has(old)) {
      kept.add(old);
      patch(old, n, pass, svg);
    }
  }
  for (let i = start; i <= endA; i += 1) if (!kept.has(was[i])) remove(was[i]);

  // Walk backwards so every node has a settled neighbour to stand in front of. Nodes already in place don't move:
  // moving an element in the page would drop its focus and restart its animations.
  let after = endB + 1 < now.length ? now[endB + 1].el : null;
  for (let i = endB; i >= start; i -= 1) {
    const n = now[i];
    const isNew = !n.el;
    if (isNew) create(n, svg);
    if (n.el.parentNode !== parent || nextLive(n.el) !== after) parent.insertBefore(n.el, after || firstLeaving(parent));
    if (isNew && !first && n.props?.flip) enter(n.el);
    after = n.el;
  }
}

/** The next sibling that isn't on its way out. */
function nextLive(el) {
  let s = el.nextSibling;
  while (s && s.__leaving) s = s.nextSibling;
  return s;
}

function firstLeaving(parent) {
  let s = parent.lastChild;
  let hit = null;
  while (s && s.__leaving) {
    hit = s;
    s = s.previousSibling;
  }
  return hit;
}

function forget(node) {
  node.el = null; // if a view reuses this node later, it gets a new element
  if (node.tag === null) return;
  node.props.ref?.(null);
  for (const k of node.kids) forget(k);
}

function remove(node) {
  const { el } = node;
  forget(node);
  if (node.tag !== null && node.props.flip && !first && leave(el)) return; // it fades where it stood, then goes
  el.remove();
}

/** Empty a root and forget its tree (a page that will be built again later). */
export function clear(root) {
  for (const n of root.__tree || []) forget(n);
  root.__tree = undefined;
  root.replaceChildren();
}
