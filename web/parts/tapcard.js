/**
 * A page needs his tap, said from any other tab for as long as it waits: what, why, and one press to get there. It is
 * part of the page, like the tab bar it is docked on: a sheet or a conversation covers it, and a conversation brings
 * its own (views/session.js). The film writes the docked one from its script.
 */
import * as demo from "/demo.js?v=1";
import { h, render } from "/lib/dom.js";
import { goTo } from "/lib/route.js";
import { changed, now, store, wideScreen } from "/lib/store.js";
import { copy } from "/copy.js";
import { icon } from "./icon.js";

let ending = 0;
let up = null; // what the docked card says: { id, title, why }

export const cardUp = () => up;

export const tapCard = ({ id, title, why }) => h("button", { class: "tap-card", type: "button", key: id, flip: true, onclick: () => goTo("onetap") },
  h("div", null, h("strong", null, title), why ? h("span", null, why) : null),
  h("span", null, icon("chevron", { size: "sm" })));

function filmCard(root) {
  const el = root.hidden ? null : root.querySelector(".tap-card");
  return el && { id: el.dataset.demoTapId, title: el.querySelector("strong").textContent, why: el.querySelector("div > span")?.textContent };
}

/** `waiting` is One Tap's queue, the one it would open first. */
export function paintTapCard(waiting, whileAway = false) {
  const root = document.getElementById("tap-cards");
  if (store.tab === "onetap") root.hidden = true; // he is on the page it points at
  root.inert = Boolean(store.sheet || (store.tab === "agents" && store.session && !wideScreen.matches)); // covered, so out of reach
  if (demo.isFilmDemo(store.state)) up = filmCard(root);
  if (store.tab === "onetap" || demo.isFilmDemo(store.state)) return;
  clearTimeout(ending);
  const [r] = waiting;
  up = r ? { id: r.id, title: waiting.length > 1 ? copy.tap.cards(waiting.length) : copy.tap.card, why: r.why } : null;
  root.hidden = !up;
  if (!root.__tree) render(root, []); // so that the first card arrives too, rather than being there
  render(root, up ? tapCard(up) : [], { whole: whileAway });
  if (r?.expires) ending = setTimeout(changed, Math.max(250, (Number(r.expires) - now()) * 1000 + 50)); // gone the moment it runs out
}
