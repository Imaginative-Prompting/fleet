/** The frame around every tab: sidebar on a desk, tab bar on a phone, page heads, and the states before there is data. */
import { h } from "/lib/dom.js";
import { store, TABS, wideScreen } from "/lib/store.js";
import { clock } from "/lib/format.js";
import { waitingCounts } from "/lib/model.js";
import { retryNow } from "/lib/live.js";
import { goTo } from "/lib/route.js";
import { copy } from "/copy.js";
import { btn, count, icon, iconBtn } from "./bits.js";

/** What rides on a tab, always the same disc: white when something waits on him, grey for asks; a number, or a mark. */
const mark = (name) => h("span", { class: "tab-mark", "data-tone": "solid", "aria-hidden": "true" }, icon(name));

function badge(tab, n) {
  if (tab === "usage") return n.usageLow ? mark("alert") : null;
  if (tab === "vault") return count(n.vault) || (n.frozen ? mark("snow") : null);
  if (tab === "onetap") return count(n.onetap);
  return count(n.agents, "quiet");
}

function spoken(tab, n) {
  const waiting = { vault: n.vault, onetap: n.onetap, agents: n.agents }[tab];
  if (waiting) return copy.nav.waiting(copy.nav[tab], waiting);
  return tab === "usage" && n.usageLow ? copy.nav.usageLow : copy.nav[tab];
}

export function tabbar() {
  const n = waitingCounts();
  return TABS.map((tab) =>
      h("button", { class: "tab", type: "button", key: tab, "aria-current": store.tab === tab ? "page" : null, "aria-label": spoken(tab, n), onclick: () => goTo(tab) },
        h("span", { class: "tab-icon" }, icon(tab), badge(tab, n)),
        h("span", { class: "tab-label" }, copy.nav[tab])));
}

export function sidebar() {
  const n = waitingCounts();
  const item = (tab, glyph, label, extra, aria) =>
    h("button", { class: "side-item", type: "button", key: tab, "aria-current": store.tab === tab ? "page" : null, "aria-label": aria, onclick: () => goTo(tab) }, icon(glyph), h("span", null, label), extra);
  return [
    h("div", { class: "side-brand" }, h("img", { src: "/icon.svg", alt: "", width: "20", height: "20" }), copy.nav.brand),
    h("nav", { class: "side-nav", "aria-label": copy.nav.tabs }, TABS.map((t) => item(t, t, copy.nav[t], badge(t, n), spoken(t, n)))),
    h("div", { class: "side-foot" },
      item("settings", "gear", copy.nav.settings, null, copy.nav.settings),
      h("div", { class: "side-conn", "data-state": store.link, role: "status" }, h("span", { class: "dot", "aria-hidden": "true" }), connWords() || copy.common.connected)),
  ];
}

function connWords() {
  if (store.link === "reconnecting") return copy.common.reconnecting;
  if (store.link === "offline" || store.link === "unreachable") return store.state ? copy.common.offlineSince(clock(store.stateAt)) : copy.common.offlineNow;
  if (store.link === "loading") return copy.common.connecting;
  return "";
}

const troubled = () => Boolean(store.state) && (store.link === "reconnecting" || store.link === "offline");
const connMark = () => icon(store.link === "offline" ? "warning" : "refresh", { cls: "state-mark" });

/** Trouble with the connection, said once, in the head. Nothing at all while it is fine. */
const connLine = () => (troubled() ? h("p", { class: "conn", key: "conn", role: "status", "data-state": store.link }, connMark(), connWords()) : null);

/** The same for a page that covers the head: a conversation on a phone. On a desk the sidebar says it. */
export const connState = () =>
  troubled() && !wideScreen.matches ? h("span", { class: "state", "data-tone": store.link === "offline" ? "warning" : "quiet", role: "status" }, connMark(), connWords()) : null;

export const pageHead = (name, ...actions) => [
  h("header", { class: "page-head", key: "head" },
    h("span", { class: "page-name" }, name),
    h("div", { class: "page-actions" }, actions, store.tab === "settings" ? null : iconBtn("gear", copy.nav.settings, () => goTo("settings"), { cls: "gear" }))),
  connLine(),
];

/** The statement that answers the tab's question, at most one line under it, at most one action. */
export const pageIntro = ({ title, line = null, cta = null, size = "" }) =>
  h("div", { class: "page-intro", key: "intro", flip: true },
    h("h1", { class: "page-title", "data-size": size || null }, title),
    line ? h("p", { class: "page-line" }, line) : null,
    cta ? h("div", { class: "page-cta" }, cta) : null);

const bone = (width, size = "") => h("span", { class: "skel", "data-size": size || null, vars: { "--w": width } });

/** Before the first answer from the Mac: the page's own shape, breathing. Or, if it never comes, what to do. */
export function unready(name, { lead = false } = {}) {
  if (store.link === "unreachable" || store.link === "offline") {
    return h("div", { class: "page", key: "unreachable" }, pageHead(name),
      pageIntro({ title: copy.errors.unreachable, line: store.link === "offline" ? copy.errors.phoneOffline : copy.errors.unreachableLine, cta: btn(copy.common.tryAgain, retryNow, { kind: "solid" }) }));
  }
  return h("div", { class: "page", key: "loading", "data-busy": true, role: "status", "aria-label": copy.common.loading }, pageHead(name),
    h("div", { class: "page-intro", "aria-hidden": "true" }, h("div", { class: "page-title" }, bone("64%", "title")), h("div", { class: "page-line" }, bone("42%"))),
    h("div", { class: "section", "aria-hidden": "true" }, h("div", { class: "list", "data-lead": lead || null },
      ["56%", "38%", "48%", "32%", "52%"].map((w, i) =>
        h("div", { class: "row", key: i }, lead ? h("span", { class: "row-lead" }, bone("36px", "lead")) : null,
          h("span", { class: "row-body" }, bone(w), bone(`${parseInt(w, 10) + 24}%`)))))));
}
