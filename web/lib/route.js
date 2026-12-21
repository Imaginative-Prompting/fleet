/**
 * Which tab, which session. Tabs replace each other; an open session is a step in history, so the phone's own
 * back swipe closes it.
 */
import { changed, store, TABS, wideScreen } from "./store.js";
import "./version.js"; // first: it puts back what he had open

const scrolls = Object.create(null); // each tab comes back where it was left
let onTurn = () => {};

export const onTabChange = (fn) => (onTurn = fn);

function writeAddress(push) {
  const u = new URL(location.href);
  u.searchParams.set("tab", store.tab);
  u.searchParams.delete("briefs");
  history[push ? "pushState" : "replaceState"]({ tab: store.tab, session: store.session }, "", u);
}

export function goTo(tab, { fromHistory = false } = {}) {
  if (tab === store.tab) {
    if (store.session && !wideScreen.matches) closeSession();
    else scrollTo({ top: 0, behavior: document.documentElement.dataset.motion === "off" ? "auto" : "smooth" });
    return;
  }
  const from = store.tab;
  scrolls[from] = scrollY;
  if (TABS.includes(from)) store.lastTab = from;
  store.tab = tab;
  store.menu = null;
  if (!fromHistory) writeAddress(false);
  onTurn(from, tab, scrolls[tab] || 0);
}

export const leaveSettings = () => goTo(store.lastTab);

export function openSession(name) {
  if (!name) return;
  if (store.tab !== "agents") goTo("agents");
  const push = !store.session && !wideScreen.matches;
  store.session = name;
  store.talkView = "chat";
  store.menu = null;
  writeAddress(push);
  changed();
}

export function closeSession() {
  if (history.state?.session && !wideScreen.matches) history.back();
  else {
    store.session = "";
    writeAddress(false);
    changed();
  }
}

addEventListener("popstate", (ev) => {
  const to = ev.state || {};
  store.session = to.session || "";
  store.menu = null;
  if (to.tab && to.tab !== store.tab) goTo(to.tab, { fromHistory: true });
  changed();
});

history.scrollRestoration = "manual";
history.replaceState({ tab: store.tab, session: store.session }, "");
