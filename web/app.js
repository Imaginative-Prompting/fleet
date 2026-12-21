/**
 * Fleet Deck. The Mac sends a snapshot; the open tab, the tab bar and the sheet are made to match it. Each tab keeps
 * its own place on the page, so switching back finds it as it was left.
 */
import * as demo from "/demo.js?v=1";
import { render } from "/lib/dom.js";
import { connectApi } from "/lib/api.js";
import { watchForAlerts } from "/lib/alerts.js";
import { connect } from "/lib/live.js";
import { atRest, layOutAhead, motionOn, turnPage } from "/lib/motion.js";
import { keepRestarting, vaultRequests, tapRequests } from "/lib/model.js";
import { followPush } from "/lib/push.js";
import { whenQuiet } from "/lib/quiet.js";
import { goTo, onTabChange } from "/lib/route.js";
import { changed, paintNow, setPainter, store, TABS, wideScreen } from "/lib/store.js";
import "/lib/theme.js";
import { followVersion, goBackToHisPlace } from "/lib/version.js";
import { copy } from "/copy.js";
import { repaintAllCrewCanvases } from "/crew.js";
import { closeSheet, openSheet, paintSheet } from "/parts/sheet.js";
import { sheetContents } from "/parts/sheets.js";
import { sidebar, tabbar } from "/parts/shell.js";
import { paintTapCard } from "/parts/tapcard.js";
import { agentsView, asksBeside, asksPane, drawNextAsk, paintAsks } from "/views/agents.js";
import { onetapView, syncTap, tap } from "/views/onetap.js";
import { followSession, forgetTalk, paintTalkCard, settleTalk, talkOpens, talkView } from "/views/session.js";
import { settingsView } from "/views/settings.js";
import { usageView } from "/views/usage.js";
import { followVault, vaultView } from "/views/vault.js";
import { followTrust } from "/lib/vaulttrust.js";

const VIEWS = { usage: usageView, vault: vaultView, onetap: onetapView, agents: agentsView, settings: settingsView };
const $ = (id) => document.getElementById(id);
const roots = new Map(); // tab -> its place in the pane
let talk = null;
let beside = null; // on a desk, the asks open where a session would
let showing = null; // the place whose page is up

function rootFor(tab) {
  if (roots.has(tab)) return roots.get(tab);
  const el = document.createElement("div");
  el.dataset.tab = tab;
  let into = el;
  if (tab === "agents") {
    el.className = "split";
    into = el.appendChild(document.createElement("div"));
    into.className = "split-list";
    talk = el.appendChild(document.createElement("section"));
    talk.className = "talk";
    beside = el.appendChild(document.createElement("section"));
    beside.className = "asks-pane";
    beside.setAttribute("aria-label", copy.agents.asking);
    talk.addEventListener("transitionend", (ev) => {
      if (ev.target !== talk || store.session) return;
      forgetTalk();
      changed();
    });
  }
  $("pane").append(el);
  roots.set(tab, { el, into });
  return roots.get(tab);
}

/** `whileAway`: what is new in this paint happened while he wasn't looking. Like a view that opens, it is drawn as things are now. */
function paint(whileAway = false) {
  $("app").dataset.view = store.tab;
  render($("sidebar"), sidebar());
  render($("tabbar"), tabbar());
  const at = rootFor(store.tab);
  for (const [tab, r] of roots) r.el.hidden = r.el.inert = tab !== store.tab;
  const opens = at !== showing || whileAway;
  showing = at;
  render(at.into, VIEWS[store.tab](), { whole: opens });
  if (store.tab === "agents") {
    paintAsks(opens);
    paintTalk(at, opens);
  }
  if (opens) atRest(at.el);
  paintSheet($("sheets"), sheetContents);
  followSession();
  demo.trackPending(followVault(), store.state);
  followTrust();
  painted(store.state, whileAway);
}

/** The demo hears that a snapshot is on screen, and hides a card its script doesn't have: so ours is drawn after it. */
function painted(state, whileAway = false) {
  demo.markRenderComplete(state);
  paintTapCard(tap.request ? [tap.request, ...tap.queue.filter((r) => r !== tap.request)] : tap.queue, whileAway);
  if (store.tab === "agents") paintTalkCard(whileAway);
}

function paintTalk(at, opens = false) {
  const asking = asksBeside();
  const back = opens || beside.hidden;
  beside.hidden = !asking;
  talk.hidden = asking;
  if (asking) {
    render(beside, asksPane(), { whole: back });
    if (back) atRest(beside);
    return;
  }
  const view = talkView();
  render(talk, view, { whole: opens || talkOpens(), settle: settleTalk });
  const open = Boolean(store.session);
  const covers = open && !wideScreen.matches;
  if (open !== talk.hasAttribute("data-open")) {
    talk.getBoundingClientRect(); // it starts off the edge, then slides
    talk.toggleAttribute("data-open", open);
    if (!open && !motionOn()) forgetTalk();
  }
  talk.inert = !open && !wideScreen.matches;
  cancelAnimationFrame(covering);
  if (covers && !at.into.inert) covering = requestAnimationFrame(() => cover(at, true)); // it restyles every row, so not inside the press
  else cover(at, covers);
  settleTalk();
}

let covering = 0;
/** The list behind an open conversation is out of reach, as it looks. */
function cover(at, on) {
  at.into.inert = on;
  $("tabbar").inert = on;
}

setPainter(paint);

/**
 * Build what he is likely to press next while nothing is happening, one piece per quiet moment, so the press only has
 * to show it. A repaint of a built page takes a millisecond; building Agents on the press took a visible beat.
 */
let warming = false;
function warm() {
  if (warming || !store.state) return;
  warming = true;
  const steps = ["agents", ...TABS.filter((t) => t !== "agents")].filter((t) => t !== store.tab).map((t) => () => { // the heaviest first
    if (roots.has(t)) return;
    const at = rootFor(t);
    at.el.hidden = at.el.inert = true;
    render(at.into, VIEWS[t]());
    if (at.into.firstElementChild) layOutAhead(at.into.firstElementChild); // at once, as he may press before the rest is done; kept while hidden (see [data-tab][hidden])
  });
  steps.splice(1, 0, () => paintTalk(rootFor("agents")));
  const next = () => {
    const step = steps.shift();
    if (step) step();
    else if (!drawNextAsk()) return;
    whenQuiet(next, steps.length ? 120 : 40);
  };
  whenQuiet(next);
}

/** He pressed One Tap before the Mac had said what waits there: the press counts when it has, if he is still there and it isn't long ago. */
const PRESS_COUNTS_MS = 10_000;
let pressedEarly = -Infinity;

onTabChange((from, to, scroll) => {
  const order = [...TABS, "settings"];
  if (!store.state) pressedEarly = to === "onetap" ? Date.now() : -Infinity;
  if (from === "onetap") tap.stop();
  paintNow();
  scrollTo(0, scroll);
  turnPage(rootFor(to).el.querySelector(".page, .tap") || rootFor(to).el, order.indexOf(to) > order.indexOf(from) ? 1 : -1);
  if (to === "onetap") {
    tap.start({ eager: true, quiet: first });
    changed();
  }
});

// ---- snapshots -----------------------------------------------------------------------------------------------------

let first = true;

/** Opened without saying where: go to what is waiting on him, if anything is. */
function firstTab() {
  if (store.tabWasAsked || demo.isDemoEnabled(store.state) || store.tab !== "usage") return;
  if (tapRequests().length) goTo("onetap");
  else if (vaultRequests().length) goTo("vault");
}

function applyState(next) {
  const { shouldRepaintCanvases } = demo.syncDemoState(next, { store, toastRoot: $("toast-root") });
  store.state = keepRestarting(store.state, next);
  syncTap();
  followFilm(next);
  watchForAlerts();
  paintNow();
  if (first) {
    firstTab();
    goBackToHisPlace();
    if (Date.now() - pressedEarly < PRESS_COUNTS_MS) tap.start({ eager: true, quiet: true });
    first = false;
  }
  followVersion(next.deck_version, () => tap.busy || tap.asking || (store.tab === "onetap" && ["opening", "live"].includes(tap.mode)));
  warm();
  if (store.tab === "onetap" && tap.running) {
    tap.look();
  }
  if (shouldRepaintCanvases) repaintAllCrewCanvases();
  painted(next);
}

/** The film's clock opens and closes sheets itself (docs/demo.md). */
let filmSheet = false;
let filmState = { briefId: "", startOnKeys: [], busyProposal: "" };
function followFilm(st) {
  const d = st.demo;
  if (!d?.enabled) return;
  filmState = demo.syncFilmState(st, store, filmState);
  if (typeof d.briefs_open === "boolean") {
    store.asksOpen = d.briefs_open;
    if (d.briefs_open && wideScreen.matches) store.session = "";
  }
  const wanted = filmWants(st, d);
  if (wanted) {
    if (store.sheet?.type !== wanted.type || store.sheet.key !== wanted.key) store.sheet = wanted;
    else Object.assign(store.sheet, wanted);
    filmSheet = true;
  } else if (filmSheet) {
    filmSheet = false;
    store.sheet = null;
  }
}

function filmWants(st, d) {
  const ch = d.vault_confirm_challenge;
  if (ch && typeof ch === "object") return { type: "vault", key: ch.id, id: ch.id, action: ch.action || "approve", challenge: ch };
  if (d.open_sheet === "enroll" || d.enroll_device) {
    const device = d.enroll_device || st.security?.trusted_devices?.pending?.[0];
    if (device) return { type: "device", key: String(device.stable_id || device.id || ""), device };
  }
  const ho = d.handoff_ui;
  if (d.open_sheet === "handoff" || ho) return { type: "handoff", key: "film", session: ho?.session || "", account: ho?.account || "", to: ho?.target_account || "", busy: Boolean(ho?.busy) };
  return null;
}

connectApi({ onState: applyState, onWrongAddress: (url) => openSheet({ type: "address", url }) });

// ---- the whole window ----------------------------------------------------------------------------------------------

addEventListener("keydown", (ev) => {
  if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
    ev.preventDefault();
    if (store.sheet?.type === "find") closeSheet();
    else if (store.state) openSheet({ type: "find", query: "" });
  } else if (ev.key === "Escape" && store.menu) {
    store.menu = null;
    changed();
  }
});

addEventListener("pointerdown", (ev) => {
  if (!store.menu || ev.target.closest("[data-menu]")) return;
  store.menu = null;
  changed();
}, true);

addEventListener("fleet:go", (ev) => goTo(ev.detail));

// The film draws its scripted One Tap card as a link; it leads to the tab.
addEventListener("click", (ev) => {
  if (!ev.target.closest?.("#tap-cards a")) return;
  ev.preventDefault();
  goTo("onetap");
});

// iOS shows :active on a press only where something listens for touches.
addEventListener("touchstart", () => {}, { passive: true });

// Times and countdowns: every second while one is on screen, otherwise twice a minute.
let beat = 0;
setInterval(() => {
  if (document.hidden || demo.isClockPaused(store.state)) return;
  beat += 1;
  const counting = (store.tab === "onetap" && tap.request) || store.sheet?.type === "vault" || store.sheet?.type === "queue";
  if (counting) {
    tap.follow();
    changed();
  } else if (beat % 30 === 0) changed();
}, 1000);

paintNow();
if (store.tab === "onetap") tap.start();
connect(applyState);
followPush();
