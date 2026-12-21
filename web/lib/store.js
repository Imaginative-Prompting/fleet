/**
 * Everything the screen depends on, in one object, and the one way to say it changed.
 * Views read `store` and return a tree; nothing writes to the page except the renderer.
 */
import * as demo from "/demo.js?v=1";
import { useClock } from "./format.js";
import { finePointer, readPref, wideScreen, writePref } from "./screen.js";

export { finePointer, readPref, wideScreen, writePref };

export const TABS = ["usage", "vault", "onetap", "agents"];
const TAB_ALIASES = { quotas: "usage", tap: "onetap", crew: "agents", briefs: "agents" }; // saved home-screen links

const query = new URLSearchParams(location.search);
const asked = (query.get("tab") || "").toLowerCase();

function readIds(key) {
  try {
    const list = JSON.parse(readPref(key, "[]"));
    return new Set(Array.isArray(list) ? list.filter((x) => typeof x === "string") : []);
  } catch {
    return new Set();
  }
}

export const store = {
  state: null, // the last snapshot from the Mac
  stateAt: 0, // when it arrived (ms)
  link: "loading", // loading | live | reconnecting | offline | unreachable

  tab: TABS.includes(asked) ? asked : TAB_ALIASES[asked] || (asked === "settings" ? "settings" : "usage"),
  tabWasAsked: Boolean(asked),
  lastTab: "usage", // where Settings returns to

  sheet: null, // { type, ... } see parts/sheets.js
  menu: null, // { type, ... }
  toast: null, // { text, tone, id }
  find: null, // ⌘K: { query, index }

  // Agents
  asksOpen: query.get("briefs") === "1" || asked === "briefs",
  asideOpen: false,
  noticesOpen: false,
  quietOpen: new Set(), // project ids whose quiet sessions are unfolded
  restOpen: false, // quiet projects
  parkedOpen: false,
  search: "",
  answers: Object.create(null), // ask id -> { choice, text, busy }
  startOn: Object.create(null), // `${proposal}:${name}` -> account id

  // A session
  session: "", // the open one
  talkView: "chat", // chat | terminal
  drafts: Object.create(null),
  sent: Object.create(null), // name -> what he sent it from this Deck: { text, at, brief }
  chat: Object.create(null), // name -> its conversation (messages.js)
  detail: Object.create(null), // name -> its terminal, while he looks at that
  stepsOpen: new Set(),

  // Vault
  keySearch: "",
  auditOpen: new Set(),
  auditAll: false,
  audit: null, // { entries, verified }
  vaultPasskeys: null, // [{ id, label, host, trusted }], once Vault has said
  busy: new Set(), // actions in flight, by name
  // demo.js keeps these three in step with the film's clock, by these names.
  vaultDecidedIds: new Set(),
  vaultAckAlertIds: readIds("fleet_ack_vault_alerts"),
  vaultLastOutcome: null,
};

export function saveAckedNotices() {
  if (demo.shouldPersistVaultAlertIds(store.state)) {
    writePref("fleet_ack_vault_alerts", JSON.stringify([...store.vaultAckAlertIds].slice(-250)));
  }
}

export const now = () => demo.nowSec(store.state);
useClock(now);

let painter = () => {};
let queued = false;
let unseen = false;

export function setPainter(fn) {
  painter = fn;
}

/**
 * Something a view reads has changed. Many calls in one go paint once. `whileAway`: it changed while he wasn't looking
 * and is only told now, so it is simply there. Motion is for what changes while he looks.
 */
export function changed({ whileAway = false } = {}) {
  if (whileAway === true) unseen = true;
  if (queued) return;
  queued = true;
  queueMicrotask(() => {
    if (queued) paintNow();
  });
}

/** Paint before returning: the film's clock and tests need the screen to match the state exactly. */
export function paintNow() {
  const whole = unseen;
  queued = unseen = false;
  painter(whole);
}

wideScreen.addEventListener("change", () => changed());
