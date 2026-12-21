/**
 * A system alert when something starts waiting on him and the Deck is open but not in front (a browser on the Mac).
 * An iPhone freezes a closed app, so there the Deck can't do this, and Settings says so plainly.
 */
import * as demo from "/demo.js?v=1";
import { copy } from "/copy.js";
import { tapRequests, urgentAlerts, vaultRequests } from "./model.js";
import { readPref, store, writePref } from "./store.js";

const KEY = "fleet.alerts";
const phone = /iPhone|iPad|Android/i.test(navigator.userAgent) || (navigator.maxTouchPoints > 1 && /Mac/.test(navigator.platform));
let known = null;

/** on | off | blocked (by the browser) | none (this device can't) */
export function alertsState() {
  if (phone || !("Notification" in window) || !window.isSecureContext) return "none";
  if (Notification.permission === "denied") return "blocked";
  return Notification.permission === "granted" && readPref(KEY) === "on" ? "on" : "off";
}

export async function turnAlerts(on) {
  if (on && Notification.permission !== "granted") await Notification.requestPermission();
  writePref(KEY, on ? "on" : "off");
}

/** On each snapshot: anything new since the last one, said once. The first snapshot is only a baseline. */
export function watchForAlerts() {
  const waiting = new Map([
    ...tapRequests().map((r) => [`tap:${r.id}`, [copy.nav.onetap, r.why, "onetap"]]),
    ...vaultRequests().map((r) => [`vault:${r.id}`, [copy.nav.vault, r.headline, "vault"]]),
    ...urgentAlerts().map((a) => [`urgent:${a.id}`, [copy.nav.agents, copy.agents.alertGaveUp(a.seat), "agents"]]),
  ]);
  const before = known;
  known = new Set(waiting.keys());
  if (!before || demo.isDemoEnabled(store.state) || !document.hidden || alertsState() !== "on") return;
  for (const [id, [title, body, tab]] of waiting) {
    if (before.has(id)) continue;
    const n = new Notification(title, { body, tag: id, icon: "/icon-192.png" });
    n.onclick = () => {
      window.focus();
      n.close();
      dispatchEvent(new CustomEvent("fleet:go", { detail: tab }));
    };
  }
}
