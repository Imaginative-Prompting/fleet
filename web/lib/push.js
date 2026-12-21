/**
 * Alerts to this phone while the Deck is closed. Two things have to agree before it says "on": this phone holds a
 * subscription, and the Mac knows it. And it says "proven" only once he has opened a test alert on this very phone.
 */
import { get, post } from "./api.js";
import { changed, now, readPref, store, writePref } from "./store.js";

const MINE = "fleet.push"; // the Mac's name for this phone's subscription; its address and keys stay out of the Deck
const LATE = 60; // seconds after its time a test that never went out is called off

const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.maxTouchPoints > 1 && /Mac/.test(navigator.platform));
export const isPhone = ios || /Android/i.test(navigator.userAgent);
export const isIos = ios;

const onHomeScreen = () => navigator.standalone === true || matchMedia("(display-mode: standalone)").matches;
const able = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

let held; // this phone's subscription; undefined until the browser has said

const mine = () => (held ? (store.state?.push?.subscriptions || []).find((s) => s.id === readPref(MINE)) || null : null);

/**
 * unsaid    an older Mac, which has no such alerts      insecure  not at an https address
 * install   an iPhone, and not opened from its Home Screen          none      this browser can't
 * blocked   he, or the phone, said no                    notSet    the Mac has no key to send with
 * looking   the browser hasn't answered yet
 * off · allowed (the phone would, but it isn't turned on) · unproven · proven
 */
export function pushState() {
  const push = store.state?.push;
  if (!push) return "unsaid";
  if (!window.isSecureContext) return "insecure";
  if (!able()) return ios && !onHomeScreen() ? "install" : "none";
  if (Notification.permission === "denied") return "blocked";
  if (!push.configured) return "notSet";
  if (held === undefined) return "looking";
  const me = mine();
  if (me) return me.proven === true ? "proven" : "unproven";
  return Notification.permission === "granted" ? "allowed" : "off";
}

export const provenAt = () => mine()?.last_opened_at || 0;

/** The last test sent to this phone: { state, at, why }. Another phone's test says nothing about this one. */
export function lastTest() {
  const t = store.state?.push?.last_test;
  const me = mine();
  if (!t || !me || t.subscription_id !== me.id) return null;
  if (t.state === "scheduled" && now() > t.scheduled_for + LATE) return { state: "failed", why: "interrupted" };
  return { state: t.state, at: t.state === "scheduled" ? t.scheduled_for : t.sent_at, why: t.error_code || "" };
}

async function look() {
  if (!isPhone || !able()) return;
  const reg = await navigator.serviceWorker.getRegistration("/").catch(() => null);
  const sub = await reg?.pushManager.getSubscription().catch(() => null);
  held = sub || null;
  changed();
}

const keyBytes = (b64) => Uint8Array.from(atob(b64.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(b64.length / 4) * 4, "=")), (c) => c.charCodeAt(0));
const sameKey = (sub, key) => {
  const had = sub.options?.applicationServerKey;
  return !had || String(new Uint8Array(had)) === String(key);
};

/** From his press: the phone only asks him while that press is fresh, so the question comes before anything else. */
export async function turnOnPush() {
  if (Notification.permission !== "granted" && (await Notification.requestPermission()) !== "granted") return;
  const { public_key } = await get("/api/push/vapid-key");
  const key = keyBytes(public_key);
  await navigator.serviceWorker.register("/sw.js");
  const { pushManager } = await navigator.serviceWorker.ready;
  let sub = await pushManager.getSubscription();
  if (sub && !sameKey(sub, key)) {
    await sub.unsubscribe(); // made for a key the Mac no longer signs with: nothing would arrive
    sub = null;
  }
  sub ||= await pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  const { id } = await post("/api/push/subscribe", { subscription: sub.toJSON() });
  writePref(MINE, id);
  held = sub;
}

export async function turnOffPush() {
  await post("/api/push/unsubscribe", { id: readPref(MINE) });
  await held?.unsubscribe().catch(() => {}); // the Mac has let go of it: nothing is sent here any more
  held = null;
  writePref(MINE, "");
}

export const sendTest = () => post("/api/push/test", { id: readPref(MINE) });

/** He tapped a test alert. Said until the Mac has heard it: a phone just woken may not reach it at once. */
async function opened(test) {
  try {
    await post("/api/push/opened", { test_id: test });
  } catch (e) {
    if (e.kind === "offline") return addEventListener("fleet:live", () => opened(test), { once: true });
    if (e.kind === "signedOut") return undefined; // the address keeps it, for after he has signed in
  }
  const u = new URL(location.href);
  u.searchParams.delete("alert");
  return history.replaceState(history.state, "", u);
}

export function followPush() {
  const test = new URLSearchParams(location.search).get("alert");
  if (test) opened(test);
  navigator.serviceWorker?.addEventListener("message", ({ data }) => {
    if (data?.type !== "fleet:alert") return;
    if (data.tab !== store.tab) dispatchEvent(new CustomEvent("fleet:go", { detail: data.tab }));
    if (data.test) opened(data.test);
  });
  document.addEventListener("visibilitychange", () => document.hidden || look()); // he may have been in the phone's own settings
  look();
}
