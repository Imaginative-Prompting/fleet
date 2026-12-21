/**
 * Fleet Deck's alerts while it is closed: shows what the Mac sent, and opens the right place when he taps it.
 * It never answers for the Mac: there is no fetch handler here, so the Deck is always the Mac's own.
 */
const TABS = ["usage", "vault", "onetap", "agents", "settings"];

addEventListener("install", () => skipWaiting());
addEventListener("activate", (ev) => ev.waitUntil(clients.claim()));

addEventListener("push", (ev) => {
  let said = {};
  try {
    said = ev.data?.json() || {};
  } catch {
    // Something must be shown for every push, or the phone takes the permission back.
  }
  ev.waitUntil(registration.showNotification(String(said.title || "Fleet Deck"), {
    body: String(said.body || ""),
    tag: String(said.id || "fleet"),
    icon: "/icon-180.png",
    data: { tab: TABS.includes(said.tab) ? said.tab : "agents", test: said.kind === "test_alert" ? String(said.test_id || "") : "" },
  }));
});

/** His tap is the proof that a test reached him. The page says it again: a phone just woken may not reach the Mac yet. */
const opened = (test) => test && fetch("/api/push/opened", {
  method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ test_id: test }),
}).catch(() => {});

async function show({ tab, test }) {
  const pages = await clients.matchAll({ type: "window", includeUncontrolled: true });
  const deck = pages.find((c) => new URL(c.url).pathname === "/"); // One Tap's own app is not the Deck
  if (deck) {
    deck.postMessage({ type: "fleet:alert", tab, test });
    try {
      return await deck.focus();
    } catch {
      // It can't be brought to the front: open it.
    }
  }
  return clients.openWindow(`/?tab=${tab}${test ? `&alert=${encodeURIComponent(test)}` : ""}`);
}

addEventListener("notificationclick", (ev) => {
  const to = { tab: "agents", test: "", ...ev.notification.data };
  ev.notification.close();
  ev.waitUntil(Promise.all([show(to), opened(to.test)]));
});
