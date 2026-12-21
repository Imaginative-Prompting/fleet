/**
 * The connection to the Mac: one snapshot to start, then a stream of them, and an honest word about which of those
 * is true right now. An iPhone freezes the app in the background and the stream dies without saying so, so coming
 * back always asks again at once.
 */
import { store, changed, now } from "./store.js";

const FIRST_TRY_MS = 8000; // nothing at all by now: say so
const SILENT_MS = 30000; // the Mac sends something at least every 15 seconds
const ANSWER_MS = 10000; // a sleeping Mac doesn't refuse, it just never answers
const RETRY_MS = [1000, 2000, 4000, 8000];

let apply = () => {};
let stream = null;
let heardAt = 0;
let tries = 0;
let retryTimer = 0;

function setLink(link) {
  if (store.link === link) return;
  store.link = link;
  if (link === "live") dispatchEvent(new Event("fleet:live"));
  changed();
}

/** The Mac didn't answer. With nothing to show yet, or with something a little old. */
function down() {
  if (navigator.onLine === false) return setLink("offline");
  if (!store.state) return tries > 1 ? setLink("unreachable") : undefined;
  setLink(tries > 4 ? "offline" : "reconnecting");
}

export async function refresh() {
  try {
    const res = await fetch("/api/state", { cache: "no-store", credentials: "same-origin", signal: AbortSignal.timeout(ANSWER_MS) });
    if (res.status === 401) return location.reload();
    if (!res.ok) throw new Error(`state ${res.status}`);
    apply(await res.json());
    return true;
  } catch {
    return false;
  }
}

function open() {
  clearTimeout(retryTimer);
  stream?.close();
  heardAt = performance.now();
  const es = new EventSource("/api/events");
  stream = es;
  es.onmessage = (ev) => {
    heardAt = performance.now();
    let data;
    try {
      data = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (!Array.isArray(data?.sessions)) return;
    tries = 0;
    setLink("live");
    apply(data);
  };
  es.onerror = () => {
    if (stream !== es) return;
    es.close();
    stream = null;
    tries += 1;
    // Nothing is said yet: if the Mac still answers when asked, the page stays current and there is nothing to say.
    retryTimer = setTimeout(reconnect, RETRY_MS[Math.min(tries, RETRY_MS.length) - 1]);
  };
}

async function reconnect() {
  if (document.hidden) return; // visibilitychange picks it up
  if (await refresh()) {
    setLink("live");
  } else {
    tries += 1;
    down();
  }
  open();
}

/** The person asked ("Try again"), or the phone came back. */
export function retryNow() {
  tries = 0;
  if (!store.state) setLink("loading");
  reconnect();
}

export function connect(onState) {
  let away = false; // until the first snapshot after he comes back
  apply = (state) => {
    if (away) changed({ whileAway: true });
    away = document.hidden;
    onState(state);
    store.stateAt = now() * 1000;
  };
  refresh().then((ok) => {
    if (ok) setLink("live");
    else {
      tries += 2;
      down();
    }
  });
  open();
  setTimeout(() => {
    if (!store.state && store.link === "loading") setLink("unreachable");
  }, FIRST_TRY_MS);

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) away = true;
    else retryNow();
  });
  addEventListener("online", retryNow);
  // The browser's word is only a hint: with the Wi-Fi off, the Mac itself still reaches its own Fleet. So ask, at once,
  // and on a line of its own: an update already on its way must not say "live" a moment after "offline".
  addEventListener("offline", () => {
    stream?.close();
    stream = null;
    reconnect();
  });
  setInterval(() => {
    if (!document.hidden && stream && performance.now() - heardAt > SILENT_MS) retryNow();
  }, 5000);
}
