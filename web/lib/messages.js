/**
 * The conversation he has open, as the Mac tells it: the latest page, then each thing as it is said or done, and older
 * pages when he asks for them. An item keeps its id for life, so the same id again is the same item, changed.
 *
 * store.chat[session] = { items (oldest first), older (where the page before starts, or null), failed, refused (it isn't for this browser), unchecked (Fleet couldn't tell) }
 */
import { explain, get } from "./api.js";
import { changed, store } from "./store.js";

const PAGE = 40;
const KEEP = 200; // more than this is let go from the top once he is back at the end: it can be asked for again
const EVERY = 2500; // ms: how often to ask while there is no stream
const url = (name, more = "") => `/api/sessions/${encodeURIComponent(name)}/messages${more}`;

let name = ""; // whose conversation is followed
let stream = null;
let timer = 0;
let onNews = () => {};

const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** `items` over what there was: what it knows already is replaced where it stands, what is new goes to the end. */
export function join(was, items) {
  const at = new Map(was.map((m, i) => [m.id, i]));
  const next = [...was];
  for (const m of items) {
    if (!at.has(m.id)) next.push(m);
    else if (!same(next[at.get(m.id)], m)) next[at.get(m.id)] = m;
  }
  return next;
}

/** The latest page over what is shown. Nothing in common: too much was said meanwhile, and only the page is sure to be whole. */
export function catchUp(chat, page) {
  const known = new Set(chat?.items.map((m) => m.id));
  const meets = page.items.findIndex((m) => known.has(m.id));
  if (meets < 0) return { items: page.items, older: page.older, failed: false };
  return { items: join(chat.items, page.items), older: chat.older, failed: false };
}

function take(of, next, { quiet = false } = {}) {
  const was = store.chat[of];
  if (was && !was.failed && same(was.items, next.items) && was.older === next.older) return;
  const known = new Set(was?.items.map((m) => m.id));
  store.chat[of] = next;
  const came = was && !quiet ? next.items.filter((m) => !known.has(m.id)) : [];
  if (came.length) onNews(of, came);
  changed({ whileAway: quiet });
}

async function latest(of, opening = false) {
  try {
    const page = await get(url(of, `?limit=${PAGE}`));
    if (name === of) take(of, catchUp(store.chat[of], { items: page.items || [], older: page.older || null }), { quiet: opening && Boolean(store.chat[of]) });
    return true;
  } catch (e) {
    if (name === of && e.data?.reason === "agent_caller_refused") {
      store.chat[of] = { items: [], older: null, ...store.chat[of], failed: true, refused: true };
      changed();
    } else if (name === of && !store.chat[of]) {
      explain(e, "");
      take(of, { items: [], older: null, failed: true, unchecked: e.kind === "unchecked" });
    }
    return false;
  }
}

/** What is said from here on. When the line drops, the latest page says what was missed, and then the line is tried again. */
function listen(of) {
  const last = store.chat[of]?.items.at(-1)?.id || "";
  const es = new EventSource(url(of, `/events?after=${encodeURIComponent(last)}`));
  stream = es;
  es.addEventListener("item", (ev) => {
    let item;
    try {
      item = JSON.parse(ev.data);
    } catch {
      return;
    }
    if (stream !== es || !item?.id) return;
    const chat = store.chat[of] || { items: [], older: null };
    take(of, { ...chat, items: join(chat.items, [item]), failed: false });
  });
  es.onerror = () => {
    if (stream !== es) return;
    es.close();
    stream = null;
    timer = setTimeout(() => begin(of), EVERY);
  };
}

async function begin(of, opening = false) {
  await latest(of, opening);
  if (name === of && !store.chat[of]?.refused) listen(of);
}

/** Follow this session, or nobody (""). `news` gets its name and what was said or done that wasn't there. */
export function follow(next, news) {
  if (next === name) return;
  clearTimeout(timer);
  stream?.close();
  stream = null;
  name = next;
  onNews = news || onNews;
  if (name) begin(name, true);
}

/** He asks for it himself: now, instead of at the next try. */
export function askAgain(of) {
  if (of !== name) return;
  clearTimeout(timer);
  stream?.close();
  stream = null;
  begin(of);
}

let asking = false;
/** The page before what is shown. `ready` is called right before it goes in, so that what he reads can be held in place. */
export async function older(of, ready) {
  const from = store.chat[of]?.older;
  if (!from || asking) return;
  asking = true;
  try {
    const page = await get(url(of, `?limit=${PAGE}&before=${encodeURIComponent(from)}`));
    const chat = store.chat[of];
    if (chat?.older !== from) return;
    const known = new Set(chat.items.map((m) => m.id));
    ready();
    store.chat[of] = { ...chat, items: [...(page.items || []).filter((m) => !known.has(m.id)), ...chat.items], older: page.older || null };
  } catch (e) {
    explain(e, ""); // he is still up there: the next scroll asks again
  } finally {
    asking = false;
    changed({ whileAway: true });
  }
}

/** He is at the end: what is far above can go. The id of the first one kept is where the page before it ends. */
export function letGo(of) {
  const chat = store.chat[of];
  if (!chat || chat.items.length <= KEEP) return;
  const items = chat.items.slice(-PAGE * 2);
  store.chat[of] = { ...chat, items, older: items[0].id };
}
