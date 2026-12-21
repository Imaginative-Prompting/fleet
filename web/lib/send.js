/**
 * What he sends a session from here: a message, or the answer to what it asked. It stands in the conversation at once,
 * as the transcript runs a few seconds behind, and is kept so that it is known as his when it comes back in there.
 */
import { get, post } from "./api.js";
import { changed, now, store } from "./store.js";
import { answerWords, copiesOf, hasArrived } from "./transcript.js";

const KEEP = 40; // for each session

const waiting = new Map(); // session -> what its transcript doesn't show yet
const labels = new Map(); // what he didn't send after all: the Mac put another name on it -> that name
const arrived = new Map(); // a turn in the transcript -> the one that stood here for it: to the page it is the same one

async function keeping(name, { text, brief, ask }, send) {
  const at = now() * 1000;
  const kept = { text, at, brief };
  const chat = store.chat[name];
  const ts = new Date(at).toISOString();
  const said = { id: `sent:${ts}:${waiting.get(name)?.length || 0}`, kind: "text", role: "owner", text, at: ts, sentAt: at, before: chat ? copiesOf(chat.items, text) : Infinity, waiting: true, sending: true, answer: Boolean(brief), ask };
  store.sent[name] = [...(store.sent[name] || []), kept].slice(-KEEP);
  waiting.set(name, [...(waiting.get(name) || []), said]);
  changed();
  try {
    const r = await send(said.id);
    if (r?.relabeled_from_owner) { // an agent's browser: the session was told who really wrote, so it is no word of his
      store.sent[name] = store.sent[name].filter((m) => m !== kept);
      labels.set(said.id, r.sender || "");
      Object.assign(said, { role: "session", from: r.sender || null, as: r.sender || "" });
    }
    return r;
  } catch (e) {
    store.sent[name] = store.sent[name].filter((m) => m !== kept);
    waiting.set(name, waiting.get(name).filter((m) => m !== said));
    throw e;
  } finally {
    said.sending = false;
  }
}

/** `ask`: the question these words answer, when it has no record on the Mac. */
export const sendWords = (name, text, ask) => keeping(name, { text, ask }, (id) => post(`/api/sessions/${encodeURIComponent(name)}/send`, { message: text, client_msg_id: id }));

/** The Mac puts the choice and the words together itself, so it gets them apart. */
export const sendAnswer = (ask, words, choice = "") =>
  keeping(ask.from, { text: answerWords(choice, words), brief: ask.id, ask: ask.id }, () =>
    post(`/api/briefs/${encodeURIComponent(ask.id)}/resolve`, { chosen_option: choice, resolution_note: words, answer: words || choice }));

/** The Mac's items, with what he just sent at their end until it arrives among them. */
export function withWaiting(name, items) {
  const still = [];
  for (const m of waiting.get(name) || []) {
    if (now() * 1000 - m.sentAt > 120000) continue;
    const same = items.find((c) => c.client_msg_id === m.id); // otherwise known by its words
    if (!same && !hasArrived(items, m)) still.push(m);
    else {
      const its = same || items.findLast((c) => copiesOf([c], m.text) && !arrived.has(c.id));
      if (its) arrived.set(its.id, m.id);
    }
  }
  waiting.set(name, still);
  return [...items.map((c) => (arrived.has(c.id) ? { ...c, stood: arrived.get(c.id), as: labels.get(arrived.get(c.id)) } : c)), ...still];
}

const PATIENCE = 10000; // ms: a list of files that takes longer isn't coming

/** A folder on the Mac; without a path, the one he drops things in. */
export const readFolder = (path = "", session = "") => get(`/api/fs/list?path=${encodeURIComponent(path)}&session=${encodeURIComponent(session)}`, { limit: PATIENCE });

/**
 * Files he picked there (macfiles.js), and his words with them, as one message of his. `delivery` is what his button said: a "message",
 * or "resume", when the session has to restart to take them. The Mac refuses if that is no longer so.
 */
export const sendFiles = (name, picked, text, delivery) =>
  post(`/api/sessions/${encodeURIComponent(name)}/send-files`, { files: [...picked.values()].map(({ path, size, mtime_ns, kind }) => ({ path, size, mtime_ns, kind })), text, delivery });
