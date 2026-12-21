/**
 * A new version of the Deck. An open Deck can sleep through an update for days, so the page knows which version of the
 * files it was served with, and when the Mac says there is another it loads itself again: never while he is in the
 * middle of something, and out of sight when it can.
 */
import { still, writing } from "./quiet.js";
import { store } from "./store.js";

const KEPT = "fleet_where_he_was";
const served = document.querySelector('meta[name="deck-version"]')?.content || "";
let wanted = "";
let timer = 0;
let going = false;
let underWay = () => false;

/** What he had open, how far down he was, the words he hadn't sent and which he had: all of it lives only in this page. */
const kept = (() => {
  try {
    const was = JSON.parse(sessionStorage.getItem(KEPT) || "null");
    sessionStorage.removeItem(KEPT);
    return was;
  } catch {
    return null;
  }
})();

if (kept) {
  store.session = kept.session || "";
  Object.assign(store.drafts, kept.drafts);
  Object.assign(store.sent, kept.sent);
  Object.assign(store.answers, kept.answers);
  Object.assign(store.startOn, kept.startOn);
  store.tabWasAsked = true; // he was here already: nothing sends him elsewhere
}

/** Back to where he was on the page, once there is a page. */
export const goBackToHisPlace = () => kept && scrollTo(0, kept.scroll);

const inTheMiddle = () => store.sheet || store.menu || store.find || store.busy.size || writing() || underWay();
const goodMoment = () => store.link === "live" && !inTheMiddle() && (document.hidden || still(2000));

/** Loading a page the Mac can't send would leave him with none. */
const macAnswers = () => fetch("/health", { cache: "no-store", signal: AbortSignal.timeout(4000) }).then((r) => r.json()).then((said) => said.ok === true, () => false);

async function look() {
  clearTimeout(timer);
  if (!wanted || going) return;
  if (!goodMoment() || !(await macAnswers()) || !goodMoment()) {
    clearTimeout(timer);
    timer = setTimeout(look, 1000);
    return;
  }
  if (going) return;
  const { session, drafts, sent, answers, startOn } = store;
  try {
    sessionStorage.setItem(KEPT, JSON.stringify({ session, drafts, sent, answers, startOn, scroll: scrollY, version: wanted }));
  } catch {
    return; // nowhere to keep his words: the next launch brings the new version
  }
  going = true;
  location.reload();
}

/** Every snapshot says which version the Mac serves. `busy()` is whatever is under way that the store doesn't know of. */
export function followVersion(version, busy) {
  if (!version || !served) return; // an older Mac
  underWay = busy;
  wanted = version !== served && version !== kept?.version ? version : ""; // once for each version, whatever happens
  look();
}

document.addEventListener("visibilitychange", look);
