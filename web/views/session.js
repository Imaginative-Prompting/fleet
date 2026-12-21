/** One session: what was said, what it is doing, and a place to write. */
import { h, render } from "/lib/dom.js";
import { get, post, explain } from "/lib/api.js";
import { askAgain, follow, letGo, older } from "/lib/messages.js";
import { sendWords, withWaiting } from "/lib/send.js";
import { clock } from "/lib/format.js";
import { refresh } from "/lib/live.js";
import { accountById, asks, briefById, canHandOff, canRestart, isCutOff, isLoose, isOwnerRestart, isRestarting, otherMac, pickedUp, providerName, resolveSessionApp, restartLine, sessionByName, sessionLine, sessions, sessionState } from "/lib/model.js";
import { play } from "/lib/motion.js";
import { closeSession } from "/lib/route.js";
import { changed, store, wideScreen } from "/lib/store.js";
import { firstWords, foldSteps, onRecord, plainInput, readTranscript, saidAlready, stepLine } from "/lib/transcript.js";
import { copy } from "/copy.js";
import { btn, crew, during, icon, iconBtn, stateWord, workingBars } from "/parts/bits.js";
import { openSheet } from "/parts/sheet.js";
import { connState } from "/parts/shell.js";
import { cardUp, tapCard } from "/parts/tapcard.js";
import { say } from "/parts/toast.js";
import { ask, marked, stateWords } from "./agents.js";

const NEAR_TOP = 600; // px: this close to the top, the page before is asked for
const EVERY = 2500;
const WHOLE = 300; // ms: how long a conversation waits to be shown whole

let following = ""; // whose conversation is followed
let watching = ""; // whose terminal
let shown = ""; // stays set while the page slides away, so it doesn't empty on its way out
let timer = 0;
let stream = null;
let since = 0; // when he opened it
let drawn = ""; // whose conversation has been drawn
let opens = false; // this paint is the first with anything in it
let stick = true; // at the end: new words keep it there. Scrolled up: nothing moves what he is reading

/** Where the words end. What is on its way out can still make the stream longer. */
function ending() {
  if (!stream.querySelector("[data-leaving]")) return stream.scrollHeight;
  let last = stream.lastElementChild;
  while (last && "leaving" in last.dataset) last = last.previousElementSibling;
  return last ? last.offsetTop + last.offsetHeight + parseFloat(getComputedStyle(last).marginBottom) + parseFloat(getComputedStyle(stream).paddingBottom) : 0;
}
const atEnd = () => ending() - stream.scrollTop - stream.clientHeight < 40;
const toEnd = () => { stream.scrollTop = ending() - stream.clientHeight; };

let unseen = ""; // whose conversation went on below what he is reading
let held = null; // from the end: where he was when older words came in above

/** The terminal is the Mac's screen as it is, asked for again and again, and only while he looks at it. */
async function loadTerminal(name) {
  const was = store.detail[name];
  let next = { terminal: "" };
  try {
    const d = await get(`/api/sessions/${encodeURIComponent(name)}/detail`);
    next = { terminal: Array.isArray(d.terminal_lines) ? d.terminal_lines.join("\n") : "" };
  } catch (e) {
    if (was) return; // keep showing what there is
    explain(e, "");
  }
  if (was?.terminal === next.terminal) return;
  store.detail[name] = next;
  changed();
}

/** Called on every paint: follow whichever session is open, and only while it can be seen. */
export function followSession() {
  const name = store.tab === "agents" && !document.hidden ? store.session : "";
  const screen = name && store.talkView === "terminal" ? name : "";
  if (screen !== watching) {
    watching = screen;
    clearTimeout(timer);
    const next = async () => {
      await loadTerminal(screen);
      if (watching === screen) timer = setTimeout(next, EVERY);
    };
    if (screen) next();
  }
  if (name === following) return;
  following = name;
  drawn = ""; // the next one opens whole, the same one too
  unseen = "";
  if (name) {
    stick = true;
    since = performance.now();
    if (!store.chat[name]) setTimeout(changed, WHOLE);
  }
  // His own words coming back from the Mac are no news to him.
  follow(name, (of, came) => { if (!stick && readTranscript(came, onRecord(store.sent[of], briefById)).some((m) => m.kind !== "note" && m.from !== "you")) unseen = of; });
}
document.addEventListener("visibilitychange", followSession);

async function act(name, work, done, failed) {
  store.menu = null;
  await during(name, async () => {
    try {
      await work();
      if (done) say(done);
      await refresh();
    } catch (e) {
      say(explain(e, failed), "negative");
    }
  });
}

const path = (s, what) => `/api/sessions/${encodeURIComponent(s.name)}/${what}`;

const stopTurn = (s) => act(`stop:${s.name}`, () => post(path(s, "interrupt")), copy.session.stopped, copy.session.stopFailed);

let unsent = ""; // whose message Fleet wouldn't take, not knowing who asks. The words are back in the field

async function send(s) {
  const text = (store.drafts[s.name] || "").trim();
  if (!text) return;
  store.drafts[s.name] = "";
  unsent = "";
  stick = true;
  toEnd(); // at once, so that only what is new moves
  try {
    const r = await sendWords(s.name, text);
    if (r?.queued) say(copy.session.queued, "info");
  } catch (e) {
    store.drafts[s.name] = [text, store.drafts[s.name]].filter(Boolean).join("\n");
    if (e.kind === "unchecked") unsent = s.name;
    else say(explain(e, copy.session.sendFailed), "negative");
  }
  changed();
}

/** Files just went to it: the terminal, at its end, is where they land. */
export function watchLanding(name) {
  store.talkView = "terminal";
  stick = true;
  changed();
}

/** The Mac says which sessions can be sent files. */
const takesFiles = (s) => s.can_send_files === true;

function menu(s) {
  const item = (glyph, label, onclick, tone) => h("button", { class: "menu-item", type: "button", role: "menuitem", "data-tone": tone || null, onclick }, icon(glyph), label);
  const st = sessionState(s);
  const term = store.talkView === "terminal";
  return h("div", { class: "menu", role: "menu", key: "menu", flip: true, "data-menu": true },
    canHandOff(s.cli, s.account) ? item("handoff", copy.session.handOff, () => { store.menu = null; openSheet({ type: "handoff", session: s.name }); }) : null,
    s.paused
      ? item("play", copy.session.resume, () => act(`pause:${s.name}`, () => post(path(s, "pause"), { paused: false }), copy.session.resumed(s.name), copy.session.resumeFailed))
      : item("pause", copy.session.pause, () => act(`pause:${s.name}`, () => post(path(s, "pause"), { paused: true }), copy.session.pausedDone(s.name), copy.session.pauseFailed)),
    isOwnerRestart(s) && !needsRestart(s) && canRestart(s) ? item("refresh", copy.restart.go, () => { store.menu = null; openSheet({ type: "restart", session: s.name }); }) : null, // otherwise its button stands in the conversation
    item("park", copy.session.park, () => act(`park:${s.name}`, async () => { await post(path(s, "park")); closeSession(); }, copy.session.parkedDone(s.name), copy.session.parkFailed)),
    st === "working" ? item("stop", copy.session.stop, () => stopTurn(s)) : null,
    item("terminal", term ? copy.session.showChat : copy.session.showTerminal, () => { store.menu = null; store.talkView = term ? "chat" : "terminal"; stick = true; changed(); }));
}

/** Opens or folds one thing in the conversation. */
const toggle = (id) => () => {
  stick = atEnd(); // VoiceOver scrolls to it and presses it in one go, before the scroll is heard
  if (!store.stepsOpen.delete(id)) store.stepsOpen.add(id);
  changed();
};

const LONG_NAME = 24; // longer is cut in the line, so it has to open

/** What somebody said: the words, then one small line under them when it has something to say. `ends`: a pause, or somebody else, follows. */
function message(m, ends, last) {
  const line = [
    m.from === "other" ? (m.who ? copy.session.from(m.who) : copy.session.nobody) : m.answer ? copy.session.yourAnswer : m.sending ? copy.session.sending : m.from === "you" && last ? stateWord(copy.session.delivered, "quiet", "check") : null,
    ends && m.at && (!m.sending || m.answer) ? h("time", null, clock(m.at)) : null,
  ].filter(Boolean);
  const meta = line.length ? h("span", { class: "msg-meta", key: "meta" }, line.flatMap((part, i) => (i ? [" · ", part] : [part]))) : null;
  if (m.from !== "other") return h("div", { class: "msg", "data-from": m.from, key: m.id, flip: "over" }, h("div", { class: "msg-text", key: "text", html: marked(m.text) }), meta);
  // What another session wrote is one line, and the whole of it a press away.
  const open = store.stepsOpen.has(m.id);
  const short = firstWords(m.text);
  const more = short.endsWith("…") || /\n/.test(m.text) || m.who.length > LONG_NAME;
  const head = [h("span", { class: open ? "peer-who" : "peer-who truncate" }, m.who ? copy.session.from(m.who) : copy.session.nobody), open ? null : h("span", { class: "peer-words" }, short)];
  return h("div", { class: "msg", "data-from": "other", key: m.id, flip: "over" },
    more ? h("button", { class: "peer", type: "button", key: "head", "aria-expanded": String(open), onclick: toggle(m.id) }, head, icon("chevron")) : h("p", { class: "peer", key: "head" }, head),
    open ? h("div", { class: "peer-body", key: "body", flip: true }, h("div", { class: "msg-text", html: marked(m.text) }), m.at ? h("span", { class: "msg-meta" }, h("time", null, clock(m.at))) : null) : null,
    m.as === undefined ? null : h("p", { class: "step-label", key: "as" }, copy.session.sentAs(m.as)));
}

/** One thing it did: a quiet line, with what went in and what came out behind it. */
function step(t) {
  const id = `step:${t.id}`;
  const open = store.stepsOpen.has(id);
  const said = stepLine(t).split("\n")[0];
  const part = (label, text) => (text ? [h("span", { class: "step-label" }, label), h("pre", { class: "step-text", tabindex: "0", "aria-label": label }, text)] : null);
  return h("li", { key: id, flip: true },
    h("button", { class: "step", type: "button", "aria-expanded": String(open), onclick: toggle(id) },
      t.state === "running" ? workingBars() : null, h("span", { class: "truncate" }, said), t.state === "failed" ? stateWord(copy.session.stepFailed, "negative") : null, icon("chevron")),
    open ? h("div", { class: "step-body", key: "body", flip: true },
      part(copy.session.wentIn, plainInput(t.input)), part(copy.session.cameOut, t.output),
      t.output || t.cut ? null : h("span", { class: "step-label" }, t.state === "running" ? copy.session.stillRunning : copy.session.noOutput),
      t.cut ? h("span", { class: "step-label" }, copy.session.cutShort) : null) : null);
}

/** Something that happened, said by nobody. */
const note = (m) => h("div", { class: "msg", "data-from": "note", key: m.id, flip: "over" }, h("span", { class: "msg-meta" }, m.text, m.at ? [" · ", h("time", null, clock(m.at))] : null));

function stepsRun({ id, steps }) {
  const { early, shown } = foldSteps(steps);
  const open = store.stepsOpen.has(id);
  const failed = early.filter((t) => t.state === "failed").length;
  return h("div", { class: "msg steps-run", "data-from": "session", key: id, flip: "over" },
    early.length ? h("button", { class: "steps", type: "button", key: "fold", "aria-expanded": String(open), onclick: toggle(id) }, failed ? icon("cross", { cls: "state-mark" }) : null, copy.session.earlier(early.length, failed), icon("chevron")) : null,
    open && early.length ? h("ul", { class: "steps-list", key: "early", flip: true }, early.map(step)) : null,
    h("ul", { class: "steps-now", key: "now", flip: true }, shown.map(step)));
}

function words(s, d, st, asked) {
  if (!d && asked.length) return null; // what it asks is there already, and says enough until the rest comes
  if (!d) return [["40%", "you"], ["86%", "session"], ["62%", "session"]].map(([w, from], i) => h("div", { class: "msg", "data-from": from, key: `bone${i}`, "aria-hidden": "true" }, h("span", { class: "skel", vars: { "--w": w } })));
  const items = withWaiting(s.name, d.items);
  if (d.failed && !items.length && isRestarting(s)) return needsRestart(s) ? null : h("p", { class: "ink-2", key: "empty" }, sessionLine(s)); // the Mac has no conversation for it until it is back
  if (d.unchecked && !items.length) return [h("p", { class: "ink-2", key: "failed" }, copy.errors.unchecked), h("div", { key: "again" }, btn(copy.common.tryAgain, () => askAgain(s.name), { size: "sm" }))];
  if (d.failed && !items.length) return h("p", { class: "ink-2", key: "failed" }, d.refused ? copy.session.loadRefused : copy.session.loadFailed);
  // His answer takes the place of what it answers, so it isn't said until that goes.
  const early = (m) => m.ask && (m.waiting || store.busy.has(`ask:${m.ask}`)) && asked.some((a) => a.id === m.ask);
  const list = readTranscript(items, onRecord(store.sent[s.name], briefById)).filter((m) => !early(m));
  const line = sessionLine(s);
  if (!list.length && st !== "working") return h("p", { class: "ink-2", key: "empty" }, (st !== "cutOff" && line) || copy.session.empty); // cut off says its own below
  const its = (m) => m && (m.kind === "steps" || m.from === "session");
  const running = list.at(-1)?.kind === "steps" && list.at(-1).steps.some((t) => t.state === "running"); // its own line moves already
  return [
    list.map((m, i) => (m.kind === "steps" ? stepsRun(m) : m.kind === "note" ? note(m) : message(m, !its(m) || !its(list[i + 1]), i === list.length - 1))),
    st === "working" && !running ? h("div", { class: "msg", "data-from": "session", key: "now", flip: "over" }, h("span", { class: "msg-meta" }, workingBars(), h("span", { class: "truncate" }, saidAlready(line, list) ? copy.session.working : line || copy.session.working))) : null,
  ];
}

/** He is at the end, or no longer. Near the top, the page before is fetched; what he reads stays where it is. */
function scrolled(name) {
  stick = atEnd();
  if (stick && unseen) { unseen = ""; changed(); }
  if (stick) letGo(name);
  if (stream.scrollTop < NEAR_TOP && store.talkView === "chat" && store.chat[name]?.older) older(name, () => { held = stream.scrollHeight - stream.scrollTop; });
}

const toNews = () => { unseen = ""; stick = true; toEnd(); changed(); };

/** Copy, on a block of code: the block is written by the Markdown, not by a view. */
async function pressed(ev) {
  const b = ev.target.closest("[data-action=copy-code]");
  if (!b) return;
  try {
    await navigator.clipboard.writeText(b.closest(".code-block").querySelector("pre").textContent);
    say(copy.session.copied);
  } catch {
    say(copy.session.copyFailed, "negative");
  }
}

const needsRestart = (s) => isCutOff(s) || isLoose(s);
const restartTitle = (s) => (isCutOff(s) ? copy.agents.cutOff : copy.agents.loose);
/** Cut off from the Mac, or about to be: what that means, and the way back, where what it asks would stand. */
const restartPart = (s) =>
  h("article", { class: "ask", key: "restart", flip: true },
    h(wideScreen.matches ? "h3" : "h2", { class: "ask-question" }, restartTitle(s)),
    h("div", { class: "ask-body" }, restartLine(s)),
    canRestart(s) ? h("div", { class: "ask-actions" }, btn(copy.restart.go, () => openSheet({ type: "restart", session: s.name }), { busy: `restart:${s.name}` })) : null);

/** What this session has asked, oldest first: it reads as the next thing said. */
const asksOf = (name) => asks().filter((a) => a.from === name).reverse();
const takesWords = (a) => a.kind !== "start" && a.kind !== "notice"; // these two are answered with a button

/**
 * While it waits on a question, the question's own field is the only one: a line typed into the composer would look
 * like an answer and leave the question open. The composer stays if he is already writing in it, and once the session
 * has gone back to work, because then there is something else to say to it.
 */
function composerAway(asked, st, text) {
  return st === "asking" && asked.some(takesWords) && !text.trim() && !document.activeElement?.matches(".composer textarea");
}

let stood = { name: "", st: "" };
/**
 * What it is doing, as the conversation shows it. An answer reaches the session a moment before the Mac closes the
 * question, so until that has happened the conversation stays as it was: then it all changes at once.
 */
function stateHere(s, asked) {
  const answering = stood.name === s.name && asked.some((a) => store.busy.has(`ask:${a.id}`));
  if (!answering) stood = { name: s.name, st: sessionState(s) };
  return stood.st;
}

/**
 * A conversation opens whole and still: motion is for what changes while he looks. What it asks is known before its
 * words are, so for a moment neither is drawn; if the words take longer than that, they come in as the change they are.
 */
export const talkOpens = () => opens;

export function talkView() {
  if (store.session) shown = store.session;
  const s = sessionByName(shown);
  if (!s) {
    return h("div", { class: "talk-empty", key: "none" }, sessions().length ? h("p", { class: "ink-3" }, shown && store.session ? copy.session.gone : copy.session.pick) : null);
  }
  const d = store.talkView === "terminal" ? store.detail[s.name] : store.chat[s.name];
  const asked = asksOf(s.name);
  const st = stateHere(s, asked);
  const mac = otherMac(s);
  const account = accountById(s.account)?.name || providerName(s.cli);
  const text = store.drafts[s.name] || "";
  const working = st === "working";
  const open = store.menu?.type === "session";
  const waits = !d && store.session === s.name && (following !== s.name || performance.now() - since < WHOLE);
  opens = drawn !== s.name;
  if (!waits) drawn = s.name;
  return [
    h("header", { class: "talk-head", key: "head" },
      iconBtn("back", copy.session.back, closeSession, { cls: "talk-back" }),
      crew(s, { asking: st === "asking" }),
      h("div", { class: "talk-who" },
        h(wideScreen.matches ? "h2" : "h1", { class: "talk-name truncate" }, s.name),
        h("span", { class: "talk-line" }, connState() || h("span", { class: "truncate" }, [isRestarting(s) && ["ready", "quiet"].includes(st) ? copy.agents.restarting : stateWords(s, st, " · "), resolveSessionApp(s).name, account, mac].filter(Boolean).join(" · ")))),
      iconBtn("more", copy.session.more(s.name), () => { store.menu = open ? null : { type: "session" }; changed(); }, { "aria-haspopup": "menu", "aria-expanded": String(open), "data-menu": true }),
      open ? menu(s) : null),
    wideScreen.matches ? null : h("div", { class: "talk-cards", key: "cards", role: "status", ref: (el) => { cards = el; } }),
    h("div", { class: "talk-stream", key: `stream:${s.name}:${store.talkView}`, tabindex: "0", "aria-label": copy.session.streamLabel(s.name), onscroll: () => scrolled(s.name), onclick: pressed, ref: (el) => { stream = el; } },
      waits ? null : [pickedUp(s) ? h("p", { class: "msg-meta", key: "handoff" }, icon("handoff", { size: "sm" }), copy.session.pickedUp) : null,
      store.talkView === "terminal"
        ? h("pre", { class: "talk-terminal", key: "terminal" }, d?.terminal || copy.session.noTerminal)
        : words(s, d, st, asked),
      (asked.length || needsRestart(s)) && store.talkView === "chat" ? h("section", { class: "talk-ask", key: "ask", flip: true, "aria-label": asked.length ? copy.agents.asking : restartTitle(s) }, needsRestart(s) ? restartPart(s) : null, asked.map((a) => ask(a, clock))) : null]),
    unseen === s.name && store.talkView === "chat" ? h("div", { class: "talk-new", key: "news" }, btn(copy.session.news, toNews, { size: "sm", mark: "down" })) : null,
    composerAway(asked, st, text) && store.talkView === "chat" ? null : h("form", { class: "composer", key: "composer", onsubmit: (ev) => { ev.preventDefault(); send(s); } },
      unsent === s.name && text.trim() ? h("div", { class: "composer-files", key: "unsent", role: "status" }, stateWord(copy.errors.unchecked, "negative"), btn(copy.common.tryAgain, () => send(s), { size: "sm", type: "button" })) : null,
      takesFiles(s) ? h("div", { class: "composer-files", key: "files" }, btn(copy.files.go, () => openSheet({ type: "files", session: s.name }), { size: "sm" })) : null,
      h("div", { class: "composer-field", key: "field" },
        h("textarea", {
          key: s.name, rows: "1", value: text, placeholder: copy.session.writeTo(s.name), "aria-label": copy.session.writeTo(s.name), enterkeyhint: wideScreen.matches ? null : "send",
          oninput: (ev) => { store.drafts[s.name] = ev.target.value; changed(); },
          onkeydown: (ev) => { if (ev.key === "Enter" && !ev.shiftKey && !ev.isComposing) { ev.preventDefault(); send(s); } },
        }),
        working && !text.trim()
          ? iconBtn("stop", copy.session.stop, () => stopTurn(s), { kind: "quiet", type: "button", disabled: store.busy.has(`stop:${s.name}`) })
          : iconBtn("send", copy.session.send, null, { kind: text.trim() ? "solid" : "quiet", type: "submit", disabled: !text.trim() }))),
  ];
}

let cards = null; // under the head, on a phone

/**
 * The card that says a page needs his tap, in the conversation that covers the docked one. It takes its own height
 * over the words, so when it comes or goes the words he is looking at are held where they are.
 */
export function paintTalkCard(whileAway = false) {
  if (!cards) return;
  const card = cardUp();
  const opening = !cards.__tree; // it is there as the conversation arrives
  const moves = !opening && Boolean(cards.__tree.length) !== Boolean(card);
  const top = moves && stream.offsetTop;
  cards.hidden = !card;
  render(cards, card ? tapCard(card) : [], { whole: true });
  if (!moves) return;
  if (!stick) stream.scrollTop += stream.offsetTop - top;
  settleTalk();
  if (card && !whileAway) play(cards.firstElementChild, [{ opacity: 0 }, { opacity: 1 }]);
}

/** After the words are on the page: stay at the end if that is where he was. */
export function settleTalk() {
  fitComposer();
  if (stream && held !== null) {
    stream.scrollTop = stream.scrollHeight - held;
    held = null;
    return;
  }
  if (stream && (stick || ending() - stream.clientHeight < stream.scrollTop)) toEnd(); // or past it, now that something has gone
}

let fitted = "";
/** The writing field grows with what is in it, up to the stylesheet's limit. */
function fitComposer() {
  const box = document.querySelector(".composer textarea");
  if (!box || fitted === `${shown}:${box.value}`) return;
  fitted = `${shown}:${box.value}`;
  box.style.height = "auto";
  box.style.height = `${box.scrollHeight}px`;
}

/** The page has finished sliding away. */
export function forgetTalk() {
  if (!store.session) shown = "";
}
