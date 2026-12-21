/** Agents: who is doing what, and, if he wants them, the things sessions have asked. */
import { h, render } from "/lib/dom.js";
import { post, explain } from "/lib/api.js";
import { ago } from "/lib/format.js";
import { refresh } from "/lib/live.js";
import { asks, asksAside, isCutOff, otherMac, parked, pickedUp, projectGroups, resolveSessionApp, sessionLine, sessions, sessionState, startAccount } from "/lib/model.js";
import { closeSession, openSession } from "/lib/route.js";
import { sendAnswer, sendWords } from "/lib/send.js";
import { changed, store, wideScreen } from "/lib/store.js";
import { answerWords } from "/lib/transcript.js";
import { renderMarkdown } from "/markdown.js";
import { copy } from "/copy.js";
import { btn, count, crew, disclosure, during, field, icon, iconBtn, picture, section, stateWord, workingBars } from "/parts/bits.js";
import { openSheet } from "/parts/sheet.js";
import { pageHead, pageIntro, unready } from "/parts/shell.js";
import { say } from "/parts/toast.js";

// ---- what sessions have asked --------------------------------------------------------------------------------------

const draft = (id) => (store.answers[id] ||= { choice: "", text: "" });

const bodies = new Map(); // markdown once per text, however often the page paints
export function marked(text) {
  if (!bodies.has(text)) {
    if (bodies.size > 400) bodies.clear();
    bodies.set(text, renderMarkdown(text));
  }
  return bodies.get(text);
}

/** Is his answer shown by the conversation it belongs to? Then nothing else needs to say that it went. */
const inTalk = (a) => store.session === a.from && store.talkView === "chat";

async function settle(a, send, sent) {
  await during(`ask:${a.id}`, async () => {
    try {
      const r = await send();
      delete store.answers[a.id];
      if (r?.relabeled_from_owner && sent) say(copy.session.sentAs(r.sender), "info");
      else if (r?.queued) say(copy.agents.replyQueued(a.from));
      else if (sent) say(sent);
      await refresh();
    } catch (e) {
      say(explain(e, copy.agents.replyFailed), "negative");
    }
  });
}

function reply(a) {
  const d = draft(a.id);
  const text = d.text.trim();
  if (!d.choice && !text) return;
  settle(a, () => (a.kind === "cli" ? sendWords(a.from, answerWords(d.choice, text), a.id) : sendAnswer(a, text, d.choice)),
  inTalk(a) ? "" : copy.agents.replySent(a.from));
}

function startAll(a) {
  const overrides = {};
  for (const item of a.items) {
    const { account } = startAccount(a.id, item);
    if (account) overrides[item.name] = { account: account.id, cli: account.cli };
  }
  settle(a, () => post(`/api/proposals/${encodeURIComponent(a.id)}/approve`, { overrides }), copy.agents.started(a.items.length));
}

function choices(a) {
  const d = draft(a.id);
  const pick = (label) => () => {
    d.choice = d.choice === label ? "" : label;
    changed();
  };
  const on = (c) => String(d.choice === c.label);
  if (!a.choices.length) return null;
  if (a.choices.some((c) => c.image)) {
    return h("div", { class: "choice-pictures" }, a.choices.map((c) =>
      h("button", { class: "choice-picture", type: "button", key: c.label, "aria-pressed": on(c), onclick: pick(c.label) }, c.image ? picture(c.image) : null, h("span", { class: "choice-mark", "aria-hidden": "true" }, icon("check")), c.label)));
  }
  if (a.choices.some((c) => c.line || c.label.length > 26)) {
    return h("div", { class: "choices" }, a.choices.map((c) =>
      h("button", { class: "choice", type: "button", key: c.label, "aria-pressed": on(c), onclick: pick(c.label) },
        h("span", { class: "choice-title" }, c.label), c.line ? h("span", { class: "choice-line" }, c.line) : null, h("span", { class: "choice-mark", "aria-hidden": "true" }, icon("check")))));
  }
  return h("div", { class: "ask-choices" }, a.choices.map((c) => h("button", { class: "chip", type: "button", key: c.label, "aria-pressed": on(c), onclick: pick(c.label) }, c.label)));
}

function replyField(a) {
  const d = draft(a.id);
  const ready = Boolean(d.choice || d.text.trim());
  return field({
      cls: "ask-reply",
      value: d.text, placeholder: d.choice ? copy.agents.addNote : a.choices.length ? copy.agents.orElse : copy.agents.reply, label: copy.agents.replyTo(a.from), enterkeyhint: "send",
      oninput: (v) => { d.text = v; changed(); },
      onenter: () => reply(a),
      action: iconBtn("send", copy.agents.send, () => reply(a), { cls: "field-action", kind: ready ? "solid" : "quiet", size: "sm", disabled: !ready || store.busy.has(`ask:${a.id}`) }),
    });
}

function startRows(a) {
  return h("div", { class: "ask-sessions" }, a.items.map((item) => {
    const { pool, account } = startAccount(a.id, item);
    return h("div", { class: "ask-session", key: item.name },
      h("span", { class: "ask-session-name truncate" }, item.name),
      pool.length
        ? h("label", { class: "picker" },
          h("select", { "aria-label": copy.agents.accountFor(item.name), value: account?.id || "", onchange: (ev) => { store.startOn[`${a.id}:${item.name}`] = ev.target.value; changed(); } },
            pool.map((p) => h("option", { value: p.id, key: p.id }, copy.usage.accountLeft(p.name, p.left)))),
          icon("down"))
        : stateWord(copy.agents.noAccount, "warning"));
  }));
}

/** One thing a session has asked. The Asking list and the session's own conversation both draw this; `when` is how each tells the time. */
export function ask(a, when = ago) {
  const busy = `ask:${a.id}`;
  const canStart = a.kind === "start" && a.items.some((i) => startAccount(a.id, i).account);
  return h("article", { class: "ask", key: a.id, flip: true, "data-kind": a.kind },
    h("header", { class: "ask-head" },
      h("span", { class: "ask-who" }, a.from || copy.agents.someSession),
      h("time", { class: "ask-when" }, when(a.at))),
    h(wideScreen.matches ? "h3" : "h2", { class: "ask-question" }, a.kind === "start" ? copy.agents.wantsToStart(a.items.length) : a.question || copy.agents.waitingAnswer),
    a.kind === "start" && a.question ? h("div", { class: "ask-body" }, a.question) : null,
    a.body ? h("div", { class: "ask-body", html: marked(a.body) }) : null,
    a.kind === "start" ? startRows(a) : choices(a),
    a.kind === "start"
      ? h("div", { class: "ask-actions" },
        btn(copy.agents.start(a.items.length), () => startAll(a), { busy, disabled: !canStart }),
        btn(copy.agents.dismiss, () => settle(a, () => post(`/api/proposals/${encodeURIComponent(a.id)}/reject`), copy.agents.dismissed), { kind: "ghost" }))
      : a.kind === "notice"
        ? h("div", { class: "ask-actions" }, btn(copy.common.gotIt, () => settle(a, () => sendAnswer(a, copy.common.gotIt), ""), { kind: "ghost", size: "sm", busy }))
        : replyField(a));
}

const oneLine = (a) => (a.kind === "start" ? copy.agents.peekStart(a.from, a.items.length) : copy.agents.peek(a.from, a.question || copy.agents.waitingAnswer));

let fold = null; // on a phone, where the asks unfold
const foldAt = (el) => { fold = el; };
let drawn = 0; // how many are in it

/**
 * The asks in the fold have a root of their own, so that they can be drawn ahead of the press that opens them, one at
 * a time: all of them at once took longer than a frame.
 */
export function paintAsks(opens = false) {
  if (!fold) return;
  const rest = store.asksOpen && drawn !== Infinity; // opened before they were all drawn
  if (rest) drawn = Infinity;
  render(fold, [asks().slice(0, drawn).map((a) => ask(a)), drawn === Infinity ? asideFold() : null], { whole: opens || rest || !store.asksOpen });
}

/** Draw one more into the closed fold. True while there are more to come. */
export function drawNextAsk() {
  if (!fold || drawn === Infinity) return false;
  drawn = drawn + 1 < asks().length ? drawn + 1 : Infinity;
  paintAsks();
  return drawn !== Infinity;
}

/** On a desk the asks open beside the list, where a session would. True while they are what is there. */
export const asksBeside = () => wideScreen.matches && Boolean(store.state) && !store.session && asks().length > 0;

async function askAgain(b) {
  await during(`again:${b.id}`, async () => {
    try {
      await post(`/api/briefs/${encodeURIComponent(b.id)}/reopen`);
      await refresh();
      say(copy.agents.askedAgain);
    } catch (e) {
      say(explain(e, copy.agents.askAgainFailed), "negative");
    }
  });
}

/** A question set aside: what it was, why nobody is waiting on it, and a way to bring it back. */
const asideRow = (b) =>
  h("div", { class: "row", key: b.id, flip: true, "data-state": "quiet" },
    h("span", { class: "row-body" },
      h("span", { class: "row-title" }, h("span", { class: "clamp-3" }, b.question || copy.agents.waitingAnswer)),
      h("span", { class: "row-line row-wrap" }, [b.from, copy.agents.asideWhy[b.why] || copy.agents.asideWhy.other].filter(Boolean).join(", "), " · ", h("time", null, ago(b.at)))),
    h("span", { class: "row-action" }, btn(copy.agents.askAgain, () => askAgain(b), { size: "sm", busy: `again:${b.id}` })));

function asideFold() {
  const aside = asksAside();
  return aside.length
    ? disclosure({ id: "aside", open: store.asideOpen, label: copy.agents.setAside, count: aside.length, onToggle: () => { store.asideOpen = !store.asideOpen; changed(); } }, () =>
      h("div", { class: "list" }, aside.map(asideRow)))
    : null;
}

const asksList = () => h("div", { class: "asks-list" }, asks().map((a) => ask(a)), asideFold());

export const asksPane = () => h("div", { class: "asks-pane-inner", key: "asks" }, h("h2", { class: "title" }, copy.agents.askingCount(asks().length)), asksList());

/** In the list: one line. On a phone it opens in place; on a desk it is a row that brings the asks up beside it. */
function asksPart() {
  const all = asks();
  if (!all.length) { // nothing is asking: only what was set aside, as a fold of its own
    const aside = asideFold();
    return aside && h("section", { class: "section", key: "asks", flip: true }, aside);
  }
  const wide = wideScreen.matches;
  const open = !wide && store.asksOpen;
  const press = () => {
    if (wide) closeSession();
    else { store.asksOpen = !store.asksOpen; changed(); }
  };
  return h("section", { class: "section asks disclosure", key: "asks", flip: true, "data-open": open },
    h("button", { class: "disclosure-head asks-head", type: "button", "aria-expanded": wide ? null : String(open), "aria-current": wide && asksBeside() ? "true" : null, onclick: press },
      h("span", null, copy.agents.asking), count(all.length, "quiet"), icon("chevron", { cls: "icon disclosure-chevron" })),
    h("p", { class: "asks-peek truncate", onclick: press }, oneLine(all[0])), // the button above says it opens; this is only a bigger place to press
    wide ? null : h("div", { class: "disclosure-body", inert: !open }, h("div", { class: "asks-list", ref: foldAt })));
}

// ---- the sessions --------------------------------------------------------------------------------------------------

const cutOffWord = () => stateWord(copy.agents.cutOff, "negative", "alert");

/** Only an unusual state gets a word. Working shows its bars; quiet is simply dim. Cut off is said after what else it is. */
export const stateOf = (s, st = sessionState(s)) => [stateMark(st), isCutOff(s) && st !== "cutOff" ? cutOffWord() : null];

function stateMark(st) {
  switch (st) {
    case "asking": return stateWord(copy.agents.asking, "", "asking");
    case "stalled": return stateWord(copy.agents.stalled, "warning");
    case "paused": return stateWord(copy.agents.paused, "quiet", "paused");
    case "signedOut": return stateWord(copy.agents.signedOut, "negative", "signedout");
    case "cutOff": return cutOffWord();
    case "limit": return stateWord(copy.agents.limit, "quiet", "cross");
    case "working": return workingBars();
    default: return null;
  }
}

/** The same in words alone: "Working, Cut off". */
export const stateWords = (s, st, between = ", ") => [copy.agents[st], isCutOff(s) && st !== "cutOff" ? copy.agents.cutOff : ""].filter(Boolean).join(between);

function sessionRow(s) {
  const st = sessionState(s);
  const mac = otherMac(s);
  const open = store.session === s.name && wideScreen.matches;
  return h("button", { class: "row session", type: "button", key: s.name, flip: true, "data-state": st, "aria-current": open ? "true" : null, "aria-label": copy.agents.rowLabel(s.name, stateWords(s, st), sessionLine(s)), onclick: () => openSession(s.name) },
    crew(s, { asking: st === "asking", cls: "crew row-lead" }),
    h("span", { class: "row-body" },
      h("span", { class: "row-title" }, h("span", { class: "truncate" }, s.name), h("time", { class: "row-meta" }, ago(s.last_active_at || s.started_at))),
      h("span", { class: "row-line" }, stateOf(s, st), h("span", { class: "truncate" }, [mac ? copy.agents.onMac(mac) : "", pickedUp(s) && !["limit", "signedOut", "cutOff"].includes(st) ? copy.agents.pickedUp : sessionLine(s) || copy.agents.ready].filter(Boolean).join(" · ")))));
}

const isOpen = (i) => wideScreen.matches && i.session.name === store.session;

function project(g, { unfold = false, first = false } = {}) {
  const open = unfold || store.quietOpen.has(g.id);
  const shown = open ? g.quiet : g.quiet.filter(isOpen); // the one he is reading beside the list stays in it
  const quiet = g.quiet.length - (open ? 0 : shown.length);
  return section({ id: `p:${g.id}`, label: g.name, n: g.all.length, gap: first ? "" : "group" },
    h("div", { class: "list", "data-lead": true },
      g.active.map((i) => sessionRow(i.session)),
      shown.map((i) => sessionRow(i.session)),
      quiet && !unfold
        ? h("button", { class: "row-more", type: "button", key: "more", flip: true, "aria-expanded": String(open), onclick: () => { if (!store.quietOpen.delete(g.id)) store.quietOpen.add(g.id); changed(); } },
          open ? copy.agents.hideQuiet : copy.agents.moreQuiet(quiet))
        : null));
}

async function reopen(p) {
  await during(`reopen:${p.name}`, async () => {
    try {
      const r = await post(`/api/sessions/${encodeURIComponent(p.name)}/reopen`);
      say(copy.agents.reopened(r?.name || p.name));
      await refresh();
    } catch (e) {
      say(explain(e, copy.agents.reopenFailed), "negative");
    }
  });
}

const parkedRow = (p) =>
  h("div", { class: "row", key: p.name, flip: true, "data-state": "quiet" },
    crew({ ...p, is_quiet: true }, { cls: "crew row-lead" }),
    h("span", { class: "row-body" }, h("span", { class: "row-title" }, h("span", { class: "truncate" }, p.name)), h("span", { class: "row-line" }, copy.agents.parkedLine(resolveSessionApp(p).name, ago(p.parked_at)))),
    h("span", { class: "row-action" }, btn(copy.agents.reopen, () => reopen(p), { size: "sm", busy: `reopen:${p.name}` })));

export function agentsView() {
  if (!store.state) return unready(copy.nav.agents, { lead: true });
  const all = sessions();
  const head = pageHead(copy.nav.agents, iconBtn("plus", copy.agents.newSession, () => openSheet({ type: "start" })));
  if (!all.length) {
    return h("div", { class: "page", key: "page" }, head, pageIntro({ title: copy.agents.none, line: copy.agents.noneLine, cta: btn(copy.agents.newSession, () => openSheet({ type: "start" }), { kind: "solid", mark: "plus" }) }), asksPart(), parkedPart());
  }
  const are = (...states) => all.filter((s) => states.includes(sessionState(s))).length;
  const stalled = are("stalled");
  const limit = are("limit");
  const signedOut = are("signedOut");
  const cutOff = all.filter(isCutOff).length;
  const q = store.search.trim();
  const { groups, leadGroups: busy, quietGroups: asleep } = projectGroups(q);
  const reading = store.restOpen ? null : asleep.find((g) => g.quiet.some(isOpen));
  const leadGroups = reading ? [...busy, reading] : busy;
  const quietGroups = asleep.filter((g) => g !== reading);
  return h("div", { class: "page", key: "page" },
    head,
    pageIntro({ title: copy.agents.statement(are("working"), are("quiet", "ready", "paused")), line: stalled || limit || signedOut || cutOff ? copy.agents.stuck(stalled, limit, signedOut, cutOff) : null }),
    q ? null : asksPart(),
    field({
        cls: "find", key: "find", icon: "search", type: "search", value: store.search, placeholder: copy.agents.find, enterkeyhint: "search",
        oninput: (v) => { store.search = v; changed(); },
        action: q ? iconBtn("close", copy.common.clear, () => { store.search = ""; changed(); }, { cls: "field-action", size: "sm" }) : null,
      }),
    q
      ? groups.length ? groups.map((g, i) => project(g, { unfold: true, first: !i })) : h("p", { class: "section ink-2", key: "nothing" }, copy.agents.noMatch(q))
      : [
        leadGroups.map((g, i) => project(g, { first: !i })),
        quietGroups.length || parked().length ? h("section", { class: "section", "data-gap": "group", key: "folds", flip: true }, quietGroups.length
          ? disclosure({ id: "rest", open: store.restOpen, label: copy.agents.quietProjects, count: quietGroups.length, onToggle: () => { store.restOpen = !store.restOpen; changed(); } }, () => quietGroups.map((g, i) => project(g, { unfold: true, first: !i })))
          : null,
        parkedPart()) : null,
      ]);
}

function parkedPart() {
  const list = parked();
  return list.length
    ? disclosure({ id: "parked", open: store.parkedOpen, label: copy.agents.parked, count: list.length, onToggle: () => { store.parkedOpen = !store.parkedOpen; changed(); } }, () => h("div", { class: "list", "data-lead": true }, list.map(parkedRow)))
    : null;
}
