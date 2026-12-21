/**
 * A session's transcript as a person would tell it: what he said, what other sessions told it, what it said back,
 * and how many steps it took to say it. The Mac sends raw turns, where a message from another session and a reminder
 * from the tool itself both look like the user speaking.
 */

import { copy } from "../copy.js";

const REMINDER = /<(system-reminder|task-notification|command-[a-z]+|local-command-[a-z]+)[^>]*>[\s\S]*?<\/\1[^>]*>/g;
const FROM = /\[(?:Message|Fleet interrupt) from ([\w.-]+)[^\]]*\]:?\s*/;
// Claude Code puts this around whatever reaches it over its own socket. What he writes in the Deck comes that way too,
// but so may anything else on the Mac, and Fleet puts a name only on what another session sent through it.
const ENVELOPE = /Another Claude session sent a message(?: while you were working)?:\s*/;
const TAIL = /(?:\n+This came from another Claude session|<\/system-reminder)[\s\S]*$/; // delivery notes for the session, not for reading

/** How the Mac hands a session his answer to what it asked: the question's id and title before it, its references after. */
const ANSWER = /^\[Brief (\S+) answered(?:: "[\s\S]*?")?\]\s*/;
const REFS = /(?:\n\s*Refs: |\s+Refs: (?=\S*\/))[^\n]*$/; // some terminals join the lines
const STOPPED = /^\s*\[Request interrupted by user(?: for tool use)?\]\s*$/;
const flat = (text) => String(text || "").replace(/\s+/g, " ").trim(); // a terminal may break the lines elsewhere

/**
 * Who a "user" turn is really from, and its words. Null when it was only machinery. Typed into the session it is his;
 * delivered to it without a name it is nobody's (`from` "other", no `who`) until a record says it was him.
 */
export function whoSaid(raw) {
  const text = String(raw || "").replace(/\r\n?/g, "\n");
  const other = text.match(FROM);
  const sent = other || text.match(ENVELOPE);
  const words = (sent ? text.slice(sent.index + sent[0].length).replace(TAIL, "") : text.replace(REMINDER, "")).trim();
  if (!words || (!other && (/^<[a-z-]+>/.test(words) || words === "Tool loaded."))) return null;
  const who = other?.[1] || "";
  const brief = words.match(ANSWER)?.[1];
  if (brief) return { from: "other", who, text: words.replace(ANSWER, "").replace(REFS, "").trim(), brief };
  return { from: sent ? "other" : "you", who, text: words };
}

/** An answer as the Mac puts it together from the choice he took and what he wrote beside it. */
export const answerWords = (choice, words) => (choice && words && choice.toLowerCase() !== words.toLowerCase() ? `${choice} — ${words}` : words || choice);

/**
 * Is this the answer he gave? The Mac's record of the question says who settled it, and with what. A session that
 * settles one itself is put down as the owner too, but without an answer.
 */
function heAnswered(brief, text) {
  if (brief?.status !== "resolved" || brief.resolved_by !== "owner") return false;
  const gave = answerWords(flat(brief.chosen_option), flat(brief.answer));
  return Boolean(gave) && gave === flat(text);
}

const EARLY = 2 * 60000; // the phone's clock and the Mac's may differ
const LATE = 15 * 60000; // a session at work hears it when its step ends, and a step can take ten minutes

/**
 * Is this something he sent from here? The Mac keeps no record of that, so the Deck does (`sent`: { text, at, brief }).
 * Each entry vouches for one message: the first with its words, to the same question if it was one, from about when he
 * sent it. Anything else stays without a name, for a false "you" is worse than none.
 */
function heWrote(sent, text, ts, brief = "") {
  const at = Date.parse(ts);
  const same = (sent || []).filter((m) => (m.brief || "") === brief && flat(m.text) === flat(text));
  const hit = same.find((m) => m.ts && m.ts === ts) || same.find((m) => !m.ts && at > m.at - EARLY && at < m.at + LATE);
  if (hit) hit.ts = ts;
  return Boolean(hit);
}

/** Tells whether a message that came without a name is on record as his: `sent` is the Deck's record, `briefById` the Mac's. */
export const onRecord = (sent, briefById) => (text, ts, brief) => heWrote(sent, text, ts, brief) || Boolean(brief && heAnswered(briefById(brief), text));

const LATEST = 3; // of a long run, so many steps stay in sight
const FEW = 4; // and so many are shown whole

/** A run of steps: what folds away, and what shows. One that is still running is never folded, and stands last. */
export function foldSteps(steps) {
  if (steps.length <= FEW) return { early: [], shown: steps };
  const late = steps.slice(-LATEST);
  const rest = steps.slice(0, -LATEST);
  const runs = (s) => s.state === "running";
  return { early: rest.filter((s) => !runs(s)), shown: [...late.filter((s) => !runs(s)), ...rest.filter(runs), ...late.filter(runs)] };
}

/** A message that files came with: their names, then his words, if he wrote any. */
const withNames = (text, files) => [(files || []).map((f) => `\`${f.name}\``).join(" "), text].filter(Boolean).join("\n\n");

const COMMAND = /^(bash|shell|exec|exec_command|run_command)$/i;
// Codex writes a small program for most of what it does. The Mac finds the command in it when there is just one; otherwise what it sends is the code.
const CODE = /^(const|let|var)\s|^(for|if|while)\s*\(|^\w+\(|^\/\/|\bawait\b|=>|\btools\.\w+\(/;

/** One step in a line: what the session itself called it, or a command as the Mac sums it up, or which tool it took and on what. */
export function stepLine(t) {
  const summary = COMMAND.test(t.name) ? String(t.summary || "") : "";
  if (t.description) return t.description;
  if (CODE.test(summary.replace(/^Run: /, ""))) return copy.session.script;
  return summary || (t.detail === undefined && t.label) || copy.session.step(t.name, t.detail);
}

/** What went into a step, to be read: a command as it was typed, otherwise each thing under its name. One that was cut short stays as it came. */
export function plainInput(text) {
  let all;
  try {
    all = JSON.parse(text);
  } catch {
    return String(text || "");
  }
  if (!all || typeof all !== "object" || Array.isArray(all)) return String(text);
  const command = all.command ?? all.cmd ?? all.CommandLine;
  if (typeof command === "string") return command;
  return Object.entries(all).map(([name, v]) => (typeof v === "string" && v.includes("\n") ? `${name}:\n${v}` : `${name}: ${typeof v === "string" ? v : JSON.stringify(v)}`)).join("\n");
}

/** How a long message begins, without its marks: whole words, and "…" where it goes on. */
export function firstWords(text, most = 80) {
  const bare = flat(String(text || "").replace(/```[^\n]*\n?/g, " ").replace(/^\s*(?:#{1,6}|[-*+>]|\d+[.)])\s+/gm, "").replace(/\[([^\]]+)\]\([^)\s]+\)/g, "$1").replace(/(\*\*|__|~~|`)/g, ""));
  if (bare.length <= most) return bare;
  const space = bare.lastIndexOf(" ", most);
  return `${bare.slice(0, space > most * 0.6 ? space : most).replace(/[\s,;:.–—-]+$/, "")}…`;
}

/**
 * The Mac's items as he reads them: turns, and the runs of steps between them. `isHis` (see `onRecord`) speaks for a
 * message that nobody's name is on; without it that stays without a name.
 * That a turn was stopped is a note: the Mac doesn't say by whom.
 *
 * { kind: "said", id, from: "you" | "session" | "other", who, text, at, … }   { kind: "steps", id, steps }   { kind: "note", id, text, at }
 */
export function readTranscript(items, isHis = () => false) {
  const out = [];
  // It speaks again only when a step has ended. One that still says it runs had an end the Mac couldn't read.
  const spoke = (items || []).findLastIndex((m) => m.kind === "text" && m.role === "agent");
  for (const [i, it] of (items || []).entries()) {
    const m = it.kind === "tool" && it.state === "running" && i < spoke ? { ...it, state: "done", cut: true } : it;
    const id = m.stood || m.id; // what stood here for it until the Mac had it
    if (m.kind === "tool") {
      const run = out.at(-1);
      if (run?.kind === "steps") run.steps.push(m);
      else out.push({ kind: "steps", id: `run:${id}`, steps: [m] });
      continue;
    }
    if (m.role === "agent") {
      if (String(m.text || "").trim()) out.push({ kind: "said", id, from: "session", text: m.text.trim(), at: m.at });
      continue;
    }
    if (STOPPED.test(m.text)) {
      out.push({ kind: "note", id, text: copy.session.interrupted, at: m.at });
      continue;
    }
    const { brief, ...said } = whoSaid(m.text) || { text: "" };
    if (!said.text && !(m.role === "owner" && m.files?.length)) continue;
    said.who = m.from || said.who;
    const his = m.role === "owner" || (!said.who && isHis(said.text, m.at, brief));
    if (his) said.text = withNames(said.text, m.files);
    out.push({ kind: "said", id, ...said, from: his ? "you" : "other", at: m.at, ask: m.ask || brief, ...(m.as === undefined ? {} : { as: m.as }), ...(his && brief ? { answer: true } : {}), ...(m.waiting ? { waiting: true, sending: Boolean(m.sending), answer: Boolean(m.answer) } : {}) });
  }
  return out;
}

/**
 * A session's own line is what it said last, so it can be the turn right above it. Both are compared without their
 * marks: the line has lost its markdown.
 */
export function saidAlready(line, turns) {
  const bare = (text) => String(text || "").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
  const last = turns.findLast((m) => m.from === "session" && m.text);
  return Boolean(bare(line)) && ` ${bare(last?.text)} `.includes(` ${bare(line)} `);
}

/** How many of his messages hold these words. */
export const copiesOf = (chat, text) => chat.filter((m) => m.kind === "text" && m.role !== "agent" && flat(m.text).includes(flat(text))).length;

/**
 * Is what he sent in the Mac's transcript yet? Yes once there is one copy more than when he sent it. The phone's clock
 * and the Mac's can be seconds apart, so times only back that up, for when an older copy has left the transcript.
 */
export const hasArrived = (chat, m) =>
  copiesOf(chat, m.text) > m.before ||
  chat.some((c) => c.kind === "text" && c.role !== "agent" && (Date.parse(c.at) || m.sentAt) >= m.sentAt - 5000 && copiesOf([c], m.text));
