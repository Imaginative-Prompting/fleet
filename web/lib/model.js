/**
 * What the Mac's snapshot means, worked out in one place: how much is left, who is asking, what a session is doing.
 * Views ask here and only decide how it looks.
 */
import * as demo from "/demo.js?v=1";
import { copy } from "/copy.js";
import { getCrewVisualState } from "/crew.js";
import { groupSessionsByProject, resolveSessionApp } from "/projects.js";
import { resetTime, span } from "./format.js";
import { now, store } from "./store.js";
import { noticeWords, whoDecided, withoutIds } from "./vaultlog.js";

const list = (x) => (Array.isArray(x) ? x : []);
const S = () => store.state || {};

// ---- usage ---------------------------------------------------------------------------------------------------------

export const LOW = 10; // percent left
export const GETTING_LOW = 20;

/** "low", "getting" or "": the one scale every number about usage is read on. */
export const usageLevel = (left) => (left == null ? "" : left <= LOW ? "low" : left <= GETTING_LOW ? "getting" : "");

const isNumber = (v) => v !== null && v !== undefined && Number.isFinite(Number(v));
const leftOf = (used) => (isNumber(used) ? Math.max(0, Math.min(100, Math.round(100 - Number(used)))) : null);

function resetText(at, text) {
  const t = at ? Date.parse(at) / 1000 : NaN;
  const said = Number.isFinite(t) ? (t > now() ? span(t - now()) : "") : String(text || "").replace(/^resets?\s+(in\s+)?/i, "");
  return said.replace(/(\d+[dh]) 0[hm]$/, "$1");
}

const FULL = 95; // percent used: the Mac hands nothing to an account at this or more of its five hours or its week

/** A Claude login ends at a set time. From two days before, he is told; in the last two hours the Mac starts nothing new on it. */
const SIGN_IN_SOON = 48 * 3600;
const TOO_LATE = 2 * 3600;

/** One account's windows, the tightest of them, and its plain name. */
function readAccount(a) {
  const endsIn = isNumber(a.login_expires_at) && a.login_expires_at > 0 ? a.login_expires_at - now() : null; // only a Claude login says
  const signedIn = a.logged_in !== false && !a.login_ended && (endsIn === null || endsIn > 0);
  const windows = [];
  if (isNumber(a.five_hour_pct)) windows.push({ id: "5h", name: copy.usage.fiveHours, left: leftOf(a.five_hour_pct), reset: resetText(a.five_hour_resets_at, a.five_hour_reset_text) });
  if (isNumber(a.seven_day_pct)) windows.push({ id: "7d", name: copy.usage.week, left: leftOf(a.seven_day_pct), reset: resetText(a.seven_day_resets_at, a.seven_day_reset_text) });
  for (const s of list(a.scoped_limits)) {
    if (isNumber(s.percent)) windows.push({ id: `m:${s.name}`, name: copy.usage.model(s.name), left: leftOf(s.percent), reset: resetText(s.resets_at, s.reset_text) });
  }
  const tightest = windows.reduce((w, x) => (!w || x.left < w.left ? x : w), null);
  return {
    id: a.id,
    cli: a.cli,
    name: accountName(a),
    on: a.enabled !== false,
    signedIn,
    endsIn: signedIn ? endsIn : null,
    endsSoon: signedIn && endsIn !== null && endsIn <= SIGN_IN_SOON,
    takesNew: signedIn && (endsIn === null || endsIn > TOO_LATE),
    windows,
    tightest,
    left: tightest ? tightest.left : null,
    full: a.rate_limited === true || a.five_hour_pct >= FULL || a.seven_day_pct >= FULL,
    sameLogin: list(a.shared_pool_with),
    level: usageLevel(tightest?.left),
    sessions: list(S().sessions).filter((s) => s.account === a.id).length,
  };
}

const PROVIDERS = [["claude", copy.common.claude], ["codex", copy.common.codex], ["agy", copy.common.antigravity]];
export const providerName = (cli) => PROVIDERS.find(([id]) => String(cli || "claude").startsWith(id))?.[1] || copy.common.claude;

export function accountName(a) {
  if (!a) return "";
  if (demo.isSingleAccountDemo(store.state)) return providerName(a.cli);
  return String(a.label || a.id || "").replace(/\s*\((primary|\d+x)\)/gi, "").trim() || providerName(a.cli);
}

export const accounts = () => list(S().accounts).map(readAccount);
export const accountById = (id) => accounts().find((a) => a.id === id) || null;

export const accountsByProvider = () => {
  const all = accounts();
  return PROVIDERS.map(([cli, name]) => ({ cli, name, accounts: all.filter((a) => a.cli === cli) })).filter((g) => g.accounts.length);
};

/** The signed-in account nearest its limit, or null when nothing is known yet. */
export const tightestAccount = (which = () => true) =>
  accounts().filter((a) => a.signedIn && a.on && a.left != null && which(a)).reduce((w, a) => (!w || a.left < w.left ? a : w), null);

/** Accounts a session could run on, most room first. One with nothing left is listed but never the default. */
export const usableAccounts = () => accounts().filter((a) => a.takesNew && a.on).sort((a, b) => (b.left ?? 50) - (a.left ?? 50));
export const bestAccount = (pool) => pool.find((a) => a.left !== 0) || null;

/** Where a session on this account can go, as the Mac will have it: another account of the same tool, signed in with another login. */
export const handOffTargets = (cli, account) => usableAccounts().filter((a) => a.cli === cli && a.id !== account && !a.sameLogin.includes(account));
export const hasRoom = (a) => a.left !== 0 && !a.full;

/** Is there anywhere at all? With no room there now, it is still offered, and the sheet says so. */
export const canHandOff = (cli, account) => Boolean(S().capabilities?.claude_handoff || demo.isDemoEnabled(store.state)) && handOffTargets(cli, account).length > 0;

// ---- sessions ------------------------------------------------------------------------------------------------------

export const sessions = () => list(S().sessions);
export const sessionByName = (name) => sessions().find((s) => s.name === name) || null;

/** Sessions with a question open for the owner, worked out once per snapshot. A notice asks nothing. */
const askersOf = new WeakMap();
function askers() {
  const st = S();
  if (!askersOf.has(st)) askersOf.set(st, new Set(asks().filter((a) => a.kind !== "notice").map((a) => a.from)));
  return askersOf.get(st);
}

/**
 * working | asking | stalled | limit | paused | signedOut | cutOff | quiet | ready
 * The row, its place in Asking and the conversation's head all read this. An open question makes a session "asking"
 * unless it has gone back to work: then it is working, and the question is still listed, because both are true.
 * Cut off, it stands in the open whatever else it is: with no other state to show, that is its state (`isCutOff`).
 */
export function sessionState(s) {
  if (s.paused) return "paused";
  if (s.limit) return "limit"; // the Mac calls it stalled too
  if (isSignedOut(s)) return "signedOut";
  const v = getCrewVisualState(s, false);
  if (v === "working") return "working";
  if (v === "attention" || askers().has(s.name)) return "asking";
  if (v === "stalled") return "stalled";
  if (isCutOff(s)) return "cutOff";
  return v === "sleeping" ? "quiet" : "ready";
}

const isSignedOut = (s) => Boolean(s.blocked_auth) || s.state === "blocked:auth";

/** It runs on without the Mac's leave to open files and keys, until it is started again. It can be at work meanwhile. */
export const isCutOff = (s) => s.orphaned === true && s.orphan?.access_lost !== false;
/**
 * Nothing holds its access any more, but the Mac has checked that it still has it. It isn't cut off: it keeps its state,
 * its words and its place in the list, and only its conversation says that a restart is due.
 */
export const isLoose = (s) => s.orphaned === true && s.orphan?.access_lost === false;
const isProtected = (s) => Boolean(s.orphan?.protected || s.no_auto_relaunch);
/**
 * The Mac says in `can_restart` whether the Deck may restart it now (an older Mac only inside `orphan`). Unsaid, a
 * protected one counts as refused. Another Mac's session is never restarted from here, whatever it says.
 */
const takesRestart = (s) => (s.remote_node === true ? !isProtected(s) : s.can_restart ?? s.orphan?.can_restart ?? !isProtected(s));
/** Fleet restarts it by itself, unless it was told to leave this one, or all of them, to him. The Mac says so when it knows. */
const byItself = (s) => s.orphan?.will_auto_relaunch ?? !(isProtected(s) || S().orphan_auto_relaunch === "report-only");
/** The one he talks to himself: he may restart it whenever it is idle, behind Face ID, and the Mac never queues that. */
export const isOwnerRestart = (s) => s.owner_restart === true;
/** A restart is under way: his own, or Fleet's. Until it is proven back, nothing offers another. */
export const isRestarting = (s) => s.orphan?.healing === true;
const retryIn = (s) => Math.max(0, Number(s.orphan?.retry_at || 0) - now());

/** Why it needs a restart, and who sees to it: for one that was cut off, and for one that still works. */
export function restartLine(s) {
  const o = s.orphan || {};
  const says = isCutOff(s) ? copy.agents.cutOffSays : copy.agents.looseSays;
  if (isRestarting(s)) return says.now;
  if (o.gave_up) return takesRestart(s) ? says.gaveUp : says.gaveUpOnMac;
  if (retryIn(s) > 0) return says.retry(Math.ceil(retryIn(s) / 60));
  if (o.will_auto_relaunch === true) return says.byItself;
  return !takesRestart(s) ? says.onMac : byItself(s) ? says.byItself : says.yours;
}
/** The row has one short line: while a restart is under way, or once Fleet's own have failed, that is the news. */
function cutOffShort(s) {
  if (isRestarting(s)) return copy.agents.restarting;
  if (s.orphan?.gave_up) return copy.agents.gaveUp;
  if (retryIn(s) > 0) return copy.agents.retrying(Math.ceil(retryIn(s) / 60));
  return restartLine(s);
}
const AWAY_MS = 60000; // longer than the Mac takes to stop it and start it again
/**
 * Between its old process and its new one, a session that is restarting isn't on the Mac's list for a few seconds, or is
 * there as no more than "restarting". It hasn't ended, so it stays as it was last seen. Not back within a minute, it is gone.
 */
export function keepRestarting(last, next) {
  const here = new Set(list(next.sessions).map((s) => s.name));
  const away = list(last?.sessions)
    .filter((s) => !here.has(s.name) && (isRestarting(s) || store.busy.has(`restart:${s.name}`)))
    .map((s) => ({ ...s, can_restart: false, orphan: { ...s.orphan, healing: true }, awaySince: s.awaySince ?? Date.now() }))
    .filter((s) => Date.now() - s.awaySince < AWAY_MS);
  const seen = new Map(list(last?.sessions).map((s) => [s.name, s]));
  const listed = list(next.sessions).map((s) => (s.state === "restarting" && seen.has(s.name) ? { ...seen.get(s.name), orphaned: s.orphaned, orphan: s.orphan, can_restart: false, awaySince: undefined } : s));
  return { ...next, sessions: [...listed, ...away] };
}
/** Only the Mac a session runs on can restart it: one that was cut off or is due a restart, or the one he talks to himself, when the Mac says it may. */
export const canRestart = (s) => (s.orphaned === true || isOwnerRestart(s)) && s.remote_node !== true && !isRestarting(s) && takesRestart(s);

/**
 * What it is doing. Signed out or cut off, the way back in. At its usage limit, when that ends, or else whose limit it is. Its own
 * last words would only say the state again.
 */
export const sessionLine = (s) => {
  const st = sessionState(s);
  if (st === "cutOff") return cutOffShort(s);
  if (isRestarting(s)) return copy.agents.restarting;
  if (st === "signedOut") return copy.agents.signedOutLine;
  if (!s.limit) return String(s.activity_summary || s.last_snippet || "").trim();
  const when = resetTime(s.limit);
  return when ? copy.agents.resets(when) : accountById(s.limit.account || s.account)?.name || providerName(s.cli);
};

/** The other Mac's name, only when there is more than one Mac to tell apart. */
export function otherMac(s) {
  const macs = list(S().nodes).filter((n) => n.online);
  const self = S().self_node;
  const elsewhere = s.remote_node === true || (s.node && self && s.node !== self);
  return macs.length > 1 && elsewhere ? String(s.node_label || "") : "";
}

export const pickedUp = (s) => Boolean(s.handoff_from);

export function projectGroups(query = "") {
  const q = query.trim().toLowerCase();
  const all = sessions();
  const hit = q
    ? all.filter((s) => `${s.name} ${resolveSessionApp(s).name} ${sessionLine(s)} ${s.account}`.toLowerCase().includes(q))
    : all;
  return groupSessionsByProject(hit, sessionState, list(S().demo?.story_sessions));
}

export const parked = () => list(S().parked);

// ---- asks ----------------------------------------------------------------------------------------------------------

const choicesOf = (b) => {
  const raw = list(b.choices).length ? b.choices : list(b.options).map((label) => ({ label }));
  return raw.map((c) => (typeof c === "string" ? { label: c } : c)).filter((c) => c?.label)
    .map((c) => ({ label: String(c.label), line: String(c.description || ""), image: String(c.image_url || "") }));
};

/** Everything a session is waiting on the owner for, newest first, in one shape. */
export function asks() {
  const out = [];
  for (const b of list(S().briefs)) {
    if (b.status !== "open" || b.stale) continue;
    out.push({
      id: b.id, kind: b.kind === "info" ? "notice" : b.kind === "blocker" ? "blocker" : "question",
      from: b.session, at: b.updated_at || b.created_at, question: String(b.title || ""), body: String(b.summary || ""), choices: choicesOf(b),
    });
  }
  for (const s of sessions()) {
    const q = s.pending_question;
    if (!q) continue;
    const qs = list(q.questions);
    const first = qs[0] || {};
    out.push({
      id: `q:${s.name}:${q.id || ""}`, kind: "cli", from: s.name, at: s.last_active_at,
      question: typeof q === "string" ? q : String(first.question || q.question || ""),
      body: qs.slice(1).map((x) => x.question).filter(Boolean).join("\n\n"),
      choices: choicesOf({ choices: first.options }),
    });
  }
  for (const p of list(S().proposals)) {
    if (p.status !== "pending") continue;
    out.push({ id: p.id, kind: "start", from: p.requested_by, at: p.created_at, question: String(p.reason || ""), body: "", choices: [], items: list(p.items) });
  }
  return out.sort((a, b) => Number(b.at || 0) - Number(a.at || 0));
}

/** Questions nobody is waiting on any more: the session or its project stopped. Newest first. */
/** The Mac's record of a question, open or settled. */
export const briefById = (id) => list(S().briefs).find((b) => b.id === id);

export const asksAside = () => {
  const aside = list(S().stale_briefs).concat(list(S().briefs).filter((b) => b.status === "superseded" && b.superseded_reason)).filter((b) => b.id);
  const when = (b) => Number(b.superseded_at || b.updated_at || b.created_at || 0);
  return [...new Map(aside.map((b) => [b.id, { id: b.id, from: b.session, question: String(b.title || ""), why: b.stale_reason || b.superseded_reason, at: when(b) }])).values()].sort((a, b) => b.at - a.at);
};

/** Which account a proposed session would start on: his pick, else the one asked for, else the one with most room. */
export function startAccount(proposalId, item) {
  const single = demo.isSingleAccountDemo(store.state);
  const cli = String(item.cli || "claude").toLowerCase();
  const pool = usableAccounts().filter((a) => single || a.cli === cli);
  const wanted = store.startOn[`${proposalId}:${item.name}`];
  const asked = pool.find((a) => a.id === (wanted || item.account));
  return { pool, account: asked && (wanted || asked.left !== 0) ? asked : bestAccount(pool) };
}

// ---- Vault ---------------------------------------------------------------------------------------------------------

export const vault = () => S().vault || {};

/** Grant ids mean nothing to a person; everything else in Vault's headline stays as Vault wrote it. */
const plain = (s) => withoutIds(String(s || "").split(/\r?\n/)[0]);

export const vaultRequests = () =>
  list(vault().approvals || vault().pending).filter((a) => a?.id && !store.vaultDecidedIds.has(a.id)).map((a) => ({
    id: a.id,
    headline: plain(a.headline || a.summary),
    who: whoDecided(a.requestedBy),
    at: a.createdAt,
    onPhone: a.phoneOK !== false,
  }));

export const vaultNotices = () => list(vault().alerts).filter((al) => al?.id && !store.vaultAckAlertIds.has(al.id)).map((al) => ({ ...al, text: noticeWords(al.text) })).reverse();

export const vaultDecided = () =>
  list(vault().history || vault().recent).map((d) => ({
    id: d.id,
    text: plain(d.headline || d.summary),
    who: whoDecided(d.decidedBy),
    at: d.decidedAt || d.createdAt,
    outcome: d.status === "denied" ? "denied" : d.status === "failed" ? "failed" : "approved",
  }));

export const isFrozen = () => Boolean(vault().frozen || vault().status?.frozen);
export const agentMode = () => vault().agent_mode || vault().status?.agentMode || { on: false };

/** Keys by project: the part of the name before the slash, which is how Vault files them. */
export function vaultKeys(query = "") {
  const q = query.trim().toLowerCase();
  const groups = new Map();
  for (const k of list(vault().keys)) {
    const name = String(k.name || "");
    if (!name || (q && !`${name} ${k.provider || ""} ${k.purpose || ""}`.toLowerCase().includes(q))) continue;
    const project = name.includes("/") ? name.split("/")[0] : String(k.project || "");
    if (!groups.has(project)) groups.set(project, []);
    groups.get(project).push({
      name, version: Number(k.version || 0), agents: Boolean(k.agentUse), purpose: String(k.purpose || ""),
      state: k.is_due ? "due" : Number(k.stale_deployments) > 0 ? "outOfDate" : "",
    });
  }
  return [...groups].sort((a, b) => a[0].localeCompare(b[0])).map(([project, keys]) => ({ project, keys: keys.sort((a, b) => a.name.localeCompare(b.name)) }));
}

// ---- One Tap -------------------------------------------------------------------------------------------------------

/** What the Mac wants him to know at once: Fleet's own restarts of a session failed, and it stopped trying. */
export const urgentAlerts = () => list(S().urgent_alerts).filter((a) => a?.id && a.seat && a.kind === "chief_self_heal_failed");

export const tapRequests = () => list(S().one_tap?.requests).filter((r) => r?.id && (!r.expires || Number(r.expires) > now()));

// ---- counts on the tabs --------------------------------------------------------------------------------------------

export const waitingCounts = () => ({
  vault: vaultRequests().length,
  onetap: tapRequests().length,
  agents: asks().length,
  usageLow: accounts().some((a) => a.signedIn && a.on && a.sessions && a.level === "low"),
  frozen: isFrozen(),
});

export { resolveSessionApp };

/** What to call a device. One without a name arrives labelled with its id, which nobody should have to read. */
export const deviceName = (d, or) => {
  const name = d.label || d.host_name;
  return name && name !== (d.stable_id || d.id) ? name : or;
};
