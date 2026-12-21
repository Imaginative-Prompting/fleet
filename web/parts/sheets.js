/** What goes on the sheet. Each returns { title, line, body, actions }, or null when its subject is gone. */
import * as demo from "/demo.js?v=1";
import { h } from "/lib/dom.js";
import { post, signVault, explain } from "/lib/api.js";
import { ago, bytes, countdown } from "/lib/format.js";
import { refresh } from "/lib/live.js";
import { allPicked, counted, deliveryFor, insidePicked, pick, pickAll, without } from "/lib/macfiles.js";
import { bestAccount, canRestart, deviceName, handOffTargets, hasRoom, isOwnerRestart, isRestarting, providerName, resolveSessionApp, sessionByName, sessions, sessionState, usableAccounts } from "/lib/model.js";
import { openSession } from "/lib/route.js";
import { readFolder, sendFiles } from "/lib/send.js";
import { changed, finePointer, now, store } from "/lib/store.js";
import { trustKey, trustLine } from "/lib/vaulttrust.js";
import { queueRow, tap } from "/views/onetap.js";
import { stateOf } from "/views/agents.js";
import { watchLanding } from "/views/session.js";
import { copy } from "/copy.js";
import { btn, crew, during, field, icon, picture } from "./bits.js";
import { closeSheet } from "./sheet.js";
import { say } from "./toast.js";

/** Vault's words exactly as signed, every character in order, a span for each of its own lines (the break stays in it). */
const signed = (text) =>
  h("p", { class: "signed", key: "signed" }, (text.match(/[^\n]*\n|[^\n]+$/g) || []).map((line, i) =>
    h("span", { class: "signed-line", key: i, "data-fact": /^\s*[•\-*]/.test(line) }, line)));

const big = { kind: "solid", size: "lg" };
const set = (patch) => { Object.assign(store.sheet, patch); changed(); };
/** Something went wrong: it is said on the sheet, where he is looking, and the sheet stays. */
const problem = (sheet) => (sheet.error ? h("p", { class: "sheet-error", key: "error", role: "alert", flip: true }, icon("warning", { cls: "state-mark" }), sheet.error) : null);

async function run(sheet, name, work, failed) {
  set({ error: "" });
  await during(name, async () => {
    try {
      await work();
    } catch (e) {
      const words = explain(e, failed);
      if (store.sheet === sheet) set({ error: words });
      else say(words, "negative");
    }
  });
}

const choice = ({ id, title, line, on, disabled = false, onpick, lead = null }) =>
  h("button", { class: "choice", type: "button", key: id, "aria-pressed": String(on), disabled, onclick: onpick },
    h("span", { class: "choice-title" }, lead, title), line ? h("span", { class: "choice-line" }, line) : null, h("span", { class: "choice-mark", "aria-hidden": "true" }, icon("check")));

// ---- One Tap: the others waiting -----------------------------------------------------------------------------------

function queue() {
  const all = tap.queue;
  if (!all.length) return null;
  return {
    title: copy.tap.waiting(all.length),
    body: h("div", { class: "list" }, all.map((r) => queueRow(r, { full: true, current: r.id === tap.id, onpick: (id) => { tap.pick(id); closeSheet(); } }))),
  };
}

// ---- Vault: the exact words Face ID signs --------------------------------------------------------------------------

async function sign(sheet) {
  const deny = sheet.action === "deny";
  await run(sheet, "sign", async () => {
    const proof = await signVault(sheet.challenge, sheet.action);
    const r = await post(`/api/vault/approvals/${encodeURIComponent(sheet.id)}/${deny ? "deny" : "approve"}`, { proof }, { askFaceId: false });
    const failed = !deny && r?.carried_out === false;
    set({ done: failed ? "failed" : sheet.action });
    store.vaultLastOutcome = { status: failed ? "failed" : deny ? "denied" : "done", message: r?.message || "", at: Date.now() };
    if (failed) say(copy.vault.notCarriedOut, "warning");
    setTimeout(() => {
      if (store.sheet === sheet) closeSheet();
      store.vaultDecidedIds.add(sheet.id); // the request folds away once the sheet is clear of it
      if (r?.vault && store.state) store.state.vault = r.vault;
      changed();
      refresh();
    }, document.documentElement.dataset.motion === "off" ? 0 : 520);
  }, deny ? copy.vault.denyFailed : copy.vault.approveFailed);
}

function vaultSheet(sheet) {
  const deny = sheet.action === "deny";
  const c = sheet.challenge;
  const over = c.expiresAt && Number(c.expiresAt) <= now();
  const macOnly = !deny && c.phoneOK === false;
  const button = sheet.done
    ? btn(sheet.done === "deny" ? copy.vault.denied : sheet.done === "failed" ? copy.vault.failed : copy.vault.approved, null, { ...big, mark: sheet.done === "approve" ? "check" : "cross", "data-state": "done" })
    : btn(deny ? copy.vault.denyFaceId : copy.vault.approveFaceId, () => sign(sheet), { ...big, kind: deny ? "danger" : "solid", mark: "faceid", busy: "sign", disabled: Boolean(over) });
  return {
    title: deny ? copy.vault.denyTitle : copy.vault.approveTitle,
    line: over ? copy.vault.ranOut : c.expiresAt ? [copy.vault.signsThis, " ", h("time", null, countdown(c.expiresAt)), copy.tap.left] : copy.vault.signsThis,
    body: [signed(String(c.summary || "").trim()), macOnly ? h("p", { class: "ink-2", key: "mac" }, copy.vault.onMac) : null, problem(sheet)],
    actions: macOnly ? [] : button,
    cancel: sheet.done ? false : undefined,
  };
}

/** He runs it on the Mac, and Vault asks him there: nothing here can trust a passkey, or asks to. */
function trust(sheet) {
  const k = trustKey(sheet.id);
  if (!k || k.trusted !== false) return null; // done, or the Mac no longer says
  const take = async () => {
    try {
      await navigator.clipboard.writeText(trustLine(k));
      say(copy.vault.trustCopied);
    } catch {
      set({ error: copy.vault.trustCopyFailed });
    }
  };
  return {
    title: copy.vault.trust,
    line: finePointer.matches ? copy.vault.trustLine : `${copy.vault.trustLine} ${copy.vault.trustOnMac}`,
    body: [h("p", { class: "signed key", key: "line" }, trustLine(k)), problem(sheet)], // whole: Vault asks him to check the ID against it
    actions: btn(copy.vault.trustCopy, take, big),
    cancel: copy.restart.close,
  };
}

// ---- Hand off ------------------------------------------------------------------------------------------------------

async function handOffNow(sheet, s, to) {
  await run(sheet, "handoff", async () => {
    // Codex and Antigravity can carry a session between their own accounts; Claude starts fresh from notes.
    if (s.cli !== "claude") {
      await post("/api/sessions/spawn", { name: s.name, cli: to.cli, account: to.id, migrate_from: s.name, cwd: s.cwd || demo.defaultSpawnCwd(store.state.workspaces, store.state), role: s.role || "worker" });
    } else {
      await post(`/api/sessions/${encodeURIComponent(s.name)}/handoff`, { account: to.id, cli: to.cli });
    }
    if (store.sheet === sheet) closeSheet();
    say(copy.handoff.done(to.name));
    await refresh();
  }, copy.handoff.failed);
}

function handoff(sheet) {
  const from = sheet.session ? [sessionByName(sheet.session)].filter(Boolean) : sessions().filter((s) => s.account === sheet.account);
  if (!from.length) return null;
  const s = from.find((x) => x.name === sheet.picked) || from[0];
  const targets = handOffTargets(s.cli, s.account); // the most room first
  const open = targets.filter(hasRoom);
  const to = open.find((a) => a.id === sheet.to) || open[0];
  return {
    title: from.length > 1 ? copy.handoff.title : copy.handoff.titleFor(s.name),
    line: !to ? copy.handoff.nowhere(providerName(s.cli)) : s.cli !== "claude" ? copy.handoff.keepsHistory : copy.handoff.startsFresh,
    body: [
      from.length > 1
        ? h("label", { class: "sheet-pick", key: "which" }, h("span", { class: "section-label" }, copy.handoff.which),
          h("span", { class: "picker" }, h("select", { value: s.name, onchange: (ev) => set({ picked: ev.target.value }) }, from.map((x) => h("option", { value: x.name, key: x.name }, x.name))), icon("down")))
        : null,
      targets.length ? h("div", { class: "choices", key: "to" }, targets.map((a) => choice({
        id: a.id, title: a.name, line: a.left === 0 ? copy.usage.nothingLeft : a.full ? copy.handoff.tooLittle(a.left) : a.left == null ? copy.usage.noReading : copy.usage.left(a.left), on: to?.id === a.id, disabled: !hasRoom(a), onpick: () => set({ to: a.id }),
      }))) : null,
      problem(sheet),
    ],
    actions: btn(to ? copy.handoff.go(to.name) : copy.handoff.goNowhere, () => handOffNow(sheet, s, to), { ...big, busy: "handoff", disabled: !to, ...(sheet.busy ? { "data-state": "busy" } : {}) }),
  };
}

// ---- Restart: a session that was cut off ---------------------------------------------------------------------------

const UNTIL_IDLE = 300; // seconds: as long as the Mac will wait

/** Why the Mac won't do it now. Its own sentence names processes and states; these say the same. */
function heldBy(d = {}) {
  if (d.state && d.state !== "idle") return copy.restart.inTurn;
  if (d.queue_len > 0) return copy.restart.hasMessages;
  if (d.human_typing || d.input_empty === false) return copy.restart.hasDraft;
  if (d.blocking_children?.length) return copy.restart.hasWork;
  return copy.restart.busy;
}

/** Why not at all, for now: someone was quicker, it is one the Mac wants his own go for, or it didn't come back. */
function refused(d = {}) {
  if (d.confirm_required) return copy.restart.yourGo;
  if (d.reason === "in_progress") return copy.restart.already;
  if (d.reason === "just_relaunched") return copy.restart.justDid(Math.max(1, Math.ceil(Number(d.detail?.cooldown_remaining_sec || 0) / 60)));
  if (d.reason === "keeper_unavailable") return copy.restart.noKeeper;
  if (d.reason === "missing_resume_id") return copy.restart.noConversation;
  if (d.reason === "chief_not_eligible") return copy.restart.notNow;
  if (d.reason === "liveness_proof_failed") return copy.restart.notBack;
  return "";
}

async function restartNow(sheet, s) {
  set({ later: "" }); // what held it a moment ago may be over
  await run(sheet, `restart:${s.name}`, async () => {
    try {
      await post(`/api/sessions/${encodeURIComponent(s.name)}/relaunch`, sheet.held ? { wait_idle: UNTIL_IDLE } : {});
    } catch (e) {
      // The answer can take half a minute, and a phone may lose it on the way. The restart goes on: the state tells.
      const lost = e.kind === "offline";
      const error = lost ? copy.restart.lostWord : refused(e.data);
      if (!error && !e.data?.busy) throw e;
      const busy = error ? "" : heldBy(e.data.detail);
      const queues = !isOwnerRestart(s); // the one he talks to himself is never queued: he presses again
      const later = busy && !queues ? `${busy} ${copy.restart.thenTry}` : "";
      if (store.sheet === sheet) set({ error, held: queues ? busy : "", later });
      else say(lost ? error : `${copy.restart.failed} ${error || later || busy}`, "warning");
      return;
    }
    if (store.sheet === sheet) closeSheet();
    say(copy.restart.done(s.name));
    await refresh();
  }, copy.restart.failed);
}

/**
 * Once it waits, or once it is under way, closing the sheet doesn't call it off, so the way out isn't called Cancel.
 * It stays while its own call is out, and for the one he talks to himself, who may be at work for a moment.
 */
function restart(sheet) {
  const s = sessionByName(sheet.session);
  const out = s && store.busy.has(`restart:${s.name}`);
  if (!s || !(canRestart(s) || out || (isOwnerRestart(s) && s.remote_node !== true))) return null;
  const going = out && isRestarting(s);
  const waits = Boolean(sheet.held) && out;
  return {
    title: copy.restart.titleFor(s.name),
    line: going ? copy.restart.going : sheet.held || sheet.later || copy.restart.line,
    body: problem(sheet),
    actions: btn(waits ? copy.restart.waiting : sheet.held ? copy.restart.whenIdle : copy.restart.go, () => restartNow(sheet, s), { ...big, busy: `restart:${s.name}` }),
    cancel: waits || going ? copy.restart.close : undefined,
  };
}

// ---- a new session -------------------------------------------------------------------------------------------------

function start(sheet) {
  const pool = usableAccounts();
  const to = pool.find((a) => a.id === sheet.account) || bestAccount(pool);
  const name = (sheet.name || "").trim();
  const taken = name && sessions().some((s) => s.name === name);
  const go = () => {
    if (!name || taken || !to) return;
    run(sheet, "start", async () => {
      await post("/api/sessions/spawn", { name, cli: to.cli, account: to.id, prompt: (sheet.prompt || "").trim(), cwd: demo.defaultSpawnCwd(store.state?.workspaces, store.state) });
      if (store.sheet === sheet) closeSheet();
      say(copy.agents.startedOne(name));
      await refresh();
    }, copy.agents.startFailed);
  };
  return {
    title: copy.agents.newSession,
    body: h("div", { class: "form" },
      h("div", { class: "form-row", key: "name" }, h("span", { class: "section-label" }, copy.agents.nameLabel),
        field({ value: sheet.name || "", label: copy.agents.nameLabel, placeholder: copy.agents.namePlaceholder, oninput: (v) => set({ name: v.replace(/\s+/g, "-") }), state: taken ? "error" : "", "data-autofocus": true }),
        taken ? h("p", { class: "form-note" }, copy.agents.nameTaken) : null),
      h("div", { class: "form-row", key: "task" }, h("span", { class: "section-label" }, copy.agents.taskLabel),
        field({ multiline: true, value: sheet.prompt || "", label: copy.agents.taskLabel, placeholder: copy.agents.taskPlaceholder, rows: "3", oninput: (v) => set({ prompt: v }) })),
      h("div", { class: "form-row", key: "account" }, h("span", { class: "section-label" }, copy.agents.accountLabel),
        pool.length
          ? h("label", { class: "picker" }, h("select", { "aria-label": copy.agents.accountLabel, value: to?.id || "", onchange: (ev) => set({ account: ev.target.value }) }, pool.map((a) => h("option", { value: a.id, key: a.id, disabled: a.left === 0 }, copy.usage.accountLeft(a.name, a.left)))), icon("down"))
          : h("p", { class: "ink-2" }, copy.agents.noAccount)),
      problem(sheet)),
    actions: btn(copy.agents.startOne, go, { ...big, busy: "start", disabled: !name || Boolean(taken) || !to }),
  };
}

// ---- files on the Mac, sent as his own message ---------------------------------------------------------------------

/** Opens a folder in the sheet. The one he is in stays until the next is there; what he picked stays through all of them. */
async function enter(sheet, path) {
  const turn = (sheet.turn = (sheet.turn || 0) + 1);
  sheet.wanted = path;
  const here = () => store.sheet === sheet && sheet.turn === turn;
  try {
    const folder = await readFolder(path, sheet.session);
    if (!here()) return;
    if (sheet.folder?.path !== folder.path) document.querySelector(".sheet-body")?.scrollTo(0, 0);
    set({ folder, told: "", lost: false, error: sheet.lost ? "" : sheet.error });
  } catch (e) {
    if (here()) set({ lost: true, error: explain(e, copy.files.loadFailed) });
  }
}

async function sendPicked(sheet, s, way) {
  set({ error: "", lost: false });
  await during("files", async () => {
    try {
      const r = await sendFiles(s.name, sheet.picked, (sheet.text || "").trim(), way);
      if (store.sheet === sheet) closeSheet();
      say(r.queued ? copy.files.queued(s.name, r.sent) : copy.files.sent(s.name, r.sent));
      watchLanding(s.name);
    } catch (e) {
      const { reason, changed: moved = [] } = e.data || {};
      const told = e.data?.delivery || "";
      const said = { file_changed: copy.files.changed, seat_waiting: copy.files.waiting(s.name), seat_busy: e.data?.why === "draft" ? copy.files.draft(s.name) : copy.files.busy(s.name), too_many_files: copy.files.tooMany(e.data?.max), text_too_long: copy.files.tooLong(e.data?.max || 0), resume_failed: copy.files.parked(s.name), resume_model_check_failed: copy.files.parked(s.name), delivery_changed: told === "resume" ? copy.files.nowResumes(s.name) : copy.files.nowSends(s.name) };
      const words = said[reason] || (e.kind === "offline" ? copy.files.lost : explain(e, copy.files.failed));
      if (e.data?.parked && store.sheet === sheet) closeSheet(); // there is nobody left to send them to
      if (store.sheet !== sheet) return say(words, "negative");
      set({ error: words, told, folder: told && sheet.folder ? { ...sheet.folder, delivery_images: told } : sheet.folder, picked: without(sheet.picked, moved) });
      if (reason === "file_changed") enter(sheet, sheet.folder.path);
    }
  });
}

const tick = () => h("span", { class: "choice-mark", "aria-hidden": "true" }, icon("check"));
const ending = (name) => (/\.([a-z0-9]{1,4})$/i.exec(name)?.[1] || "").toUpperCase();

function fileRow(sheet, e) {
  const along = insidePicked(sheet.picked, e);
  const on = along || sheet.picked.has(e.path);
  const toggle = () => set({ picked: pick(sheet.picked, e), told: "" });
  const at = ago(Number(e.mtime_ns) / 1e9);
  const about = (what) => h("span", { class: "row-body" }, h("span", { class: "row-title" }, h("span", { class: "clamp-3" }, e.name)), h("span", { class: "row-line" }, [what, at].filter(Boolean).join(" · ")));
  if (e.kind === "dir") {
    return h("div", { class: "row", key: e.path },
      h("button", { class: "row-open", type: "button", "aria-label": copy.files.openFolder(e.name), onclick: () => enter(sheet, e.path) },
        h("span", { class: "row-lead", "data-tile": "ending" }, icon("chevron")), about(copy.files.folder)),
      h("button", { class: "row-pick", type: "button", "aria-label": copy.files.pickFolder(e.name), "aria-pressed": String(on), disabled: along, onclick: toggle }, tick()));
  }
  return h("button", { class: "row", type: "button", key: e.path, "aria-pressed": String(on), disabled: along, onclick: toggle },
    h("span", { class: "row-lead", "data-tile": e.thumb ? "picture" : "ending" }, e.thumb ? picture(e.thumb) : ending(e.name)), about(bytes(e.size)), tick());
}

function files(sheet) {
  const s = sessionByName(sheet.session);
  if (!s) return null;
  sheet.picked ||= new Map();
  if (sheet.wanted === undefined) enter(sheet, "");
  const { folder, picked } = sheet;
  const entries = folder?.entries || [];
  const here = entries.filter((e) => e.kind !== "dir");
  const n = counted(picked);
  const way = sheet.told || deliveryFor(picked, folder);
  const { max_files: most = Infinity, max_text_chars: longest = Infinity } = folder?.limits || {};
  const over = n.files > most ? copy.files.tooMany(most) : (sheet.text || "").length > longest ? copy.files.tooLong(longest) : "";
  const elsewhere = [...picked.keys()].filter((p) => !entries.some((e) => e.path === p)).length;
  const inside = here.length > 0 && insidePicked(picked, here[0]);
  const bone = (i) => h("div", { class: "row", key: `bone${i}`, "aria-hidden": "true" }, h("span", { class: "row-lead" }), h("span", { class: "skel", vars: { "--w": ["52%", "68%", "44%"][i % 3] } }));
  const up = folder?.parent ? h("button", { class: "row", type: "button", key: "up", onclick: () => enter(sheet, folder.parent) }, h("span", { class: "row-lead" }, icon("back")), h("span", { class: "row-body" }, h("span", { class: "row-title" }, copy.files.up))) : null;
  const all = here.length > 1 ? h("button", { class: "row", type: "button", key: "all", "aria-pressed": String(inside || allPicked(picked, entries)), disabled: inside, onclick: () => set({ picked: pickAll(picked, entries), told: "" }) }, h("span", { class: "row-lead" }), h("span", { class: "row-body" }, h("span", { class: "row-title" }, copy.files.all(here.length))), tick()) : null;
  return {
    title: copy.files.titleFor(s.name),
    line: [folder?.name, folder?.truncated && copy.files.some(entries.length, folder.total), elsewhere && copy.files.elsewhere(elsewhere)].filter(Boolean).join(" · ") || "\u00a0",
    body: h("div", { class: "list", "data-lead": true, vars: { "--lead": "44px" } },
      folder?.is_default ? [all, up] : [up, all], // where he drops things, the first press is the one he came for
      folder ? entries.map((e) => fileRow(sheet, e)) : sheet.lost ? null : Array.from({ length: 7 }, (_, i) => bone(i)),
      folder && !entries.length ? h("p", { class: "row ink-2", key: "empty" }, copy.files.empty) : null),
    foot: [
      problem(sheet),
      sheet.lost ? btn(copy.files.again, () => enter(sheet, sheet.wanted), { size: "sm" }) : null,
      over ? h("p", { class: "ink-2", key: "over" }, over) : null,
      way === "resume" ? h("p", { class: "ink-2", key: "resumes" }, copy.files.resumeLine(s.name)) : null,
      field({ key: "words", multiline: true, value: sheet.text || "", label: copy.files.words, placeholder: copy.files.words, oninput: (v) => set({ text: v }) }),
    ],
    actions: btn(way === "resume" ? copy.files.resume(n.files, n.folders) : copy.files.send(n.files, n.folders), () => sendPicked(sheet, s, way), { ...big, mark: "faceid", busy: "files", disabled: !picked.size || Boolean(over) }),
  };
}

// ---- devices and the address ---------------------------------------------------------------------------------------

function device(sheet) {
  const d = sheet.device;
  const name = deviceName(d, copy.settings.newDevice);
  return {
    title: copy.signin.letIn(name),
    line: copy.signin.letInLine(d.os || copy.settings.aDevice),
    body: problem(sheet),
    actions: btn(copy.signin.allow, () => run(sheet, "device", async () => {
      await post("/api/devices/enroll", { stable_id: String(d.stable_id || d.id || ""), node_key: String(d.node_key || ""), label: name, os: d.os || "", ip: String(d.ip || "") });
      if (store.sheet === sheet) closeSheet();
      say(copy.signin.allowed(name));
      await refresh();
    }, copy.signin.allowFailed), { ...big, mark: "faceid", busy: "device" }),
    cancel: copy.signin.notNow,
  };
}

function removeDevice(sheet) {
  const d = sheet.device;
  return {
    title: copy.settings.removeTitle(deviceName(d, copy.settings.aDevice)),
    line: store.state.push ? `${copy.settings.removeLine} ${copy.settings.removeAlerts}` : copy.settings.removeLine,
    body: problem(sheet),
    actions: btn(copy.settings.remove, () => run(sheet, "remove", async () => {
      await post("/api/devices/revoke", { stable_id: String(d.stable_id || d.id || "") });
      if (store.sheet === sheet) closeSheet();
      say(copy.settings.removed(deviceName(d, copy.settings.aDevice)));
      await refresh();
    }, copy.settings.removeFailed), { kind: "danger", size: "lg", mark: "faceid", busy: "remove" }),
  };
}

const address = (sheet) => ({
  title: copy.signin.address,
  line: sheet.url ? copy.signin.addressLine : copy.signin.addressUnknown,
  actions: sheet.url ? h("a", { class: "btn", "data-kind": "solid", "data-size": "lg", href: sheet.url, rel: "noopener noreferrer" }, copy.tap.openThere, icon("external")) : [],
});

// ---- ⌘K ------------------------------------------------------------------------------------------------------------

function find(sheet) {
  const q = (sheet.query || "").trim().toLowerCase();
  const hits = sessions().filter((s) => !q || `${s.name} ${resolveSessionApp(s).name}`.toLowerCase().includes(q)).slice(0, 8);
  const at = Math.min(sheet.at || 0, Math.max(0, hits.length - 1));
  const open = (s) => { closeSheet(); openSession(s.name); };
  return {
    title: copy.agents.find,
    body: [
      field({
        icon: "search", type: "search", value: sheet.query || "", placeholder: copy.agents.find, "data-autofocus": true,
        oninput: (v) => set({ query: v, at: 0 }),
        onenter: () => hits[at] && open(hits[at]),
        onkeyup: (ev) => { if (ev.key === "ArrowDown") set({ at: Math.min(hits.length - 1, at + 1) }); if (ev.key === "ArrowUp") set({ at: Math.max(0, at - 1) }); },
      }),
      hits.length
        ? h("div", { class: "list", "data-lead": true, key: "hits" }, hits.map((s, i) =>
          h("button", { class: "row", type: "button", key: s.name, "aria-current": i === at ? "true" : null, onclick: () => open(s) },
            crew(s, { cls: "crew row-lead" }), h("span", { class: "row-body" }, h("span", { class: "row-title" }, s.name), h("span", { class: "row-line" }, stateOf(s, sessionState(s)), resolveSessionApp(s).name)))))
        : h("p", { class: "ink-2", key: "none" }, copy.agents.noMatch(sheet.query)),
    ],
  };
}

const KINDS = { queue, files, vault: vaultSheet, trust, handoff, restart, start, device, "remove-device": removeDevice, address, find };
export const sheetContents = (sheet) => KINDS[sheet.type]?.(sheet) || null;
