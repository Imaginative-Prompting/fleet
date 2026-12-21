/** Vault: is anything waiting on him. Its wording is a contract with the vault repo (REDESIGN.md, section 5). */
import { h } from "/lib/dom.js";
import { get, post, explain } from "/lib/api.js";
import { ago, agoWords } from "/lib/format.js";
import { refresh } from "/lib/live.js";
import { agentMode, isFrozen, vault, vaultDecided, vaultKeys, vaultNotices, vaultRequests } from "/lib/model.js";
import { changed, finePointer, saveAckedNotices, store, wideScreen } from "/lib/store.js";
import { needsTrust } from "/lib/vaulttrust.js";
import { howItEnded, oneRowPerRun, vaultTrouble, whoDid, withoutIds } from "/lib/vaultlog.js";
import { copy } from "/copy.js";
import { btn, during, field, iconBtn, num, section, stateWord, switchBtn } from "/parts/bits.js";
import { openSheet } from "/parts/sheet.js";
import { pageHead, pageIntro, unready } from "/parts/shell.js";
import { say } from "/parts/toast.js";

/** Ask Vault for the exact text Face ID will sign, then show it. */
export async function decide(id, action) {
  const key = needsTrust();
  if (key) return openSheet({ type: "trust", id: key.id }); // Vault wouldn't take the answer
  await during(`vault:${id}:${action}`, async () => {
    try {
      const { challenge } = await post(`/api/vault/approvals/${encodeURIComponent(id)}/challenge`, { action });
      if (!challenge) throw new Error("no challenge");
      if (action === "approve" && challenge.phoneOK === false) return say(copy.errors.macOnly, "warning");
      openSheet({ type: "vault", id, action, challenge });
    } catch (e) {
      say(explain(e, copy.vault.openFailed), "negative");
    }
  });
}

/** Off and freeze act at once. On and unfreeze come back as a request, which opens for Face ID. */
async function control(name, url, body, done) {
  await during(`vault:${name}`, async () => {
    try {
      const r = await post(url, body);
      const pending = r?.pending || r?.approval_id;
      if (pending) await decide(pending, "approve");
      else {
        await refresh();
        if (done) say(done);
      }
    } catch (e) {
      say(explain(e, copy.vault.controlFailed), "negative");
    }
  });
}

/** A key's full name reads as a thing of its own inside a sentence. */
const KEY = /([a-z0-9][\w.-]*\/[A-Z][A-Z0-9_]{2,})/g;
export const withKeys = (text) => String(text).split(KEY).map((part, i) => (i % 2 ? h("span", { class: "key", key: `k${i}` }, part) : part));

/** Said before he answers the first one, not after his Face ID was refused. */
const trustFirst = (key) =>
  h("div", { class: "request", key: "trust", flip: true },
    h("p", null, copy.vault.trustFirst(!finePointer.matches && !wideScreen.matches)),
    h("div", { class: "request-actions" }, btn(copy.vault.trust, () => openSheet({ type: "trust", id: key.id }))));

function request(r) {
  const here = !needsTrust();
  return h("article", { class: "request", key: r.id, flip: true },
    h("h2", { class: "request-head" }, withKeys(r.headline || copy.vault.aRequest)),
    h("p", { class: "request-line" }, copy.vault.askedBy(r.who), " ", h("span", null, agoWords(r.at))),
    r.onPhone ? null : h("p", { class: "request-line" }, copy.vault.onMac),
    !here ? null : h("div", { class: "request-actions" },
      r.onPhone ? btn(copy.vault.approve, () => decide(r.id, "approve"), { kind: "solid", mark: "faceid", busy: `vault:${r.id}:approve` }) : null,
      btn(copy.vault.deny, () => decide(r.id, "deny"), { kind: r.onPhone ? "quiet" : "", busy: `vault:${r.id}:deny` })));
}

function controls(frozen) {
  const mode = agentMode();
  const delegates = Object.keys(mode.delegates || {});
  const line = frozen ? copy.vault.agentModeFrozen : mode.on ? copy.vault.agentModeOn(mode.capPerHour, delegates) : copy.vault.agentModeOff;
  const flip = () => (mode.on
    ? control("mode", "/api/vault/agent-mode-off", {}, copy.vault.agentModeTurnedOff)
    : control("mode", "/api/vault/agent-mode-on", {}, ""));
  return section({ id: "controls", label: copy.vault.controls },
    h("div", { class: "list" },
      h("div", { class: "row", key: "mode" },
        h("span", { class: "row-body" }, h("span", { class: "row-title" }, copy.vault.agentMode), h("span", { class: "row-line row-wrap" }, line)),
        h("span", { class: "row-action" }, switchBtn(mode.on && !frozen, copy.vault.agentMode, flip, { busy: "vault:mode", disabled: frozen }))),
      h("div", { class: "row", key: "freeze" },
        h("span", { class: "row-body" }, h("span", { class: "row-title" }, copy.vault.freezeTitle), h("span", { class: "row-line row-wrap" }, frozen ? copy.vault.frozenRow : copy.vault.freezeLine)),
        h("span", { class: "row-action" }, frozen
          ? btn(copy.vault.unfreeze, () => control("freeze", "/api/vault/unfreeze", {}, ""), { size: "sm", mark: "faceid", busy: "vault:freeze" })
          : btn(copy.vault.freeze, () => control("freeze", "/api/vault/freeze", { reason: "Frozen from Fleet Deck" }, copy.vault.frozenNow), { size: "sm", mark: "snow", busy: "vault:freeze" })))));
}

const NEWEST = 3;

/** Things Vault did that he only needs to have seen: the newest few, and one button that clears them all. */
function notices() {
  const all = vaultNotices();
  if (!all.length) return null;
  const clear = () => {
    for (const a of all) store.vaultAckAlertIds.add(a.id);
    store.noticesOpen = false;
    saveAckedNotices();
    changed();
  };
  const earlier = all.length - NEWEST;
  return section({ id: "notices", label: copy.vault.notices, n: all.length, action: btn(copy.vault.clearNotices, clear, { kind: "ghost", size: "sm" }) },
    h("div", { class: "list" },
      (store.noticesOpen ? all : all.slice(0, NEWEST)).map((a) =>
        h("div", { class: "row", key: a.id, flip: true },
          h("span", { class: "row-body" }, h("span", { class: "row-text" }, withKeys(a.text)), a.at ? h("span", { class: "row-line" }, agoWords(a.at)) : null))),
      earlier > 0
        ? h("button", { class: "row-more", type: "button", key: "more", flip: true, vars: { "--lead": "calc(0px - var(--gap-item))" }, "aria-expanded": String(store.noticesOpen), onclick: () => { store.noticesOpen = !store.noticesOpen; changed(); } }, store.noticesOpen ? copy.vault.hideEarlier : copy.vault.earlierNotices(earlier))
        : null));
}

const OUTCOMES = { approved: [copy.vault.approved, "positive"], denied: [copy.vault.denied, "quiet", "cross"], failed: [copy.vault.failed, "negative"] };
const FEW = 5;

const showAll = (n) => n > FEW
  ? btn(store.auditAll ? copy.common.showLess : copy.vault.showAll(n), () => { store.auditAll = !store.auditAll; changed(); }, { kind: "ghost", size: "sm" })
  : null;

/** Vault's own log when it answers, under its own name. Otherwise what was decided, which is not the same thing. */
function record() {
  const entries = oneRowPerRun(store.audit?.entries || []);
  if (entries.length) {
    const ok = store.audit.verified?.ok;
    return section({ id: "record", label: copy.vault.auditLog, action: ok === true ? stateWord(copy.vault.verified, "positive") : ok === false ? stateWord(copy.vault.notVerified, "negative") : null },
      h("div", { class: "list" }, entries.slice(0, store.auditAll ? 50 : FEW).map((e) => {
        const { id } = e;
        const open = store.auditOpen.has(id);
        const trouble = vaultTrouble(e.result);
        const keys = (e.keys || []).join(", ");
        return h(e.detail ? "button" : "div", { class: "row", type: e.detail ? "button" : null, key: id, flip: true, "aria-expanded": e.detail ? String(open) : null, onclick: e.detail ? () => { if (!store.auditOpen.delete(id)) store.auditOpen.add(id); changed(); } : null },
          h("span", { class: "row-body" },
            h("span", { class: "row-title" }, copy.vault.action(e.action, howItEnded(e), trouble, Boolean(keys)), keys ? h("span", { class: "key" }, keys) : null),
            h("span", { class: "row-line" }, trouble ? stateWord(copy.vault[trouble], trouble === "failed" ? "negative" : "quiet", "cross") : null, h("span", { class: "truncate" }, [whoDid(e), e.destination && e.result !== "delegate-allowed" ? copy.vault.to(e.destination) : ""].filter(Boolean).join(" "))),
            open ? h("span", { class: "row-line row-wrap" }, withoutIds(e.detail)) : null),
          h("time", { class: "row-meta" }, ago(e.ts)));
      })),
      showAll(entries.length));
  }
  const decided = vaultDecided();
  if (!decided.length) return null;
  return section({ id: "record", label: copy.vault.decided },
    h("div", { class: "list" }, decided.slice(0, store.auditAll ? 50 : FEW).map((d) =>
      h("div", { class: "row", key: d.id, flip: true },
        h("span", { class: "row-body" }, h("span", { class: "row-text" }, withKeys(d.text)), h("span", { class: "row-line" }, stateWord(...OUTCOMES[d.outcome]), d.who ? h("span", { class: "truncate" }, copy.vault.by(d.who)) : null)),
        h("time", { class: "row-meta" }, ago(d.at))))),
    showAll(decided.length));
}

function keysPart() {
  const total = (vault().keys || []).length;
  const groups = vaultKeys(store.keySearch);
  const q = store.keySearch.trim();
  return h("div", { class: "vault-keys", key: "keys", flip: true },
    section({ id: "keys", label: copy.vault.keys, n: total },
      total > 6
        ? field({ icon: "search", type: "search", value: store.keySearch, placeholder: copy.vault.findKey, oninput: (v) => { store.keySearch = v; changed(); }, action: q ? iconBtn("close", copy.common.clear, () => { store.keySearch = ""; changed(); }, { cls: "field-action", size: "sm" }) : null })
        : null,
      !total ? h("p", { class: "ink-2" }, copy.vault.noKeys) : groups.length ? groups.map((g) =>
        h("div", { class: "key-group", key: g.project, flip: true },
          h("h3", { class: "key-project" }, g.project),
          h("div", { class: "list" }, g.keys.map((k) =>
            h("div", { class: "row", key: k.name, flip: true },
              h("span", { class: "row-body" },
                h("span", { class: "row-title" }, h("span", { class: "key" }, k.name)),
                h("span", { class: "row-line" }, k.state ? stateWord(copy.vault[k.state], "warning") : null, h("span", { class: "truncate" }, k.agents ? copy.vault.sessionsMayUse : copy.vault.asksEachTime))),
              k.version ? num(copy.vault.version(k.version), { class: "row-meta" }) : null))))) : h("p", { class: "ink-2" }, copy.vault.noKeyMatch(q))));
}

let auditFor = 0;
let away = true; // he hasn't been looking at Vault since the log was last asked for
document.addEventListener("visibilitychange", () => { away = true; });
/** The log is its own request: fetched when Vault is on screen, and again when its snapshot changes. */
export async function followVault() {
  const v = vault();
  if (store.tab !== "vault") away = true;
  if (store.tab !== "vault" || !v.available || v.installed === false) return;
  // Demo mode ships vault.audit synchronously on /api/state (hydrated in followFilm before FLEET_DEMO_READY).
  if (store.state?.demo?.enabled && Array.isArray(v.audit)) return;
  const stamp = Number(v.updated_at || 1) + (store.vaultLastOutcome ? 0.5 : 0);
  const whileAway = away && Boolean(store.audit);
  const demoOn = Boolean(store.state?.demo?.enabled);
  const wait = auditFor === stamp || (!away && !demoOn && Date.now() - followVault.at < 20000);
  away = false;
  if (auditFor && wait) return;
  auditFor = stamp;
  followVault.at = Date.now();
  try {
    const d = await get("/api/vault/audit?limit=50&verify=1");
    if (Array.isArray(d.entries)) {
      store.audit = { entries: d.entries, verified: d.verified || null };
      changed({ whileAway });
    }
  } catch (e) {
    explain(e, ""); // the page shows what was decided instead
  }
}
followVault.at = 0;

export function vaultView() {
  if (!store.state) return unready(copy.nav.vault);
  const v = vault();
  const head = pageHead(copy.nav.vault);
  if (v.installed === false) return h("div", { class: "page", key: "page" }, head, pageIntro({ title: copy.vault.notInstalled, line: copy.vault.notInstalledLine }));
  if (!v.available) return h("div", { class: "page", key: "page" }, head, pageIntro({ title: copy.vault.notRunning, line: copy.vault.notRunningLine }));
  const frozen = isFrozen();
  const list = vaultRequests();
  const intro = frozen
    ? { title: copy.vault.frozen, line: copy.vault.frozenLine }
    : list.length ? { title: copy.vault.waiting(list.length) } : { title: copy.vault.nothing, line: copy.vault.nothingLine };
  return h("div", { class: "page vault", key: "page", "data-layout": "two" },
    head,
    h("div", { key: "main" },
      pageIntro(intro),
      list.length ? h("div", { class: "requests", key: "requests", flip: true }, needsTrust() ? trustFirst(needsTrust()) : null, list.map(request)) : null,
      controls(frozen), notices(), record()),
    keysPart());
}
