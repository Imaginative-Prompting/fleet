import { copy } from "/copy.js";

const REFUSED = ["refused", "refused (frozen)", "blocked", "rate-limited", "tripwire"];
const DENIED = ["denied", "touch-id-declined"];

/**
 * What went wrong in one line of Vault's log: "refused", "denied", "failed", or "" when nothing did. Vault writes many
 * ordinary results (first-use, started, exit 0, queued, a web status like 200), so only its own words for trouble
 * count, and a result we don't know is ordinary.
 */
export function vaultTrouble(result) {
  const r = String(result ?? "").trim();
  if (REFUSED.includes(r)) return "refused";
  if (DENIED.includes(r)) return "denied";
  const exit = /^exit (-?\d+)$/.exec(r);
  if (r === "failed" || (exit && Number(exit[1]) !== 0) || (/^\d+$/.test(r) && Number(r) >= 400)) return "failed";
  return "";
}

const ID = "(?:gr-[a-z0-9-]{4,}|ap-[0-9a-f]{6,})"; // a grant, a request. Only hex after ap-: ap-south-1 is a place

/**
 * Vault's words without its ids. A bracket that holds one goes whole, and so does "for" before one. A colon after one
 * stays, unless the sentence began with the id: "Refused a phone approve for ap-x: the text changed" still needs it.
 */
export const withoutIds = (text) =>
  String(text || "")
    .replace(new RegExp(`\\s*\\([^)]*\\b${ID}\\b[^)]*\\)`, "gi"), "")
    .replace(new RegExp(`^\\s*${ID}\\b:?`, "i"), "")
    .replace(new RegExp(`(?:\\s+for)?\\s+${ID}\\b`, "gi"), "")
    .replace(/\s+/g, " ")
    .trim();

const sameKeys = (a, b) => (a.keys || []).length === (b.keys || []).length && (a.keys || []).every((k) => (b.keys || []).includes(k));

/**
 * Vault writes up to three lines for one run: first-use, started, exit N. Here it is one row that says how it ended.
 * The two ends are matched over the whole list, newest first, because other sessions write in between. `id` is the
 * line that started it, so the row stays the same row when it ends. A push has a line for each key, so a first use is
 * left only for the keys that came to nothing. A command never outlives Vault: one that has no end when Vault stops or
 * starts again is over, and how it ended isn't known.
 */
export function oneRowPerRun(entries) {
  const rows = [];
  const ended = [];
  let over = false;
  for (const e of entries) {
    if (e.actor === "vault" && (e.action === "start" || e.action === "stop")) over = true;
    const row = { ...e, id: String(e.seq ?? `${e.ts}:${e.action}`) };
    const mine = (r) => r.actor === e.actor && r.action === e.action;
    if (e.result === "first-use") {
      row.keys = (e.keys || []).filter((k) => !rows.some((r) => mine(r) && (r.keys || []).includes(k)));
      if (!row.keys.length) continue;
    }
    if (e.action === "run" && e.result === "started") {
      const same = ended.filter((r) => mine(r) && sameKeys(r, e));
      const end = same.find((r) => String(r.detail || "").startsWith(String(e.detail || ""))) || same[0];
      if (end) {
        end.id = row.id;
        ended.splice(ended.indexOf(end), 1);
        continue;
      }
      if (over) row.result = "over";
    }
    if (e.action === "run" && /^exit -?\d+$/.test(e.result)) ended.push(row);
    rows.push(row);
  }
  return rows;
}

/** A notice, said calmly. Vault writes its states in capitals; a key's name may hold the same letters and stays as it is. */
export const noticeWords = (text) =>
  withoutIds(text)
    .replace(/(^|[^\w/.-])(UNFROZEN|FROZEN|OFF|ON)(?![\w/-])/g, (_, before, word) => before + word.toLowerCase())
    .replace(/\bby Fleet Deck\b/g, copy.vault.fromTheDeck);

const DELEGATE = / \(delegate(?:, agent mode)?\)$/i;

const WITHDREW = / \(withdrew\)$/i;

/** How one line of the log ended. Vault writes a session taking back its own request as a "deny" by "name (withdrew)". */
export const howItEnded = (e) => (e.action === "deny" && WITHDREW.test(e.actor) ? "withdrawn" : e.result);

/** Who did one line of the log. Vault names a delegate that answered for him by its bare name. */
export const whoDid = (e) => (/^delegate-(allowed|denied)$/.test(e.result) && e.actor ? copy.vault.forYou(whoDecided(String(e.actor).replace(DELEGATE, ""))) : whoDecided(e.actor));

/** Process numbers and the like are for Vault's own log, not for reading. */
export function whoDecided(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (/^outside-fleet(\[|$)/i.test(s)) return copy.vault.thisMac;
  const owner = /^owner(?:\s*\(([^,)]*),?\s*(Face ID|Touch ID)?\))?$/i.exec(s);
  if (owner) return owner[2] ? copy.vault.youWith(owner[2], /menu/i.test(owner[1]) ? copy.vault.yourMac : owner[1]) : copy.vault.you;
  if (/^phone \(/i.test(s)) return copy.vault.yourPhone;
  if (/^fleet deck$/i.test(s)) return copy.vault.theDeck;
  if (s === "vault") return copy.vault.vaultItself;
  if (/^service:./.test(s)) return copy.vault.job(s.slice(8));
  if (DELEGATE.test(s)) return copy.vault.forYou(s.replace(DELEGATE, ""));
  return s.replace(WITHDREW, "").replace(/\s*\[[^\]]*pid\s+\d+[^\]]*\]/gi, "").trim();
}
