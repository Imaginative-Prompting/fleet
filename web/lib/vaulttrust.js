/**
 * Whether Vault takes this device's Face ID. Fleet's passkey lets him into the Deck; Vault decides for itself whose
 * answer it accepts, and is told on the Mac. Until the Mac has said, nothing is claimed either way.
 */
import { get, explain } from "./api.js";
import { vault, vaultRequests } from "./model.js";
import { changed, readPref, store } from "./store.js";
import { copy } from "/copy.js";
import { say } from "/parts/toast.js";

const AGAIN = 10000;
let asked = false;
let here = false; // he was looking at what it is for
let timer = 0;

const keys = () => store.vaultPasskeys || [];
/** The line goes into Terminal, so it is only ever made of what a passkey's ID and a host can be. */
const plain = (k) => /^[\w-]+$/.test(String(k?.id || "")) && /^[a-z0-9.-]+$/i.test(String(k?.host || ""));

/** Those Vault said it doesn't know. `trusted` unsaid is not a no. */
export const untrusted = () => keys().filter((k) => k.trusted === false);

/** This device's own: the one it last answered with, or the only one there is for this address. */
function mine() {
  const here = keys().filter((k) => k.host === location.hostname);
  return here.find((k) => k.id === readPref("fleet.passkey")) || (here.length === 1 ? here[0] : null);
}
/** The passkey he would answer with here, when Vault won't take it. */
export const needsTrust = () => (mine()?.trusted === false ? mine() : null);

export const trustKey = (id) => keys().find((k) => k.id === id);
export const trustLine = (k) => `~/.local/bin/vault passkey trust --from-fleet ${k.id} --rp-id ${k.host}`;

const matters = () => store.sheet?.type === "trust" || store.tab === "settings" || store.tab === "vault";

/** Forget what Vault said: there may be a new one. */
export function askAgain() {
  asked = false;
  clearTimeout(timer);
  timer = 0;
}

/** Asked once there is something to say it for, whenever he comes to it, and again while the answer is a no: he may be at the Mac just now. */
export async function followTrust() {
  const v = vault();
  if (matters() && !here) askAgain();
  here = matters();
  if (!v.available || document.hidden || !(matters() || vaultRequests().length)) return;
  if (asked && (timer || !untrusted().length)) return;
  asked = true;
  timer = setTimeout(() => { timer = 0; if (matters()) followTrust(); }, AGAIN);
  try {
    const d = await get("/api/vault/passkeys");
    const list = d?.known === true && Array.isArray(d.passkeys) ? d.passkeys.filter(plain) : null;
    if (JSON.stringify(list) === JSON.stringify(store.vaultPasskeys)) return;
    store.vaultPasskeys = list;
    if (store.sheet?.type === "trust" && trustKey(store.sheet.id)?.trusted) say(copy.vault.trusted); // and the sheet goes
    changed();
  } catch (e) {
    explain(e, ""); // an older Mac doesn't say
  }
}
document.addEventListener("visibilitychange", () => { askAgain(); if (store.state) followTrust(); });
