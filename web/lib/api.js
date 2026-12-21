/**
 * Talking to the Mac: JSON calls, the Face ID step, and one kind of error.
 *
 * Every failure is an ApiError with a `kind`, and the screen chooses its words from that (`explain`). The server's
 * own sentence is for the console: it names routes and internals.
 */
import * as demo from "/demo.js?v=1";
import { copy } from "/copy.js";
import { store, writePref } from "./store.js";

export class ApiError extends Error {
  constructor(kind, { status = 0, data = {}, detail = "" } = {}) {
    super(detail || kind);
    this.kind = kind; // offline | cancelled | insecure | address | setup | macOnly | ended | stale | noField | signedOut | unchecked | refused
    this.status = status;
    this.data = data;
  }
}

const SOON = 500; // ms

let onState = () => {};
let onWrongAddress = () => {};

export function connectApi(handlers) {
  onState = handlers.onState;
  onWrongAddress = handlers.onWrongAddress;
}

function kindOf(status, data) {
  if (status === 428) return data.passkey_rp_mismatch ? "address" : "cancelled";
  if (status === 403 && data.passkey_setup_required) return "setup";
  if (status === 403 && data.mac_only) return "macOnly";
  if (status === 401) return "signedOut";
  if (status === 503 && data.reason === "peer_check_unavailable") return "unchecked";
  if (status === 409) return data.reason === "no_text_field" ? "noField" : "stale";
  if (status === 410) return "ended";
  return "refused";
}

/**
 * post("/api/…", body) or get("/api/…"). A call that needs Face ID asks for it and repeats itself once.
 * `askFaceId: false` is for the calls that are the Face ID step. `quiet` keeps the wrong-address sheet closed for a view that shows that state in place (One Tap).
 * When Fleet couldn't check who is asking, it is asked once more by itself.
 * `limit` (ms) gives up on an answer that isn't coming: a live picture must never be an old one.
 */
async function call(method, url, body, { quiet = false, proof = "", askFaceId = true, headers = {}, limit = 0, again = false } = {}) {
  let res;
  let data = {};
  try {
    res = await fetch(url, {
      method,
      cache: "no-store",
      credentials: "same-origin",
      signal: limit ? AbortSignal.timeout(limit) : undefined,
      headers: {
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...headers,
        ...(proof ? { "X-Fleet-Passkey-Proof": proof } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await res.text();
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { error: text.slice(0, 200) };
    }
  } catch (e) {
    throw new ApiError("offline", { detail: String(e?.message || e) });
  }
  if (res.ok) {
    if (data?.state) onState(data.state);
    return data;
  }
  const kind = kindOf(res.status, data);
  if (kind === "address") {
    const err = new ApiError(kind, { status: res.status, data, detail: data.error });
    err.url = safeAddress(data.use_url);
    if (!quiet) onWrongAddress(err.url);
    throw err;
  }
  if (res.status === 428 && data.passkey_required && askFaceId) {
    const fresh = await proveItsYou(data.action || "high_impact", quiet);
    return call(method, url, body, { quiet, headers, limit, proof: fresh, askFaceId: false });
  }
  if (kind === "unchecked" && !again) { // it did nothing yet: once more, and only then is it worth a word
    await new Promise((ok) => setTimeout(ok, SOON));
    return call(method, url, body, { quiet, proof, askFaceId, headers, limit, again: true });
  }
  if (kind === "signedOut") location.reload(); // the Mac answers with the sign-in page
  throw new ApiError(kind, { status: res.status, data, detail: data.error });
}

export const get = (url, opts) => call("GET", url, undefined, opts);
export const post = (url, body = {}, opts = undefined) => call("POST", url, body, opts);

/** The plain sentence for a failure. `fallback` says what didn't happen and what to do. */
export function explain(err, fallback) {
  if (err?.detail || err?.message) console.warn("Fleet:", err.message);
  switch (err?.kind) {
    case "offline": return copy.errors.offline;
    case "unchecked": return copy.errors.unchecked;
    case "cancelled": return copy.errors.faceIdCancelled;
    case "insecure": return copy.errors.faceIdInsecure;
    case "setup": return copy.errors.faceIdSetup;
    case "macOnly": return copy.errors.macOnly;
    case "address": return copy.errors.address;
    default: return fallback;
  }
}

/** The address Face ID was set up at, opened at the same place in the Deck. Anything but http(s) is refused. */
function safeAddress(raw) {
  try {
    const u = new URL(String(raw || ""));
    if (u.protocol !== "https:" && u.protocol !== "http:") return "";
    if (u.pathname === "/") {
      u.pathname = location.pathname;
      if (!u.search) u.search = location.search;
    }
    return u.toString();
  } catch {
    return "";
  }
}

// ---- Face ID -------------------------------------------------------------------------------------------------------

function toBuffer(b64) {
  const s = String(b64).replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(s.padEnd(Math.ceil(s.length / 4) * 4, "=")), (c) => c.charCodeAt(0)).buffer;
}

function toBase64url(buf) {
  let s = "";
  for (const b of new Uint8Array(buf)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const keyList = (ids) => ids.filter(Boolean).map((id) => ({ type: "public-key", id: toBuffer(id) }));

/** Runs the system's Face ID prompt. Closing it, or letting it time out, is "cancelled", not a fault. */
async function prompt(kind, publicKey) {
  if (!window.PublicKeyCredential || !navigator.credentials?.[kind]) throw new ApiError("insecure");
  let cred;
  try {
    cred = await navigator.credentials[kind]({ publicKey });
  } catch (e) {
    throw new ApiError(e?.name === "SecurityError" ? "insecure" : "cancelled", { detail: String(e?.message || e) });
  }
  if (!cred) throw new ApiError("cancelled");
  writePref("fleet.passkey", cred.id || toBase64url(cred.rawId)); // which of his passkeys this device answers with
  return cred;
}

async function proveItsYou(action, quiet) {
  const { options: o } = await post("/api/webauthn/assert/options", { action }, { quiet, askFaceId: false });
  const simulated = await demo.trySimulatedPasskeyProof(o, (url, opts) => post(url, JSON.parse(opts.body), { askFaceId: false }), store.state);
  if (simulated.handled) return simulated.proof;
  const cred = await prompt("get", {
    challenge: toBuffer(o.challenge),
    rpId: o.rpId,
    timeout: o.timeout || 120000,
    userVerification: "required",
    allowCredentials: keyList((o.allowCredentials || []).map((c) => c.id)),
  });
  const r = cred.response;
  const { proof } = await post("/api/webauthn/assert/verify", {
    credential: {
      id: cred.id,
      rawId: toBase64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: toBase64url(r.clientDataJSON),
        authenticatorData: toBase64url(r.authenticatorData),
        signature: toBase64url(r.signature),
        userHandle: r.userHandle ? toBase64url(r.userHandle) : null,
      },
    },
  }, { quiet, askFaceId: false });
  return proof;
}

export async function addPasskey() {
  const { options: o } = await post("/api/webauthn/register/options");
  const cred = await prompt("create", {
    challenge: toBuffer(o.challenge),
    rp: o.rp,
    user: { ...o.user, id: toBuffer(o.user.id) },
    pubKeyCredParams: o.pubKeyCredParams,
    timeout: o.timeout || 120000,
    attestation: o.attestation || "none",
    excludeCredentials: keyList((o.excludeCredentials || []).map((c) => c.id)),
    authenticatorSelection: o.authenticatorSelection || { userVerification: "required", residentKey: "preferred" },
  });
  return post("/api/webauthn/register/verify", {
    label: /iPhone|iPad/i.test(navigator.userAgent) ? "iPhone Face ID" : "Mac Touch ID",
    credential: {
      id: cred.id,
      rawId: toBase64url(cred.rawId),
      type: cred.type,
      response: {
        clientDataJSON: toBase64url(cred.response.clientDataJSON),
        attestationObject: toBase64url(cred.response.attestationObject),
      },
    },
  });
}

/** Face ID signs Vault's own challenge, which covers the exact text on the sheet. */
export async function signVault(challenge, action) {
  const simulated = await demo.trySimulatedVaultSign(challenge, action, toBase64url, store.state);
  if (simulated.handled) return simulated.proof;
  const cred = await prompt("get", {
    challenge: toBuffer(challenge.challenge),
    rpId: challenge.rpId || location.hostname,
    timeout: 120000,
    userVerification: "required",
    allowCredentials: keyList(challenge.credentialIds || []),
  });
  return {
    version: 1,
    action: challenge.action || action,
    approvalId: challenge.id,
    summarySha256: challenge.summarySha256,
    nonce: challenge.nonce,
    credentialId: cred.id || toBase64url(cred.rawId),
    clientDataJSON: toBase64url(cred.response.clientDataJSON),
    authenticatorData: toBase64url(cred.response.authenticatorData),
    signature: toBase64url(cred.response.signature),
  };
}
