/**
 * Fleet Deck Client Demo Module (`web/demo.js`)
 *
 * Single owner of ALL client-side `--demo` hooks so `app.js`, `crew.js`,
 * `projects.js`, and any future Fleet Deck redesign touch demo mode only
 * through one import and named calls.
 *
 * On live Fleet (`state.demo` absent), every helper is a zero-cost no-op
 * that preserves 100% live behavior (real wall clock, real WebAuthn/Face ID,
 * static APP_CATALOG, real localStorage alert state).
 *
 * Full contract documented in `docs/demo.md`.
 */

// Share singleton state across ES module query-string variants (e.g. /demo.js?v=1 vs ?v=2).
const _shared = (globalThis.__FLEET_DEMO_SHARED__ ||= {
  demoState: null,
  projectCatalog: null,
  lastClockT: null,
  lastScriptedToastId: null,
  lastRenderedT: null,
  renderWaiters: [],
  pendingTasks: new Set(),
});

function _escapeHtml(s) {
  return String(s || "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function _info(state) {
  const d = state !== undefined ? state?.demo : _shared.demoState;
  return d && d.enabled ? d : null;
}

/** Return the active `state.demo` descriptor or `null` on live Fleet. */
export function getDemoInfo(state) {
  return _info(state);
}

/** True only when the server explicitly emitted `state.demo.enabled === true`. */
export function isDemoEnabled(state) {
  return Boolean(_info(state));
}

export function isFilmDemo(state) {
  return Boolean(_info(state)?.film_mode);
}

export function isSingleAccountDemo(state) {
  return Boolean(_info(state)?.single_account_mode);
}

export function hideAccountSwitchers(state) {
  const d = _info(state);
  return Boolean(d && (d.hide_account_switchers || d.single_account_mode));
}

export function hideAgentBrowserCard(state) {
  return Boolean(_info(state)?.hide_agent_browser_card);
}

export function hideExternalLinks(state) {
  const d = _info(state);
  return Boolean(d && (d.hide_external_links || d.film_mode));
}

export function getBlockedDeviceCard(state) {
  const card = _info(state)?.blocked_device_card;
  return card && card.visible ? card : null;
}

export function getFaceIdSheet(state) {
  const sheet = _info(state)?.face_id_sheet;
  return sheet && sheet.visible ? sheet : null;
}

export function getMoveFlow(state) {
  const mf = _info(state)?.move_flow;
  return mf && mf.visible ? mf : null;
}

export function getVaultConfirmState(state) {
  const vc = _info(state)?.vault_confirm;
  return vc && vc.visible ? vc : null;
}

export function getOneTapState(state) {
  const ot = _info(state)?.onetap;
  return ot && typeof ot === "object" ? ot : null;
}

export function getBriefSelection(state) {
  const bs = _info(state)?.brief_selection;
  return bs && bs.brief_id ? bs : null;
}

export function getProposalPickerState(state) {
  const pp = _info(state)?.proposal_picker;
  return pp && pp.proposal_id ? pp : null;
}

export function getPostPairArrival(state) {
  const ppa = _info(state)?.post_pair_arrival;
  return ppa && ppa.active ? ppa : null;
}

export function isClockPaused(state) {
  return Boolean(_info(state)?.clock_paused);
}

/** Deterministic "now" in epoch seconds (scripted clock in demo, Date.now()/1000 on live). */
export function nowSec(state) {
  const d = _info(state);
  if (d && Number.isFinite(Number(d.now_epoch)) && Number(d.now_epoch) > 0) {
    return Number(d.now_epoch);
  }
  return Date.now() / 1000;
}

/** Deterministic "now" in epoch milliseconds. */
export function nowMs(state) {
  return nowSec(state) * 1000;
}

/** Return `{ t, frame, fps, paused, display, clock24h }` when demo is active, else `null`. */
export function clockState() {
  const d = _info();
  if (!d) return null;
  return {
    t: Number(d.clock_t || 0),
    frame: Number.isFinite(Number(d.frame)) ? Number(d.frame) : null,
    fps: Number.isFinite(Number(d.fps)) ? Number(d.fps) : 60,
    paused: Boolean(d.clock_paused),
    display: d.clock_display || "",
    clock24h: d.clock_24h || "",
  };
}

/** Deterministic animation timestamp in seconds (freezes canvas pose at `clock_t` when paused). */
export function animNowSec(fallbackSec) {
  const d = _info();
  if (d && d.clock_paused && Number.isFinite(Number(d.clock_t))) {
    return Number(d.clock_t);
  }
  return fallbackSec;
}

// --- Dynamic project catalog ------------------------------------------------

export function setDynamicProjectCatalog(catalog) {
  if (catalog && typeof catalog === "object" && Object.keys(catalog).length > 0) {
    _shared.projectCatalog = catalog;
  } else {
    _shared.projectCatalog = null;
  }
}

/**
 * Resolve a session against the demo fixture's `project_catalog`.
 * Returns `null` on live Fleet or when nothing in `project_catalog` matches
 * so `projects.js` decides the session's group exactly as live does.
 */
export function resolveDemoSessionApp(session) {
  const catalog = _shared.projectCatalog;
  if (!catalog) return null;
  const slugCand = String(session?.project_slug || session?.project || "").trim().toLowerCase();
  const nameLow = String(session?.name || "").trim().toLowerCase();
  const cwdLow = String(session?.cwd || "").trim().toLowerCase();
  let hit = slugCand ? catalog[slugCand] : null;
  if (!hit) {
    for (const [k, entry] of Object.entries(catalog)) {
      const kl = k.toLowerCase();
      if (nameLow.startsWith(kl) || cwdLow.includes(`/${kl}`)) {
        hit = entry;
        break;
      }
    }
  }
  if (!hit) return null;
  return {
    ...hit,
    subkind: hit.subkind || "",
    poRoute: hit.poRoute || "",
  };
}

// --- Scripted clock sync, toasts, and Vault alerts --------------------------

/**
 * In demo mode, Vault alerts and toasts are driven strictly by the scripted clock
 * (`state.vault.alerts` & `state.demo.active_toast`) — never wall-clock timers,
 * browser Notification popups, or localStorage seen-IDs.
 */
export function shouldSuppressWallAlertNotify(state) {
  return isDemoEnabled(state);
}

export function shouldPersistVaultAlertIds(state) {
  return !isDemoEnabled(state);
}

const _TOAST_MARK_PATHS = {
  positive: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
  warning: '<path d="M12 4 21 19.5H3Z"/><path d="M12 10v4.25"/><path d="M12 17v.25"/>',
  negative: '<path d="m6.5 6.5 11 11M17.5 6.5l-11 11"/>',
  info: '<circle cx="12" cy="12" r="4" fill="currentColor" stroke="none"/>',
};

/** Render or clear the deterministic scripted toast (via `sayToast` callback or `toastRoot`, no wall-clock timer). */
export function syncScriptedToast(nextState, toastRoot, sayToast = null) {
  const d = _info(nextState);
  if (!d) return;
  const active = d.active_toast && typeof d.active_toast === "object" ? d.active_toast : null;
  if (active && active.message) {
    const tid = String(active.id || active.message);
    const tone = String(active.tone || (active.is_error ? "negative" : "positive"));
    if (typeof sayToast === "function") {
      if (_shared.lastScriptedToastId === tid) return;
      sayToast(String(active.message), tone, active);
      _shared.lastScriptedToastId = tid;
      return;
    }
    if (!toastRoot) return;
    const existing = toastRoot.querySelector(".toast[data-demo-scripted='1']");
    if (existing && _shared.lastScriptedToastId === tid && existing.textContent === String(active.message)) {
      return;
    }
    const el = document.createElement("div");
    el.className = `toast${tone === "negative" ? " err" : ""}`;
    el.dataset.demoScripted = "1";
    el.dataset.demoToastId = tid;
    el.dataset.tone = tone;
    const markSvg = _TOAST_MARK_PATHS[tone] || _TOAST_MARK_PATHS.info;
    el.innerHTML = `<svg class="state-mark" viewBox="0 0 24 24" aria-hidden="true">${markSvg}</svg><span>${_escapeHtml(active.message)}</span>`;
    toastRoot.innerHTML = "";
    toastRoot.appendChild(el);
    _shared.lastScriptedToastId = tid;
  } else if (_shared.lastScriptedToastId !== null) {
    if (typeof sayToast === "function") {
      sayToast(null, null);
    } else if (toastRoot) {
      const existing = toastRoot.querySelector(".toast[data-demo-scripted='1']");
      if (existing) {
        toastRoot.innerHTML = "";
      }
    }
    _shared.lastScriptedToastId = null;
  }
}

// Matches `web/copy.js` (`copy.tap.card` / `copy.tap.cards`) and `web/ds/icons.js` (`icon("chevron", { size: "sm" })`)
// on branch `deck` (kept inline while `web/copy.js` does not exist on `next`; verified by tests/test_89_demo_mode.py).
export const DEMO_TAP_CARD_COPY = Object.freeze({
  card: "A page needs your tap",
  cards: (n) => `${n} pages need your tap`,
});

export const DEMO_CHEVRON_SM_SVG =
  '<svg class="icon" data-size="sm" viewBox="0 0 24 24" aria-hidden="true"><path d="m9.5 5.5 6.5 6.5-6.5 6.5"/></svg>';

/** Render or clear scripted One Tap card in `#tap-cards` matching `web/parts/tapcard.js` (pure function of `clock_t`). */
export function syncDemoTapCards(nextState, { tapCopy = DEMO_TAP_CARD_COPY } = {}) {
  const d = _info(nextState);
  if (!d) return false;
  if (typeof document === "undefined") return true;
  const container = document.getElementById("tap-cards");
  if (!container) return true;
  const cards = Array.isArray(d.tap_cards) ? d.tap_cards : [];
  container.hidden = !cards.length;
  if (!cards.length) {
    if (container.dataset.demoTap === "1") {
      container.innerHTML = "";
      delete container.dataset.demoTap;
    }
    return true;
  }
  const reqs = Array.isArray(nextState?.one_tap?.requests)
    ? nextState.one_tap.requests
    : Array.isArray(d.tap_requests)
      ? d.tap_requests
      : [];
  const waitingCount = Math.max(cards.length, Number(nextState?.one_tap?.count || 0), reqs.length);
  const first = cards[0];
  const title = waitingCount > 1 ? tapCopy.cards(waitingCount) : tapCopy.card;
  const whyHtml = first.why ? `<span>${_escapeHtml(first.why)}</span>` : "";
  container.dataset.demoTap = "1";
  container.innerHTML = `
    <a class="tap-card" href="#demo-tap-${encodeURIComponent(first.id || "tap")}" data-demo-tap-id="${_escapeHtml(first.id || "")}">
      <div><strong>${_escapeHtml(title)}</strong>${whyHtml}</div>
      <span>${DEMO_CHEVRON_SM_SVG}</span>
    </a>`;
  return true;
}

/**
 * Track an in-flight async work promise (e.g. paused-demo Vault audit fetch)
 * so `waitUntilReady()` awaits it before resolving `FLEET_DEMO_READY`.
 * Strict no-op on live Fleet and when the demo clock is not paused.
 */
export function trackPending(promise, state) {
  if (!isClockPaused(state) || !promise || typeof promise.then !== "function") return promise;
  const tasks = (_shared.pendingTasks ||= new Set());
  const tracked = Promise.resolve(promise).catch(() => {});
  tasks.add(tracked);
  tracked.finally(() => tasks.delete(tracked));
  return promise;
}

/**
 * Synchronize film-only UI control state (`vault.audit`, `brief_selection`,
 * `proposal_picker.overrides`, `open_sheet === "proposal-faceid"`) into the
 * redesigned Deck store. Strict no-op on live Fleet (`state.demo.enabled` falsy).
 */
export function syncFilmState(st, store, prev = null) {
  const state = prev && typeof prev === "object" ? prev : { briefId: "", startOnKeys: [], busyProposal: "" };
  const d = _info(st);
  if (!d || !store) return state;

  // D1: hydrate Vault audit synchronously from `/api/state` when supplied in demo mode.
  if (Array.isArray(st?.vault?.audit)) {
    store.audit = {
      entries: st.vault.audit.slice(0, 50),
      verified: st.vault.audit_verified || { ok: true, message: "audit log intact" },
    };
  }

  // D3: sync scripted brief choice (`a9`) into `store.answers`.
  const bs = d.brief_selection;
  if (bs && typeof bs === "object" && bs.brief_id) {
    const bid = String(bs.brief_id);
    if (state.briefId && state.briefId !== bid && store.answers) delete store.answers[state.briefId];
    if (store.answers) {
      store.answers[bid] = { choice: String(bs.choice_label || ""), text: String(bs.text || "") };
    }
    state.briefId = bid;
  } else if (state.briefId) {
    if (store.answers) delete store.answers[state.briefId];
    state.briefId = "";
  }

  // D4a: sync scripted per-item proposal picker overrides (`a11`) into `store.startOn`.
  if (store.startOn) {
    for (const k of state.startOnKeys) delete store.startOn[k];
  }
  state.startOnKeys = [];
  const pp = d.proposal_picker;
  if (pp && typeof pp === "object" && pp.proposal_id && store.startOn) {
    const pid = String(pp.proposal_id);
    const ovs = pp.overrides && typeof pp.overrides === "object" ? pp.overrides : null;
    if (ovs) {
      for (const [itemName, accId] of Object.entries(ovs)) {
        const k = `${pid}:${itemName}`;
        store.startOn[k] = String(accId);
        state.startOnKeys.push(k);
      }
    }
  }

  // D4b: sync `open_sheet === "proposal-faceid"` (`a11` Face ID #7) into `store.busy` (`ask:<id>`).
  const nextBusy =
    d.open_sheet === "proposal-faceid"
      ? String(d.face_id_sheet?.proposal_id || pp?.proposal_id || "prop-film-01")
      : "";
  if (state.busyProposal && state.busyProposal !== nextBusy && store.busy) {
    store.busy.delete(`ask:${state.busyProposal}`);
  }
  if (nextBusy && store.busy) {
    store.busy.add(`ask:${nextBusy}`);
    state.busyProposal = nextBusy;
  } else {
    state.busyProposal = "";
  }

  // r11 (14): sync device enrollment `Allow` tap / Face ID busy state (`f=6156..6479`) into `store.busy` ("device").
  const nextDeviceBusy = Boolean(d.enroll_device?.busy);
  if (nextDeviceBusy && store.busy) {
    store.busy.add("device");
    state.busyDevice = true;
  } else if (state.busyDevice) {
    if (store.busy) store.busy.delete("device");
    state.busyDevice = false;
  }

  return state;
}

/**
 * Notify awaiting film capture harnesses (`window.FLEET_DEMO_READY`) that the
 * DOM + Crew 2D canvases have finished rendering for `nextState`.
 */
export function markRenderComplete(nextState) {
  syncDemoTapCards(nextState);
  const d = _info(nextState);
  _shared.lastRenderedT = d ? Number(d.clock_t || 0) : null;
  if (!_shared.renderWaiters.length) return;
  const waiters = _shared.renderWaiters;
  _shared.renderWaiters = [];
  for (const w of waiters) {
    try {
      w(_shared.lastRenderedT);
    } catch {}
  }
}

/**
 * Promise that resolves ONLY when everything for the current (or `expectedT`)
 * scripted clock timestamp has been drawn: state applied, fonts loaded, images
 * decoded, 2D crew canvases repainted, and two animation paint frames flushed.
 */
export async function waitUntilReady(expectedT = null, { timeoutMs = 4000 } = {}) {
  const wantT = expectedT !== null && expectedT !== undefined ? Number(expectedT) : null;
  if (wantT !== null && Number.isFinite(wantT)) {
    const matches = (t) => t !== null && Math.abs(Number(t) - wantT) <= 5e-4;
    if (!matches(_shared.lastRenderedT)) {
      await new Promise((resolve) => {
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(timer);
          resolve();
        };
        const check = (t) => {
          if (matches(t)) finish();
          else if (!done) _shared.renderWaiters.push(check);
        };
        const timer = setTimeout(finish, timeoutMs);
        _shared.renderWaiters.push(check);
      });
    }
  }
  const tasks = _shared.pendingTasks;
  if (tasks && tasks.size) {
    const deadline = Date.now() + timeoutMs;
    while (tasks.size && Date.now() < deadline) {
      const rem = Math.max(10, deadline - Date.now());
      await Promise.race([
        Promise.all(Array.from(tasks)),
        new Promise((r) => setTimeout(r, rem)),
      ]);
    }
  }
  if (typeof document !== "undefined") {
    try {
      if (document.fonts?.ready) await document.fonts.ready;
    } catch {}
    const imgs = Array.from(document.images || []);
    await Promise.all(
      imgs.map(async (img) => {
        try {
          if (!img.complete) {
            await new Promise((res) => {
              img.addEventListener("load", res, { once: true });
              img.addEventListener("error", res, { once: true });
              setTimeout(res, 1500);
            });
          }
          if (typeof img.decode === "function") {
            await img.decode().catch(() => {});
          }
        } catch {}
      })
    );
  }
  if (typeof requestAnimationFrame === "function") {
    await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
  }
  return {
    ok: true,
    t: _shared.lastRenderedT,
    frame: _shared.demoState?.frame ?? null,
    fps: _shared.demoState?.fps ?? 60,
  };
}

/**
 * Synchronize all demo hooks from an incoming `/api/state` or SSE payload.
 * Returns `{ clockChanged, shouldRepaintCanvases }`.
 */
export function syncDemoState(nextState, { store = null, toastRoot = null, sayToast = null } = {}) {
  const prevT = _shared.lastClockT;
  const d = nextState?.demo && nextState.demo.enabled ? nextState.demo : null;
  _shared.demoState = d;
  setDynamicProjectCatalog(d ? nextState?.project_catalog || null : null);

  if (!d) {
    _shared.lastClockT = null;
    if (typeof document !== "undefined" && document.documentElement) {
      delete document.documentElement.dataset.demoClockPaused;
      document.documentElement.style.removeProperty("--demo-clock-t");
    }
    return { clockChanged: false, shouldRepaintCanvases: false };
  }

  const nextT = Number(d.clock_t || 0);
  const seekedBack = prevT !== null && nextT < prevT - 1e-6;
  const clockChanged = prevT !== nextT;
  _shared.lastClockT = nextT;

  if (typeof document !== "undefined" && document.documentElement) {
    if (d.clock_paused) {
      document.documentElement.dataset.demoClockPaused = "1";
      document.documentElement.style.setProperty("--demo-clock-t", String(nextT));
    } else {
      delete document.documentElement.dataset.demoClockPaused;
      document.documentElement.style.removeProperty("--demo-clock-t");
    }
  }

  if (store) {
    // Keep decided/acked Vault sets aligned when the demo clock seeks backwards or resets.
    const curPending = new Set((nextState.vault?.approvals || []).map((a) => a.id));
    if (store.vaultDecidedIds instanceof Set) {
      for (const id of Array.from(store.vaultDecidedIds)) {
        if (curPending.has(id)) store.vaultDecidedIds.delete(id);
      }
    }
    if (seekedBack && store.vaultAckAlertIds instanceof Set) {
      store.vaultAckAlertIds.clear();
    }
    if (nextState.vault?.last_outcome) {
      store.vaultLastOutcome = { ...nextState.vault.last_outcome, _fromTimeline: true };
    } else if (store.vaultLastOutcome?._fromTimeline) {
      store.vaultLastOutcome = null;
    }
  }

  syncScriptedToast(nextState, toastRoot, sayToast);
  syncDemoTapCards(nextState);
  return {
    clockChanged,
    shouldRepaintCanvases: Boolean(d.clock_paused && clockChanged),
  };
}

// --- Simulated passkey / Face ID hooks --------------------------------------

/**
 * Handle simulated WebAuthn step-up ONLY when BOTH `options.simulated === true`
 * AND the active server explicitly enabled `state.demo`.
 * Live servers never set `state.demo` and explicitly reject simulated assertions.
 */
export async function trySimulatedPasskeyProof(options, apiJson, state) {
  if (!(options?.simulated === true && isDemoEnabled(state))) {
    return { handled: false, proof: null };
  }
  const verRes = await apiJson("/api/webauthn/assert/verify", {
    method: "POST",
    body: JSON.stringify({
      credential: { id: options.allowCredentials?.[0]?.id || "demo-pk", simulated: true },
    }),
    skipPasskeyRetry: true,
  });
  return { handled: true, proof: verRes.proof };
}

/**
 * Handle simulated Face ID Vault approval signing ONLY when BOTH
 * `challenge.simulated === true` AND `state.demo.enabled === true`.
 */
export async function trySimulatedVaultSign(challenge, action, bufToB64url, state) {
  if (!(challenge?.simulated === true && isDemoEnabled(state))) {
    return { handled: false, proof: null };
  }
  if (!isClockPaused(state)) {
    await new Promise((r) => setTimeout(r, 260));
  }
  const enc = (obj) => bufToB64url(new TextEncoder().encode(JSON.stringify(obj)));
  const origin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:7499";
  return {
    handled: true,
    proof: {
      version: 1,
      action: challenge.action || action,
      approvalId: challenge.id,
      summarySha256: challenge.summarySha256,
      nonce: challenge.nonce,
      credentialId: (Array.isArray(challenge.credentialIds) && challenge.credentialIds[0]) || "passkey-iphone",
      clientDataJSON: enc({ type: "webauthn.get", challenge: challenge.challenge, origin, simulated: true }),
      authenticatorData: enc({ rpId: challenge.rpId || "localhost", uv: true, simulated: true }),
      signature: enc({ sig: "demo-face-id", approvalId: challenge.id, nonce: challenge.nonce }),
      simulated: true,
    },
  };
}

export function vaultConfirmSubLine(challenge, state) {
  if (challenge?.simulated && isDemoEnabled(state) && !isFilmDemo(state)) {
    return "Demo Vault · Face ID simulated";
  }
  return "Live from Vault · Face ID";
}

// --- UI display hooks -------------------------------------------------------

export function resolveDemoPoUrl(_state) {
  return null;
}

export function tailscaleStatusText(sys, state) {
  if (sys?.tailscale_connected) return "Connected";
  if (sys?.tailscale_ip) return String(sys.tailscale_ip);
  return isFilmDemo(state) ? "Connected" : "Offline";
}

export function defaultSpawnCwd(workspaces, state) {
  if (Array.isArray(workspaces) && workspaces[0]) return workspaces[0];
  if (isFilmDemo(state)) return "";
  return isDemoEnabled(state) ? "/workspace/studio" : "";
}

export function shouldSyncTabLensInstant(state) {
  return isClockPaused(state);
}

/**
 * In film mode, One Tap frames and beats (o3 Face ID unlock, zoom, o8 refused moved tap,
 * verified, done) are driven deterministically via `state.demo.tap_view` — skip background
 * `/api/agent-browser/tap/frame` polling so zero 428 console errors fire during capture.
 */
export function shouldPollOneTapFrame(state) {
  if (isFilmDemo(state)) return false;
  return true;
}

export function getOneTapView(state) {
  return _info(state)?.tap_view || null;
}

export function getOpenSheet(state) {
  return _info(state)?.open_sheet || null;
}

// --- Window inspection globals (contract in docs/demo.md) -------------------

if (typeof window !== "undefined") {
  window.FLEET_DEMO_NOW_SEC = () => nowSec();
  window.FLEET_DEMO_CLOCK = () => clockState();
  window.FLEET_DEMO_INFO = () => getDemoInfo();
  window.FLEET_DEMO_READY = (expectedT = null, opts = undefined) => waitUntilReady(expectedT, opts);
}
