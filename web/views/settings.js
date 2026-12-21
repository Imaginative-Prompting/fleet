/** Settings: behind the gear. Rows, each with its one control. */
import * as demo from "/demo.js?v=1";
import { h } from "/lib/dom.js";
import { addPasskey, post, explain } from "/lib/api.js";
import { agoWords, clock } from "/lib/format.js";
import { refresh } from "/lib/live.js";
import { motionPref, setMotionPref } from "/lib/motion.js";
import { alertsState, turnAlerts } from "/lib/alerts.js";
import { deviceName } from "/lib/model.js";
import { isIos, isPhone, lastTest, provenAt, pushState, sendTest, turnOffPush, turnOnPush } from "/lib/push.js";
import { leaveSettings } from "/lib/route.js";
import { changed, finePointer, store } from "/lib/store.js";
import { setTheme, themePref } from "/lib/theme.js";
import { askAgain, untrusted } from "/lib/vaulttrust.js";
import { copy } from "/copy.js";
import { btn, during, icon, iconBtn, section, segments, stateWord, switchBtn } from "/parts/bits.js";
import { openSheet } from "/parts/sheet.js";
import { pageHead, pageIntro, unready } from "/parts/shell.js";
import { say } from "/parts/toast.js";

const act = (name, work, done, failed) => during(name, async () => {
  try {
    await work();
    await refresh();
    if (done) say(done);
  } catch (e) {
    say(explain(e, failed), "negative");
  }
});

const row = (id, title, line, action) =>
  h("div", { class: "row", key: id, flip: true },
    h("span", { class: "row-body" }, h("span", { class: "row-title" }, title), line ? h("span", { class: "row-line row-wrap" }, line) : null),
    action ? h("span", { class: "row-action" }, action) : null);

function look() {
  return section({ id: "look", label: copy.settings.look },
    h("div", { class: "list" },
      row("theme", copy.settings.theme, "", segments([["dark", copy.settings.dark], ["light", copy.settings.light], ["system", copy.settings.auto]], themePref(), (v) => { setTheme(v); changed(); }, copy.settings.theme)),
      row("motion", copy.settings.motion, copy.settings.motionLine, segments([["on", copy.settings.on], ["off", copy.settings.off], ["system", copy.settings.auto]], motionPref(), (v) => { setMotionPref(v); changed(); }, copy.settings.motion))));
}

/** On a desk: alerts while the Deck is open behind another window, and how far the phone's have been proven. */
function onThisDesk() {
  const s = alertsState();
  const line = s === "none" ? copy.settings.alertsNone : [copy.settings.alertsHere, { on: copy.settings.alertsOn, blocked: copy.settings.alertsBlocked }[s]].filter(Boolean).join(" ");
  return [
    row("alerts", copy.settings.alertsTitle, line, s === "on" || s === "off" ? switchBtn(s === "on", copy.settings.alertsTitle, async () => { await turnAlerts(s !== "on"); changed(); }) : null),
    onPhones(store.state.push),
  ];
}

/** The push service may turn away a sender with only a stand-in address. An alert he has opened says it doesn't. */
const mayBeRefused = (push) => (push?.configured && push.subject_is_placeholder === true ? copy.alerts.noContact : "");

/** Every device that isn't proven is named: that is the one to test. */
function onPhones(push) {
  if (!push) return null;
  const all = push.subscriptions || [];
  const left = all.filter((x) => x.proven !== true);
  const how = !push.configured ? copy.alerts.notSet : all.length ? copy.alerts.phonesProven(all.length - left.length, all.length) : copy.alerts.noPhone;
  return [
    row("phones", copy.alerts.phones(all.length), [copy.alerts.phonesWhat, how, left.length === all.length ? mayBeRefused(push) : ""].filter(Boolean).join(" "), push.configured && all.length && !left.length ? stateWord(copy.alerts.proven, "positive") : null),
    push.configured ? left.map((x) => row(`phone:${x.id}`, x.label || copy.settings.aDevice, copy.alerts.proveIt, stateWord(copy.alerts.notProven, "warning"))) : null,
  ];
}

/** On a phone: alerts with the Deck closed. Nothing is called working before he has opened one here. */
function onThisPhone() {
  const s = pushState();
  if (s === "unsaid") return row("alerts", copy.settings.alertsTitle, copy.settings.alertsNone);
  const on = s === "unproven" || s === "proven";
  const can = on || s === "off" || s === "allowed";
  const what = copy.alerts.what;
  const line = { install: copy.alerts.install, none: copy.alerts.none, insecure: copy.alerts.insecure, notSet: copy.alerts.notSet, blocked: isIos ? copy.alerts.blocked : copy.settings.alertsBlocked, allowed: `${copy.alerts.allowed} ${what}` }[s] || what;
  const flip = () => act("push", on ? turnOffPush : turnOnPush, "", on ? copy.alerts.offFailed : copy.alerts.onFailed);
  return [
    row("alerts", copy.alerts.title, line, can ? switchBtn(on, copy.alerts.title, flip, { busy: "push" }) : null),
    on ? row("proven", copy.alerts.delivery, s === "proven" ? copy.alerts.provenLine(agoWords(provenAt())) : [copy.alerts.notProvenLine, mayBeRefused(store.state.push)].filter(Boolean).join(" "), stateWord(s === "proven" ? copy.alerts.proven : copy.alerts.notProven, s === "proven" ? "positive" : "warning")) : null,
    on ? testRow(s === "proven") : null,
  ];
}

function testRow(proven) {
  const last = lastTest();
  const coming = last?.state === "scheduled";
  const line = { scheduled: () => copy.alerts.scheduled(clock(last.at)), sent: () => copy.alerts.sent(clock(last.at)), failed: () => ({ vault: copy.alerts.failedVault, unreachable: copy.alerts.failedUnreachable })[last.why] || copy.alerts.failedOther }[last?.state]?.() || (proven ? copy.alerts.testAgain : copy.alerts.testLine);
  return row("test", copy.alerts.test, line, btn(copy.alerts.send, () => act("push-test", sendTest, "", copy.alerts.sendFailed), { size: "sm", busy: "push-test", disabled: coming, label: copy.alerts.test }));
}

const notifications = () => section({ id: "alerts", label: copy.settings.alerts }, h("div", { class: "list" }, isPhone ? onThisPhone() : onThisDesk()));

function faceId(sec) {
  const keys = Array.isArray(sec.passkeys) ? sec.passkeys : [];
  const notYet = (k) => untrusted().find((u) => u.label === k.label && u.created_at === k.created_at); // the state has no ID to go by
  const used = (k) => (k.last_used_at ? copy.settings.lastUsed(agoWords(k.last_used_at)) : "");
  return section({ id: "faceid", label: copy.settings.faceId },
    h("div", { class: "list" },
      keys.map((k, i) => row(k.id || `key${i}`, String(k.label || copy.settings.aPasskey).replace(/\s*\(demo\)/i, ""), notYet(k) ? [used(k), copy.settings.notForVault].filter(Boolean).join(". ") : used(k),
        notYet(k) ? btn(copy.vault.trust, () => openSheet({ type: "trust", id: notYet(k).id }), { size: "sm" }) : null)),
      row("add", keys.length ? copy.settings.addPasskey : copy.settings.setUpFaceId, copy.settings.faceIdLine, btn(keys.length ? copy.settings.add : copy.settings.setUp, () => act("passkey", async () => { await addPasskey(); askAgain(); }, copy.settings.passkeyAdded, copy.settings.passkeyFailed), { kind: keys.length ? "" : "solid", size: "sm", busy: "passkey" }))));
}

function devices(sec) {
  const d = sec.trusted_devices || {};
  const waiting = d.pending || [];
  const known = d.enrolled || [];
  const idOf = (x) => String(x.stable_id || x.id || "");
  return [
    waiting.length
      ? section({ id: "waiting", label: copy.settings.waiting, n: waiting.length },
        h("div", { class: "list" }, waiting.map((x) => row(`w:${idOf(x)}:${x.label}`, deviceName(x, copy.settings.newDevice), copy.settings.waitingLine(x.os || ""), btn(copy.settings.review, () => openSheet({ type: "device", device: x }), { kind: "solid", size: "sm" })))))
      : null,
    section({ id: "devices", label: copy.settings.devices },
      known.length
        ? h("div", { class: "list" }, known.map((x) => row(`d:${idOf(x)}:${x.label}`, deviceName(x, copy.settings.aDevice), [x.os, x.enrolled_at ? copy.settings.added(agoWords(x.enrolled_at)) : ""].filter(Boolean).join(", "),
          btn(copy.settings.remove, () => openSheet({ type: "remove-device", device: x }), { kind: "ghost", size: "sm" }))))
        : h("p", { class: "ink-2" }, copy.settings.noDevices),
      // The code is for a phone's camera, so it is offered where there is a second screen to show it on.
      finePointer.matches ? h("div", { class: "list" }, row("phone", copy.settings.addPhone, copy.settings.addPhoneLine, h("a", { class: "btn", "data-size": "sm", href: "/pair" }, copy.settings.showCode))) : null),
  ];
}

function fleet(st) {
  const b = st.agent_browser || {};
  const on = st.link !== "offline" && store.link === "live";
  return section({ id: "fleet", label: copy.settings.fleet },
    h("div", { class: "list" },
      row("conn", copy.settings.connection, on ? copy.settings.connectionGood : copy.settings.connectionBad, on ? stateWord(copy.common.connected, "positive") : stateWord(copy.common.notConnected, "warning")),
      row("boot", copy.settings.boot, copy.settings.bootLine, switchBtn(Boolean(st.auto_relaunch_on_boot), copy.settings.boot, () => act("boot", () => post("/api/settings/auto-relaunch", { enabled: !st.auto_relaunch_on_boot }), "", copy.settings.bootFailed), { busy: "boot" })),
      demo.hideAgentBrowserCard(st) ? null
        : row("browser", copy.settings.browser, b.running ? copy.settings.browserOn(Number(b.tab_count ?? b.tabs ?? 0)) : copy.settings.browserOff,
          btn(b.running ? copy.settings.restart : copy.settings.startIt, () => act("browser", () => post(`/api/agent-browser/${b.running ? "restart" : "start"}`), b.running ? copy.settings.browserRestarted : copy.settings.browserStarted, copy.settings.browserFailed), { size: "sm", busy: "browser" })),
      h("a", { class: "row", key: "upload", href: "/upload" }, h("span", { class: "row-body" }, h("span", { class: "row-title" }, copy.settings.upload), h("span", { class: "row-line" }, copy.settings.uploadLine)), icon("chevron", { cls: "icon row-chevron" }))));
}

export function settingsView() {
  const head = pageHead(copy.nav.settings, iconBtn("close", copy.settings.close, leaveSettings));
  if (!store.state) return unready(copy.nav.settings);
  const sec = store.state.security || {};
  return h("div", { class: "page", key: "page" }, head, pageIntro({ title: copy.settings.title }), devices(sec)[0], look(), notifications(), faceId(sec), devices(sec)[1], fleet(store.state));
}
