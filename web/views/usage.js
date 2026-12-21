/** Usage: how much is left, and when it comes back. */
import * as demo from "/demo.js?v=1";
import { h } from "/lib/dom.js";
import { until } from "/lib/format.js";
import { post, explain } from "/lib/api.js";
import { refresh } from "/lib/live.js";
import { accountsByProvider, canHandOff, tightestAccount } from "/lib/model.js";
import { store } from "/lib/store.js";
import { copy } from "/copy.js";
import { btn, during, iconBtn, meter, section, stateWord, switchBtn } from "/parts/bits.js";
import { openSheet } from "/parts/sheet.js";
import { pageHead, pageIntro, unready } from "/parts/shell.js";
import { say } from "/parts/toast.js";

const checkAgain = () => during("usage", async () => {
  try {
    await post("/api/usage/refresh");
    await refresh();
    say(copy.usage.checked);
  } catch (e) {
    say(explain(e, copy.usage.checkFailed), "negative");
  }
});

const turn = (a) => during(`account:${a.id}`, async () => {
  try {
    await post(`/api/accounts/${encodeURIComponent(a.id)}/toggle`, { enabled: !a.on });
    await refresh();
  } catch (e) {
    say(explain(e, copy.usage.switchFailed), "negative");
  }
});

const handOff = (a, props = {}) => btn(copy.usage.handOff, () => openSheet({ type: "handoff", account: a.id }), props);

/** When its login ends, on a line of its own under the limits. Only Claude's says. */
function signOut(a) {
  if (a.endsIn === null) return null;
  const when = copy.usage.signsOut(until(a.endsIn));
  return h("div", { class: "meter", key: "login" },
    a.windows.length ? null : h("p", { class: "account-note" }, copy.usage.noReading),
    h("div", { class: "meter-head" }, a.endsSoon ? stateWord(when, "warning") : h("span", { class: "meter-name" }, when)),
    a.endsSoon ? h("p", { class: "account-note" }, a.takesNew ? copy.usage.signInSoon : copy.usage.signInNow) : null);
}

function account(a, { offer }) {
  const canTurnOff = a.cli === "claude" && a.signedIn && !demo.hideAccountSwitchers(store.state);
  return h("article", { class: "account", key: a.id, flip: true, "data-state": !a.signedIn ? "signedOut" : a.on ? null : "off" },
    h("div", { class: "account-head" },
      h("h3", { class: "account-name" }, a.name),
      !a.signedIn ? stateWord(copy.usage.signedOut, "quiet", "signedout")
        : h("span", { class: "account-line" }, a.on ? copy.usage.sessions(a.sessions) : copy.usage.off),
      offer === a.id ? handOff(a, { size: "sm" }) : null,
      canTurnOff ? switchBtn(a.on, copy.usage.useFor(a.name), () => turn(a), { busy: `account:${a.id}` }) : null),
    !a.signedIn ? h("p", { class: "account-note" }, copy.usage.signedOutLine)
      : a.windows.length || a.endsIn !== null ? [a.windows.map(meter), signOut(a)]
        : h("p", { class: "account-note" }, copy.usage.noReading));
}

function statement(worst, any) {
  if (!any) return { title: copy.usage.noAccounts, line: copy.usage.noAccountsLine };
  if (!worst) return { title: copy.usage.nothingKnown, line: copy.usage.nothingKnownLine };
  const w = worst.tightest;
  const line = w.reset ? copy.usage.windowResets(w.name, w.reset) : null;
  if (w.left === 0) return { title: copy.usage.isOut(worst.name), line };
  if (worst.level === "low") return { title: copy.usage.nearlyOut(worst.name), line };
  if (worst.level === "getting") return { title: copy.usage.gettingLowOn(worst.name), line };
  return { title: copy.usage.plenty, line: copy.usage.tightest(worst.name, w.left) };
}

/** What the GPU is doing, as one phrase; the ticket's own name is for the people running it. */
function gpuWords(sys) {
  const g = sys.gpu || {};
  if (g.holder?.who) return copy.usage.gpuBusy(g.holder.who, g.holder.est || "");
  if (g.available === undefined && !sys.gpu_status) return "";
  return copy.usage.gpuFree;
}

function thisMac() {
  const st = store.state;
  const sys = st.system || {};
  const nodes = Array.isArray(st.nodes) ? st.nodes : [];
  const up = nodes.filter((n) => n.online).length || 1;
  const pair = (name, value) => h("div", { class: "row pair", key: name }, h("span", null, name), h("span", { class: "pair-value" }, value));
  const gpu = gpuWords(sys);
  return section({ id: "mac", label: copy.usage.thisMac },
    h("div", { class: "list" },
      Number.isFinite(Number(sys.disk_free_gb)) ? pair(copy.usage.disk, copy.usage.diskFree(Math.round(sys.disk_free_gb))) : null,
      gpu ? pair(copy.usage.gpu, gpu) : null,
      nodes.length > 1 ? pair(copy.usage.macs, copy.usage.macsOnline(up, nodes.length)) : null));
}

export function usageView() {
  if (!store.state) return unready(copy.nav.usage);
  const groups = accountsByProvider();
  const worst = tightestAccount();
  const said = statement(worst, groups.length);
  // Hand off is offered once: beside the statement when that account is low, else on the tightest one it would help.
  const from = tightestAccount((a) => a.level && a.sessions && canHandOff(a.cli, a.id));
  const low = from && from.id === worst.id && worst.level === "low" ? worst : null;
  const offer = low ? null : from?.id;
  const bare = groups.every((g) => g.accounts.length === 1 && g.accounts[0].name === g.name); // one account each: the name is the label
  return h("div", { class: "page", key: "page" },
    pageHead(copy.nav.usage, iconBtn("refresh", copy.usage.checkAgain, checkAgain, { "data-state": store.busy.has("usage") ? "busy" : null })),
    pageIntro({ ...said, cta: low ? handOff(low, { kind: "solid" }) : null }),
    bare
      ? section({ id: "all" }, h("div", { class: "accounts" }, groups.map((g) => account(g.accounts[0], { offer }))))
      : groups.map((g) => section({ id: g.cli, label: g.name }, h("div", { class: "accounts" }, g.accounts.map((a) => account(a, { offer }))))),
    thisMac());
}
