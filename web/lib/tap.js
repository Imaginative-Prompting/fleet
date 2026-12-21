/**
 * One Tap without a screen: which request is up, whether it is open, the latest picture, and what a tap did.
 *
 * mode  idle     nothing is waiting
 *       locked   Face ID opens it
 *       opening  Face ID, or the first picture, is on its way
 *       live     the picture is up and takes taps
 *       setup    Face ID was never set up here
 *       address  Face ID only works at the Deck's other address
 * said  aim | sending | sent | typed | again | moved | unsure | noField | notTyped | unsureText | reaching | cancelled
 *       (the line under the picture, or in its place)
 *
 * The same object runs the tab and the stand-alone /tap page; they differ only in `call` and `requests`.
 */

const EVERY = 1000; // the Mac takes about one picture a second
const SAY_SENT = 2400;
const OLD_STAYS = 300; // turned to again, this long the page as it was may stand in for the new picture, dimmed
const SEEN = 700; // a press this soon after the page opened was meant for the button that stood there before

export class Tap {
  /** call(action, body) → JSON · requests() → what is waiting · now() → seconds · paused() · filmed() · changed() · ended() */
  constructor(io) {
    this.io = io;
    this.id = "";
    this.mode = "idle";
    this.said = "aim";
    this.address = "";
    this.picture = null; // { id, src, ratio, token, taps }
    this.old = null; // the last picture from before he looked elsewhere. Never to be pressed
    this.done = new Set(); // finished here; the Mac's list may lag a second behind
    this.open = new Set(); // unlocked for their few minutes
    this.running = false;
    this.busy = ""; // "tap" | "type" | "done"
    this.text = ""; // in the field, not sent yet. What was sent is kept nowhere
    this.going = Promise.resolve(); // what he did last, and the picture after it: typing waits its turn behind that
    this.tapping = false; // a tap waits behind the typing, or is on its way: one at a time
    this.typing = 0; // how many are waiting or on their way
    this.batch = 0; // when one fails, those he pressed after it don't go out either
    this.asking = ""; // the request whose Face ID is under way
    this.turn = 0;
    this.openedAt = -Infinity; // when the picture came in where there was none
    this.timer = 0;
    document.addEventListener("visibilitychange", () => {
      clearTimeout(this.timer);
      if (!this.running || this.io.paused()) return;
      if (!document.hidden) this.look();
      else if (this.mode === "live") {
        // Coming back must never show a page as it was: it opens again, with a fresh picture.
        this.turn += 1;
        this.picture = null;
        this.mode = "opening";
        this.io.changed();
      }
    });
  }

  get queue() {
    return this.io.requests().filter((r) => !this.done.has(r.id));
  }

  get request() {
    return this.queue.find((r) => r.id === this.id) || null;
  }

  /**
   * The tab is on screen. `eager` when a tap brought him here: then Face ID can come up by itself. `quiet` when that tap
   * is a while ago, or there was none: Safari may refuse Face ID then, and he did nothing wrong, so nothing is said.
   */
  start({ eager = false, quiet = false } = {}) {
    this.running = true;
    if (this.mode === "setup") this.mode = "locked"; // he may have set Face ID up in Settings meanwhile: the Mac says
    this.follow();
    clearTimeout(this.oldTimer);
    if (this.old) this.oldTimer = setTimeout(() => { this.old = null; this.io.changed(); }, OLD_STAYS);
    if (eager && (this.mode === "locked" || this.mode === "opening")) this.unlock({ quiet });
    else this.look();
  }

  stop() {
    this.running = false;
    if (!this.asking) this.turn += 1; // an unlock he started still counts if he looks at another tab meanwhile
    clearTimeout(this.timer);
    clearTimeout(this.oldTimer);
    this.putAway();
  }

  /** He looks elsewhere. What the page looked like then says nothing about now, so it can't be pressed any more. */
  putAway() {
    if (this.mode !== "live" || this.busy) return;
    this.old = this.picture;
    this.picture = null;
    this.said = "aim";
    this.mode = "opening";
  }

  /** The list of requests changed. Keep the one that is up, or bring in the next. */
  follow() {
    const queue = this.queue;
    for (const r of queue) if (r.unlocked) this.open.add(r.id);
    if (this.id && !queue.some((r) => r.id === this.id)) {
      const wasLive = this.mode === "live" || this.mode === "opening";
      if (wasLive && !this.busy) this.io.ended();
      this.take("");
    }
    if (!this.id && queue.length) this.take(queue[0].id);
    if (!queue.length) this.mode = "idle";
  }

  take(id) {
    this.turn += 1;
    clearTimeout(this.timer);
    this.id = id;
    this.picture = this.old = null;
    this.text = ""; // meant for the page that was up
    this.batch += 1;
    this.said = "aim";
    this.mode = !id ? "idle" : this.open.has(id) ? "opening" : "locked";
  }

  /** The page came in under his finger: "Done" stands where he opened it, and he hasn't seen it yet. */
  justOpened() {
    return performance.now() - this.openedAt < SEEN;
  }

  pick(id) {
    if (id === this.id) return;
    this.take(id);
    this.io.changed();
    this.look();
  }

  /** Face ID, unless the Mac still holds this page open for him, then the first picture. */
  unlock({ quiet = false } = {}) {
    if (!this.id || document.hidden || this.asking === this.id || this.io.filmed()) return; // in the film, its clock opens the page
    this.mode = "opening";
    this.said = "aim";
    this.io.changed();
    this.look({ unlocking: true, quiet });
  }

  /** Get one picture, then plan the next. */
  async look({ unlocking = false, quiet = false } = {}) {
    clearTimeout(this.timer);
    if (!this.running) return this.putAway(); // he left before the tap or the page was through
    if (document.hidden || this.busy || !this.id || this.io.filmed() || (this.io.paused() && this.picture)) return;
    // Locked: only his tap may bring up Face ID. While that runs there is no picture to ask for, and a refused one
    // would pass for a failed Face ID.
    if (!unlocking && (!this.open.has(this.id) || this.asking === this.id)) return;
    const turn = ++this.turn;
    const id = this.id;
    if (unlocking) this.asking = id;
    try {
      const f = await this.io.call(unlocking ? "open" : "frame", { id, queue: true });
      if (turn !== this.turn) return;
      const src = f.jpeg ? `data:image/jpeg;base64,${f.jpeg}` : f.image_url || "";
      const ratio = src ? await decoded(src) : 0;
      await this.io.settled?.();
      if (turn !== this.turn) return;
      this.open.add(id);
      if (this.said === "reaching" || this.said === "cancelled") this.said = "aim";
      if (src && this.mode !== "live" && !this.old) this.openedAt = performance.now();
      this.mode = src ? "live" : "opening";
      if (src) this.old = null;
      if (src) this.picture = { id, src, ratio, token: f.frame || "", taps: Number(f.taps || 0) };
      if (!this.running) this.putAway();
    } catch (e) {
      if (turn !== this.turn) return;
      this.fail(e, id, unlocking && !quiet);
    } finally {
      if (unlocking && this.asking === id) this.asking = "";
    }
    this.io.changed();
    this.plan();
  }

  plan() {
    clearTimeout(this.timer);
    const wait = this.mode === "live" || this.mode === "opening";
    if (wait && this.running && !document.hidden && !this.io.paused()) this.timer = setTimeout(() => this.look(), EVERY);
  }

  fail(e, id, pressed = false) {
    this.old = null; // there is something to say now
    if (e?.kind === "address") {
      this.mode = "address";
      this.address = e.url || "";
    } else if (e?.kind === "setup") {
      this.mode = "setup";
    } else if (e?.kind === "ended") {
      this.finish(id);
      this.io.ended();
    } else if (e?.kind === "cancelled" || e?.kind === "insecure") {
      this.open.delete(id);
      this.mode = "locked";
      this.said = pressed ? "cancelled" : "aim"; // otherwise his few minutes ran out, or Face ID wasn't his to finish: nothing went wrong
    } else if (e?.kind === "stale") {
      this.said = "moved";
    } else {
      this.said = "reaching"; // the last picture stays up; keep trying
      if (!this.picture && !this.open.has(id)) this.mode = "locked";
    }
  }

  /** He tapped the picture at (x, y), each from 0 to 1. */
  tap(x, y) {
    if (this.mode !== "live" || this.tapping || this.busy === "done" || !(x >= 0 && x < 1 && y >= 0 && y < 1)) return undefined;
    const { id, batch } = this;
    const { token } = this.picture; // what he saw: the Mac refuses it if the page has moved on since
    if (!this.typing) return (this.going = this.tapNow(x, y, token));
    // He taps while what he typed is on its way: the tap comes after it, and not at all if that failed.
    this.tapping = true;
    const tapped = this.going.then(() => {
      this.tapping = false;
      return this.id === id && this.batch === batch && this.mode === "live" && !this.busy ? this.tapNow(x, y, token) : undefined;
    });
    this.going = tapped;
    return tapped;
  }

  async tapNow(x, y, token) {
    this.tapping = true;
    const id = this.id;
    this.turn += 1; // a picture already on its way shows the page before this tap
    clearTimeout(this.timer);
    this.busy = "tap";
    this.said = "sending";
    this.io.changed();
    try {
      const r = await this.io.call("input", { id, frame: token, x, y });
      this.landed("sent");
      if (this.picture) this.picture.taps = Number(r.taps ?? this.picture.taps + 1);
    } catch (e) {
      if (e?.kind === "offline" || e?.kind === "refused") this.said = "unsure"; // it may have landed: the next picture tells
      else this.fail(e, id);
    } finally {
      this.busy = "";
      this.tapping = false;
    }
    this.io.changed();
    await this.look();
  }

  /** Said for a moment, then what he can do next. */
  landed(how) {
    this.said = how;
    clearTimeout(this.sentTimer);
    this.sentTimer = setTimeout(() => {
      if (this.said !== how) return;
      this.said = "again";
      this.io.changed();
    }, SAY_SENT);
  }

  /** The field's text goes to the box he tapped. It leaves the field at once, and comes back only when nothing of it was typed. */
  async send() {
    const { id, text } = this;
    if (!text || this.mode !== "live") return;
    this.text = "";
    if (!(await this.type({ text })) && this.id === id) this.text = text + this.text;
    this.io.changed();
  }

  /** One thing to type, { text } or { key }, after what he did before it. False when the Mac surely typed nothing. */
  type(what) {
    if (this.mode !== "live" || this.busy === "done") return Promise.resolve(false);
    const { id, batch } = this;
    this.typing += 1;
    const typed = this.going.then(() => this.typeNow(what, id, batch));
    this.going = typed;
    this.io.changed();
    return typed;
  }

  async typeNow(what, id, batch) {
    let may = false;
    if (this.id === id && this.batch === batch && this.mode === "live" && !this.busy) {
      this.turn += 1;
      clearTimeout(this.timer);
      this.busy = "type";
      this.said = "sending";
      this.io.changed();
      try {
        await this.io.call("type", { id, frame: this.picture.token, ...what });
        may = true;
        if (this.id === id) this.landed("typed");
      } catch (e) {
        may = e?.kind === "offline" || (e?.kind === "refused" && e.status >= 500); // some of it may have landed: the next picture tells
        if (this.id === id) {
          this.batch += 1;
          if (may) this.said = "unsureText";
          else if (e?.kind === "noField") this.said = "noField";
          else if (e?.kind === "refused") this.said = "notTyped";
          else this.fail(e, id);
        }
      } finally {
        this.busy = "";
      }
    }
    this.typing -= 1;
    this.io.changed();
    if (!this.typing) this.look();
    return may;
  }

  async finishCurrent() {
    const id = this.id;
    if (!id || this.busy) return false;
    this.busy = "done";
    this.turn += 1;
    clearTimeout(this.timer);
    this.io.changed();
    try {
      await this.io.call("done", { id });
    } catch (e) {
      this.busy = "";
      if (e?.kind !== "ended") {
        this.io.changed();
        this.look();
        throw e;
      }
    }
    this.busy = "";
    this.finish(id);
    this.io.changed();
    this.look();
    return true;
  }

  finish(id) {
    this.done.add(id);
    this.open.delete(id);
    if (this.id === id) this.take("");
    this.follow();
  }
}

/** Decode before showing, so swapping the picture never stalls a drag. Returns its width over its height. */
async function decoded(src) {
  const img = new Image();
  img.src = src;
  try {
    await img.decode();
  } catch {
    // An SVG or a half picture: the <img> shows what it can.
  }
  return img.naturalHeight ? img.naturalWidth / img.naturalHeight : 1.6;
}
