/**
 * Sending files to the Mac without a screen: one at a time, in pieces, each picked up where it stopped.
 *
 * state  waiting | sending | reconnecting | paused | checking | failed     (arrived: it leaves `files` for `arrived`)
 *
 * The Mac knows how much of a file it has, so after any trouble we ask it again (`init`) rather than trust our count.
 */
import { get, post } from "./api.js";

const PATIENCE = [2000, 4000, 8000, 15000];

export class Uploads {
  constructor(changed) {
    this.changed = changed;
    this.files = [];
    this.places = [];
    this.disk = null;
    this.unfinished = []; // on the Mac, from another visit
    this.arrived = [];
    this.failed = false; // the page's own data didn't load
    this.ready = false;
    this.running = false;
    this.told = false;
    this.piece = 4 * 1024 * 1024;
    this.seq = 0;
    this.landed = [];
    addEventListener("online", () => this.wake?.());
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) return;
      this.wake?.();
      if (this.running) this.stayAwake();
    });
  }

  get busy() {
    return this.files.some((f) => ["waiting", "sending", "reconnecting", "checking"].includes(f.state));
  }

  async load() {
    try {
      const d = await get("/api/uploads");
      this.places = (d.destinations || []).map((p) => ({ id: p.id, name: p.label }));
      if (!this.places.some((p) => p.id === this.place)) {
        this.place = (this.places.find((p) => p.id === d.default_destination) || this.places[0])?.id || "";
      }
      this.disk = d.disk || null;
      this.piece = Number(d.chunk_size) || this.piece;
      const here = new Set(this.files.map((f) => f.upload));
      this.unfinished = (d.active || []).filter((a) => !here.has(a.upload_id)).map((a) => ({ id: a.upload_id, name: a.filename, size: a.size, sent: a.received_bytes }));
      this.arrived = (d.recent || []).slice(0, 8).map((r) => ({ id: r.upload_id || r.filename, name: r.filename, size: r.size, at: r.completed_at }));
      this.failed = false;
    } catch {
      this.failed = true;
    }
    this.ready = true;
    this.changed();
  }

  add(list, folder) {
    for (const file of list) {
      this.files.push({ id: (this.seq += 1), file, name: file.name, size: file.size, sent: 0, speed: 0, state: "waiting", place: this.place, folder, upload: "", why: "" });
    }
    this.told = false;
    this.changed();
    this.run();
  }

  pause(f) {
    f.state = "paused";
    f.stop?.abort();
    this.wake?.();
    this.changed();
  }

  resume(f) {
    f.state = "waiting";
    f.why = "";
    this.changed();
    this.run();
  }

  async cancel(f) {
    this.files = this.files.filter((x) => x !== f);
    f.state = "gone";
    f.stop?.abort();
    this.wake?.();
    this.changed();
    if (f.upload) await fetch(`/api/uploads/${encodeURIComponent(f.upload)}`, { method: "DELETE", credentials: "same-origin" }).catch(() => {}); // what stays behind shows as unfinished
    this.load();
  }

  async run() {
    if (this.running) return;
    this.running = true;
    this.stayAwake();
    try {
      for (let f; (f = this.files.find((x) => x.state === "waiting"));) await this.send(f);
      await this.tell();
      await this.load();
    } finally {
      this.running = false;
      this.lock?.release().catch(() => {});
      this.lock = null;
      this.changed();
    }
    if (this.files.some((x) => x.state === "waiting")) this.run(); // resumed while we were finishing up
  }

  async send(f) {
    let tries = 0;
    const set = (state) => { f.state = state; this.changed(); };
    set("sending");
    while (f.state === "sending") {
      try {
        const d = await post("/api/uploads/init", { destination: f.place, subfolder: f.folder, filename: f.name, size: f.size, last_modified_ms: f.file.lastModified || 0 });
        f.upload = d.upload_id;
        f.sent = Number(d.offset || 0);
        this.piece = Number(d.chunk_size) || this.piece;
        if (d.disk) this.disk = d.disk;
        while (f.state === "sending" && f.sent < f.size) {
          await this.sendPiece(f);
          tries = 0;
          this.changed();
        }
        if (f.state !== "sending") return;
        set("checking"); // the Mac reads the whole file back and compares
        const done = await post(`/api/uploads/${encodeURIComponent(f.upload)}/complete`, {});
        this.landed.push({ filename: done.filename || f.name, size: f.size, sha256: done.sha256 || "", path: done.path, display_dir: done.display_dir });
        f.state = "arrived";
        this.files = this.files.filter((x) => x !== f);
        this.arrived = [{ id: f.upload, name: done.filename || f.name, size: f.size, at: Date.now() / 1000 }, ...this.arrived];
        this.changed();
        return;
      } catch (e) {
        if (f.state !== "sending" && f.state !== "checking") return; // paused or cancelled: that is what stopped it
        console.warn("Fleet:", e.message);
        const full = e.status === 507;
        if (full || (e.status >= 400 && e.status < 500 && e.status !== 409)) {
          f.why = full ? "full" : "refused";
          return set("failed");
        }
        set("reconnecting");
        await this.rest(PATIENCE[Math.min(tries, PATIENCE.length - 1)]);
        tries += 1;
        if (f.state === "reconnecting") set("sending");
      }
    }
  }

  async sendPiece(f) {
    const from = performance.now();
    const size = Math.min(this.piece, f.size - f.sent);
    f.stop = new AbortController();
    const res = await fetch(`/api/uploads/${encodeURIComponent(f.upload)}/chunk?offset=${f.sent}`, {
      method: "PUT", credentials: "same-origin", headers: { "Content-Type": "application/octet-stream" },
      body: f.file.slice(f.sent, f.sent + size), signal: f.stop.signal,
    });
    const d = await res.json().catch(() => ({}));
    if (res.status === 409 && typeof d.expected_offset === "number") {
      f.sent = d.expected_offset;
      return;
    }
    if (!res.ok || !d.ok) throw Object.assign(new Error(d.error || `piece refused (${res.status})`), { status: res.status });
    const speed = size / Math.max(0.05, (performance.now() - from) / 1000);
    f.speed = f.speed ? f.speed * 0.65 + speed * 0.35 : speed;
    f.sent = Number(d.offset);
  }

  /** Wait, but not a moment longer once the signal is back or he comes back to the page. */
  rest(ms) {
    return new Promise((done) => {
      const t = setTimeout(done, ms);
      this.wake = () => { clearTimeout(t); done(); };
    }).finally(() => { this.wake = null; });
  }

  /** One message to the agent in charge, per folder, when the batch is in. */
  async tell() {
    const byFolder = Map.groupBy ? Map.groupBy(this.landed, (f) => f.display_dir || "") : this.landed.reduce((m, f) => m.set(f.display_dir || "", [...(m.get(f.display_dir || "") || []), f]), new Map());
    this.landed = [];
    for (const [dest_dir, files] of byFolder) {
      const r = await post("/api/uploads/notify", { dest_dir, files }).catch(() => null); // the files are safe either way
      if (r?.notified) this.told = true;
    }
  }

  async stayAwake() {
    if (!navigator.wakeLock || this.lock) return;
    try {
      this.lock = await navigator.wakeLock.request("screen");
      this.lock.addEventListener("release", () => { this.lock = null; });
    } catch {
      // Low Power Mode says no. The page asks him to keep it open either way.
    }
  }
}
