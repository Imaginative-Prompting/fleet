/** Sending files from the phone to the Mac. The sending itself is in lib/uploads.js. */
import "/lib/theme.js";
import { h, render } from "/lib/dom.js";
import { ago, bytes, span } from "/lib/format.js";
import { finePointer } from "/lib/screen.js";
import { changed, setPainter } from "/lib/store.js";
import { Uploads } from "/lib/uploads.js";
import { copy } from "/copy.js";
import { btn, field, icon, iconBtn, section, stateWord } from "/parts/bits.js";

const up = new Uploads(changed);
let folder = "";

document.documentElement.style.setProperty("--tabbar", "0px"); // a page of its own: no tabs to keep clear of

const cleanFolder = () => folder.trim().replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[._-]+|[._-]+$/g, "").slice(0, 48);

const percent = (f) => (f.size ? Math.min(100, Math.floor((f.sent / f.size) * 100)) : 0);

const timeLeft = (seconds) => (seconds < 60 ? copy.upload.underMinute : copy.upload.timeLeft(span(seconds)));

function status(f) {
  switch (f.state) {
    case "waiting": return copy.upload.waiting(bytes(f.size));
    case "sending": return f.speed ? copy.upload.sending(percent(f), bytes(f.size), timeLeft((f.size - f.sent) / f.speed)) : copy.upload.starting;
    case "reconnecting": return stateWord(copy.upload.reconnecting(percent(f)), "warning");
    case "paused": return stateWord(copy.upload.paused(percent(f), bytes(f.size)), "quiet", "paused");
    case "checking": return copy.upload.checking;
    default: return stateWord(f.why === "full" ? copy.upload.noRoom : copy.upload.refused, "negative");
  }
}

function sending(f) {
  const halted = f.state === "paused" || f.state === "failed";
  return h("article", { class: "row upload-file", key: f.id, flip: true, "data-state": f.state },
    h("div", { class: "row-body" },
      h("span", { class: "row-title" }, h("span", { class: "truncate" }, f.name)),
      h("span", { class: "row-line", role: "status" }, status(f)),
      f.state === "failed" || f.state === "waiting" ? null : h("div", { class: "meter-track", role: "progressbar", "aria-label": f.name, "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(percent(f)) },
        h("div", { class: "meter-fill", vars: { "--left": `${percent(f)}%` } }))),
    f.state === "checking" ? null : h("span", { class: "upload-actions" },
      halted ? iconBtn(f.state === "failed" ? "refresh" : "play", copy.upload.resume(f.name), () => up.resume(f))
        : f.state === "waiting" ? null : iconBtn("pause", copy.upload.pause(f.name), () => up.pause(f)),
      iconBtn("close", copy.upload.cancel(f.name), () => up.cancel(f))));
}

const plain = (f, meta, line = null) =>
  h("div", { class: "row", key: f.id },
    h("span", { class: "row-body" },
      h("span", { class: "row-title" }, h("span", { class: "truncate" }, f.name), h("span", { class: "row-meta" }, meta)),
      line ? h("span", { class: "row-line" }, line) : null));

/** A real file input under the button: iOS opens the photo picker only from a press on one. */
function choose() {
  return h("label", { class: "btn upload-choose", "data-kind": "solid", "data-size": "lg" },
    h("input", {
      type: "file", multiple: true, disabled: !up.ready || up.failed,
      onchange: (ev) => { up.add([...ev.target.files], cleanFolder()); ev.target.value = ""; },
    }),
    up.files.length ? copy.upload.more : copy.upload.choose);
}

function view() {
  const room = up.disk ? Number(up.disk.available_upload_gb ?? up.disk.free_gb) : null;
  const line = up.failed ? copy.errors.unreachableLine : room == null ? null : room < 25 ? stateWord(copy.upload.lowRoom(Math.round(room)), "warning") : copy.upload.room(Math.round(room));
  return h("div", { class: "page upload", key: "page" },
    h("header", { class: "page-head", key: "head" },
      h("a", { class: "icon-btn", href: "/?tab=settings", "aria-label": copy.upload.back, title: copy.upload.back }, icon("back")),
      h("span", { class: "page-name" }, copy.upload.name)),
    h("div", { class: "page-intro", key: "intro" },
      h("h1", { class: "page-title" }, up.failed ? copy.errors.unreachable : copy.upload.title),
      line ? h("p", { class: "page-line" }, line) : null,
      up.failed ? h("div", { class: "page-cta" }, btn(copy.common.tryAgain, () => up.load(), { kind: "solid" })) : null),
    up.failed ? null : [
      h("div", { class: "upload-where", key: "where" },
        h("div", { class: "row pair" }, h("span", null, copy.upload.where),
          h("label", { class: "picker" },
            h("select", { "aria-label": copy.upload.where, value: up.place || "", onchange: (ev) => { up.place = ev.target.value; changed(); } },
              up.places.map((p) => h("option", { value: p.id, key: p.id }, p.name))),
            icon("down"))),
        field({ value: folder, placeholder: copy.upload.folder, label: copy.upload.folder, oninput: (v) => { folder = v; } })),
      h("div", { class: "upload-cta", key: "cta" }, choose(), up.busy ? h("p", { class: "upload-tip" }, copy.upload.keepOpen) : finePointer.matches ? null : h("p", { class: "upload-tip" }, copy.upload.photosTip)),
      up.files.length ? section({ id: "files", label: copy.upload.sendingLabel }, h("div", { class: "list" }, up.files.map(sending))) : null,
      up.told ? h("p", { class: "upload-tip", key: "told", role: "status" }, copy.upload.told) : null,
      up.unfinished.length ? section({ id: "unfinished", label: copy.upload.unfinished }, h("p", { class: "upload-tip" }, copy.upload.unfinishedLine), h("div", { class: "list" }, up.unfinished.map((f) => plain(f, copy.upload.partOf(percent(f)))))) : null,
      up.arrived.length ? section({ id: "arrived", label: copy.upload.arrived }, h("div", { class: "list" }, up.arrived.map((f) => plain(f, h("time", null, ago(f.at)), bytes(f.size))))) : null,
    ]);
}

setPainter(() => render(document.getElementById("upload"), view()));
addEventListener("beforeunload", (ev) => { if (up.busy) ev.preventDefault(); });
addEventListener("touchstart", () => {}, { passive: true }); // iOS shows a press only where something listens
changed();
up.load();
