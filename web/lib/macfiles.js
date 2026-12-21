/**
 * Files on the Mac that go to a session as his own message: what he has picked. (Asking the Mac is in send.js.)
 *
 * Picked is a Map of path -> the entry as the Mac listed it, across folders. Size and date go back with it, so the Mac
 * can tell a file that has changed since he saw it. A folder stands for the files right in it, not for folders further
 * down, and nothing is picked twice.
 */
const within = (path, folder) => path.slice(0, path.lastIndexOf("/")) === folder.replace(/\/$/, "");

/** It goes along with a folder he picked. */
export const insidePicked = (picked, { path, kind }) => kind !== "dir" && [...picked.values()].some((p) => p.kind === "dir" && within(path, p.path));

/** Picks it, or lets it go. */
export function pick(picked, entry) {
  const next = new Map(picked);
  if (next.delete(entry.path)) return next;
  if (entry.kind === "dir") for (const [path, p] of next) if (p.kind !== "dir" && within(path, entry.path)) next.delete(path);
  return next.set(entry.path, entry);
}

const filesOf = (entries) => entries.filter((e) => e.kind !== "dir");
export const allPicked = (picked, entries) => filesOf(entries).every((e) => picked.has(e.path));

/** Every file of these, no folder; when all of them are picked already, none. */
export function pickAll(picked, entries) {
  const off = allPicked(picked, entries);
  const next = new Map(picked);
  for (const e of filesOf(entries)) if (off) next.delete(e.path); else next.set(e.path, e);
  return next;
}

/** What has changed on the Mac is let go, with the folder it was picked in. */
export const without = (picked, changed) => new Map([...picked].filter(([path, p]) => !changed.some((c) => c === path || (p.kind === "dir" && within(c, path)))));

/** How these get there: some sessions take files as they are, and have to restart for a picture. */
export const deliveryFor = (picked, folder) => ([...picked.values()].some((p) => p.is_image) ? folder?.delivery_images : folder?.delivery_files) || "message";

export function counted(picked) {
  const folders = [...picked.values()].filter((p) => p.kind === "dir").length;
  return { files: picked.size - folders, folders };
}
