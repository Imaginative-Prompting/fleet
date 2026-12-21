/** The device: how wide, how it is pointed at, and what it remembers. Nothing here knows about Fleet. */
export const wideScreen = matchMedia("(min-width: 900px)");
export const finePointer = matchMedia("(pointer: fine)");

export function readPref(key, fallback = "") {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback; // private browsing
  }
}

export function writePref(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // The choice lasts until the page closes.
  }
}
