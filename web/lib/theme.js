/** Dark, light, or whatever the system says. index.html applies the same rule before the first paint. */
import { readPref } from "./screen.js";

const KEY = "fleet.theme.v2";
const root = document.documentElement;
const light = matchMedia("(prefers-color-scheme: light)");

/** Older choices were eight named themes; the two light ones were "paper" and "linen". */
export function themePref() {
  const v = new URLSearchParams(location.search).get("theme") || readPref(KEY, "dark");
  if (v === "system" || v === "light" || v === "dark") return v;
  return v === "paper" || v === "linen" ? "light" : "dark";
}

function apply(pref = themePref()) {
  root.dataset.theme = pref === "system" ? (light.matches ? "light" : "dark") : pref;
  document.querySelector('meta[name="theme-color"]')?.setAttribute("content", getComputedStyle(root).getPropertyValue("--canvas").trim());
}

export function setTheme(v) {
  try {
    localStorage.setItem(KEY, v);
  } catch {
    // The choice lasts until the page closes.
  }
  apply(v);
}

light.addEventListener("change", () => apply());
apply();
