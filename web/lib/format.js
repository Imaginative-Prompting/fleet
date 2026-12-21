/** Times, sizes and counts, in the Deck's words. */
import { copy } from "/copy.js";

let now = () => Date.now() / 1000;
/** The Deck's clock is the demo's when there is one (store.js). */
export const useClock = (fn) => (now = fn);

const epoch = (t) => (typeof t === "string" ? Date.parse(t) / 1000 : Number(t || 0));

/** How long ago, short, for the right edge of a row: "now", "4m", "3h", "2d". */
export function ago(t) {
  const at = epoch(t);
  if (!at) return "";
  const s = Math.max(0, now() - at);
  if (s < 60) return copy.common.agoNow;
  if (s < 3600) return copy.common.agoMin(Math.floor(s / 60));
  if (s < 86400) return copy.common.agoHour(Math.floor(s / 3600));
  return copy.common.agoDay(Math.floor(s / 86400));
}

/** The same in a sentence: "just now", "4 min ago". */
export function agoWords(t) {
  const at = epoch(t);
  if (!at) return "";
  const s = Math.max(0, now() - at);
  if (s < 60) return copy.common.justNow;
  if (s < 3600) return copy.common.minAgo(Math.floor(s / 60));
  if (s < 86400) return copy.common.hourAgo(Math.floor(s / 3600));
  return copy.common.dayAgo(Math.floor(s / 86400));
}

export const secondsLeft = (t) => Math.max(0, Math.ceil(epoch(t) - now()));

/** "2:41" until a moment, never below 0:00. */
export function countdown(t) {
  const s = secondsLeft(t);
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

/** "1h 08m", "2d 4h", "12m". */
export function span(seconds) {
  const m = Math.max(1, Math.round(seconds / 60));
  if (m < 60) return `${m}m`;
  const hours = Math.floor(m / 60);
  if (hours < 24) return `${hours}h ${String(m % 60).padStart(2, "0")}m`;
  return `${Math.floor(hours / 24)}d ${hours % 24}h`;
}

/** Time until something ends, never said longer than it is: "12 days", "47 hours", "95 min". */
export function until(seconds) {
  if (seconds >= 48 * 3600) return copy.common.days(Math.floor(seconds / 86400));
  if (seconds >= 2 * 3600) return copy.common.hours(Math.floor(seconds / 3600));
  return copy.common.minutes(Math.max(1, Math.floor(seconds / 60)));
}

export const clock = (t) => new Date(typeof t === "number" && t > 1e12 ? t : epoch(t) * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

/** When a session's usage limit ends: "5:17 AM" today, "Dec 22 at 3:00 PM" on another day, "" when nobody knows. */
export function resetTime({ resets_at: at, reset_text: said }) {
  if (!at) return String(said || "").replace(/\s*\([^)]*\)\s*$/, "").replace(/(\d)\s*([ap]m)\b/i, (_, n, half) => `${n} ${half.toUpperCase()}`);
  const day = (t) => new Date(t * 1000).toLocaleDateString([], { month: "short", day: "numeric" });
  return day(at) === day(now()) ? clock(at) : `${day(at)} at ${clock(at)}`;
}

export function bytes(n) {
  const b = Number(n || 0);
  if (b >= 1e9) return `${(b / 1e9).toFixed(2)} GB`;
  if (b >= 1e6) return `${(b / 1e6).toFixed(1)} MB`;
  return `${Math.max(b ? 1 : 0, Math.round(b / 1e3))} KB`;
}
