/** Work that can wait is done while he isn't touching anything, so that it never lands in a scroll or a page turn. */
let handsOn = -Infinity;
let wrote = -Infinity;
for (const type of ["pointerdown", "touchmove", "wheel", "scroll", "keydown", "input"]) {
  addEventListener(type, () => {
    handsOn = performance.now();
    if (type === "keydown" || type === "input") wrote = handsOn;
  }, { passive: true, capture: true });
}

/** Has he left the page alone for this long? */
export const still = (ms) => performance.now() - handsOn > ms;

/** Is he writing: a field has the focus, or a key was pressed in the last few seconds? */
export const writing = () => Boolean(document.activeElement?.matches("input, textarea")) || performance.now() - wrote < 4000;

const idle = window.requestIdleCallback ? (fn) => requestIdleCallback(fn, { timeout: 2000 }) : (fn, gap) => setTimeout(fn, gap); // Safari has no idle callback

/** Run `fn` at a quiet moment; `gap` is how soon to look for one where the browser can't say. */
export function whenQuiet(fn, gap = 120) {
  idle(() => (still(400) ? fn() : setTimeout(whenQuiet, 200, fn, gap)), gap);
}
